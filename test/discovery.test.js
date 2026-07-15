import assert from 'node:assert/strict';
import http from 'node:http';
import test from 'node:test';
import * as discovery from '../src/discovery.js';
import {
  enumerateListeners,
  parseLinuxListeners,
  parseMacListeners,
  parseWindowsListeners,
  runCommand,
} from '../src/listeners.js';
import {
  classifyTermination,
  discoverServices,
  probeListener,
  probeUrl,
} from '../src/discovery.js';

async function localServer(handler, context) {
  const server = http.createServer(handler);
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  context.after(() => new Promise((resolve, reject) => {
    server.close((error) => error ? reject(error) : resolve());
  }));
  return server.address().port;
}

test('interpreta listeners do Windows com dados do processo', () => {
  const output = JSON.stringify([
    {
      LocalAddress: '127.0.0.1',
      LocalPort: 5173,
      OwningProcess: 4120,
      ProcessName: 'node.exe',
      CommandLine: 'node node_modules/vite/bin/vite.js',
      CreationDate: '2026-07-15T09:10:11.000Z',
      OwnedByCurrentUser: true,
    },
    {
      LocalAddress: '::',
      LocalPort: 8000,
      OwningProcess: 900,
      ProcessName: 'python.exe',
      CommandLine: 'python -m http.server 8000',
      CreationDate: null,
    },
  ]);

  assert.deepEqual(parseWindowsListeners(output), [
    {
      address: '127.0.0.1',
      port: 5173,
      pid: 4120,
      processName: 'node.exe',
      commandLine: 'node node_modules/vite/bin/vite.js',
      startedAt: '2026-07-15T09:10:11.000Z',
      ownedByCurrentUser: true,
    },
    {
      address: '::',
      port: 8000,
      pid: 900,
      processName: 'python.exe',
      commandLine: 'python -m http.server 8000',
      startedAt: null,
    },
  ]);
});

test('interpreta o formato por campos do lsof no macOS', () => {
  const output = [
    'p321',
    'cnode',
    'n127.0.0.1:3000',
    'n[::1]:3000',
    'p654',
    'cpython3',
    'n*:8000',
    '',
  ].join('\n');

  assert.deepEqual(parseMacListeners(output), [
    { address: '127.0.0.1', port: 3000, pid: 321, processName: 'node' },
    { address: '::1', port: 3000, pid: 321, processName: 'node' },
    { address: '*', port: 8000, pid: 654, processName: 'python3' },
  ]);
});

test('interpreta ss no Linux mesmo sem detalhes de processo', () => {
  const output = [
    'LISTEN 0 511 127.0.0.1:5173 0.0.0.0:* users:(("node",pid=777,fd=20))',
    'LISTEN 0 128 [::1]:8000 [::]:* users:(("python3",pid=888,fd=3))',
    'LISTEN 0 4096 *:9090 *:*',
  ].join('\n');

  assert.deepEqual(parseLinuxListeners(output), [
    { address: '127.0.0.1', port: 5173, pid: 777, processName: 'node' },
    { address: '::1', port: 8000, pid: 888, processName: 'python3' },
    { address: '*', port: 9090, pid: null, processName: null },
  ]);
});

test('autoriza apenas comandos de desenvolvimento explícitos do utilizador', () => {
  assert.deepEqual(classifyTermination({
    pid: 4120,
    processName: 'node.exe',
    commandLine: 'node node_modules/vite/bin/vite.js --host',
    startedAt: '2026-07-15T09:10:11.000Z',
    ownedByCurrentUser: true,
  }, { selfPid: 100, parentPid: 99 }), {
    canTerminate: true,
    terminationBlockedReason: null,
  });
});

test('reconhece todas as assinaturas explícitas de desenvolvimento permitidas', async (context) => {
  const commands = [
    ['vite', 'node', 'node C:/app/node_modules/vite/bin/vite.js --host'],
    ['next dev', 'node', 'node C:/app/node_modules/next/dist/bin/next dev'],
    ['next-server', 'node', 'node C:/app/node_modules/next/dist/server/next-server.js'],
    ['astro dev', 'node', 'node C:/app/node_modules/astro/astro.js dev'],
    ['nuxt dev', 'node', 'node C:/app/node_modules/nuxt/bin/nuxt.mjs dev'],
    ['webpack-dev-server', 'node', 'node C:/app/node_modules/webpack-dev-server/bin/webpack-dev-server.js'],
    ['react-scripts start', 'node', 'node C:/app/node_modules/react-scripts/bin/react-scripts.js start'],
    ['ng serve', 'node', 'node C:/app/node_modules/@angular/cli/bin/ng.js serve'],
    ['svelte-kit dev', 'node', 'node C:/app/node_modules/@sveltejs/kit/svelte-kit.js dev'],
    ['python http.server', 'python', 'python -m http.server 8000'],
    ['flask run', 'python', 'python -m flask run'],
    ['uvicorn reload', 'python', 'python -m uvicorn app:app --reload'],
    ['manage.py runserver', 'python', 'python manage.py runserver'],
    ['php -S', 'php', 'php -S localhost:8000'],
    ['rails server', 'ruby', 'ruby bin/rails server'],
    ['dotnet watch', 'dotnet', 'dotnet watch'],
    ['dotnet run', 'dotnet', 'dotnet run'],
    ['spring-boot:run', 'mvn', 'mvn spring-boot:run'],
  ];

  for (const [label, processName, commandLine] of commands) {
    await context.test(label, () => {
      assert.equal(classifyTermination({
        pid: 4120,
        processName,
        commandLine,
        startedAt: '2026-07-15T09:10:11.000Z',
        ownedByCurrentUser: true,
      }, { selfPid: 100, parentPid: 99 }).canTerminate, true);
    });
  }
});

test('não reconhece labels, paths enganadores ou runtimes incoerentes', () => {
  for (const [processName, commandLine] of [
    ['node', 'node server.js --label "next dev"'],
    ['node', 'node "C:/work/next dev/server.js"'],
    ['node', 'node server.js --framework vite'],
    ['node', 'python -m http.server 8000'],
    ['node', 'node C:/app/node_modules/evil/bin/next dev'],
    ['node', 'node C:/app/node_modules/evil/bin/astro dev'],
    ['node', 'node C:/app/node_modules/evil/bin/react-scripts start'],
  ]) {
    assert.equal(classifyTermination({
      pid: 4120,
      processName,
      commandLine,
      ownedByCurrentUser: true,
    }, { selfPid: 100, parentPid: 99 }).canTerminate, false);
  }
});

test('não autoriza CLIs Node bare sem package runner ou caminho real', () => {
  for (const commandLine of ['node vite', 'node next dev', 'vite', 'next dev']) {
    assert.equal(classifyTermination({
      pid: 4120,
      processName: 'node',
      commandLine,
      startedAt: '2026-07-15T09:10:11.000Z',
      ownedByCurrentUser: true,
    }, { selfPid: 100, parentPid: 99 }).canTerminate, false);
  }
});

test('autoriza package runners explícitos para CLIs Node', () => {
  for (const commandLine of ['npx vite', 'npm exec vite', 'npx next dev', 'npm exec next dev']) {
    assert.equal(classifyTermination({
      pid: 4120,
      processName: 'node',
      commandLine,
      startedAt: '2026-07-15T09:10:11.000Z',
      ownedByCurrentUser: true,
    }, { selfPid: 100, parentPid: 99 }).canTerminate, true);
  }
});

test('só reconhece Vite como CLI ou pelos paths reais do pacote', () => {
  const classify = (commandLine) => classifyTermination({
    pid: 4120,
    processName: 'node',
    commandLine,
    startedAt: '2026-07-15T09:10:11.000Z',
    ownedByCurrentUser: true,
  }, { selfPid: 100, parentPid: 99 });

  assert.equal(classify('node C:/work/vite/server.js').canTerminate, false);
  assert.equal(classify('node C:/work/filesystem-app/node_modules/vite/bin/vite.js').canTerminate, true);
  assert.equal(classify('node C:/work/app/node_modules/vite/dist/node/cli.js').canTerminate, true);
});

test('não confunde substrings com sistema e continua a bloquear Docker real', () => {
  const common = {
    pid: 4120,
    commandLine: 'node C:/work/filesystem-app/node_modules/vite/bin/vite.js',
    startedAt: '2026-07-15T09:10:11.000Z',
    ownedByCurrentUser: true,
  };

  assert.equal(classifyTermination({ ...common, processName: 'node' }, {
    selfPid: 100, parentPid: 99,
  }).canTerminate, true);
  assert.equal(classifyTermination({ ...common, processName: 'com.docker.backend' }, {
    selfPid: 100, parentPid: 99,
  }).canTerminate, false);
});

test('não trata pastas ou argumentos como identidade do processo protegido', () => {
  for (const commandLine of [
    'node C:/work/docker/node_modules/vite/bin/vite.js',
    'npx vite --mode system',
  ]) {
    assert.equal(classifyTermination({
      pid: 4120,
      processName: 'node',
      commandLine,
      startedAt: '2026-07-15T09:10:11.000Z',
      ownedByCurrentUser: true,
    }, { selfPid: 100, parentPid: 99 }).canTerminate, true);
  }
});

test('bloqueia runtimes genéricos sem um comando de desenvolvimento reconhecido', () => {
  const result = classifyTermination({
    pid: 4120,
    processName: 'node',
    commandLine: 'node server.js',
    startedAt: '2026-07-15T09:10:11.000Z',
    ownedByCurrentUser: true,
  }, { selfPid: 100, parentPid: 99 });

  assert.equal(result.canTerminate, false);
  assert.match(result.terminationBlockedReason, /comando de desenvolvimento/i);
});

test('bloqueia ownership falso ou desconhecido', () => {
  for (const ownedByCurrentUser of [false, undefined]) {
    const result = classifyTermination({
      pid: 4120,
      processName: 'node',
      commandLine: 'npm exec vite',
      ownedByCurrentUser,
    }, { selfPid: 100, parentPid: 99 });

    assert.equal(result.canTerminate, false);
    assert.match(result.terminationBlockedReason, /utilizador atual/i);
  }
});

test('bloqueia terminação quando não existe identidade temporal do processo', () => {
  const result = classifyTermination({
    pid: 4120,
    processName: 'node',
    commandLine: 'npm exec vite',
    ownedByCurrentUser: true,
  }, { selfPid: 100, parentPid: 99 });

  assert.equal(result.canTerminate, false);
  assert.match(result.terminationBlockedReason, /início do processo/i);
});

test('bloqueia o próprio processo, o pai e processos de sistema', () => {
  for (const listener of [
    { pid: 100, processName: 'node', commandLine: 'npm exec vite' },
    { pid: 99, processName: 'node', commandLine: 'npm exec vite' },
    { pid: 4, processName: 'System', commandLine: 'npm exec vite' },
    { pid: 600, processName: 'com.docker.backend', commandLine: 'npm exec vite' },
    { pid: 601, processName: 'wslhost.exe', commandLine: 'npm exec vite' },
  ]) {
    assert.equal(classifyTermination(listener, {
      selfPid: 100,
      parentPid: 99,
    }).canTerminate, false);
  }
});

test('faz probe HTTP real e extrai um título HTML limitado', async (context) => {
  const title = `  Painel ${'local '.repeat(30)} `;
  const port = await localServer((_request, response) => {
    response.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
    response.end(`<html><title>${title}</title><body>ok</body></html>`);
  }, context);

  const result = await probeUrl(`http://127.0.0.1:${port}/`);

  assert.equal(result.kind, 'page');
  assert.equal(result.title.length, 120);
  assert.match(result.title, /^Painel local/);
});

test('considera uma resposta API real alcançável sem exigir sucesso 2xx', async (context) => {
  const port = await localServer((_request, response) => {
    response.writeHead(404, { 'Content-Type': 'application/json' });
    response.end('{"error":"not found"}');
  }, context);

  const result = await probeUrl(`http://127.0.0.1:${port}/`);

  assert.deepEqual(result, { title: null, kind: 'api' });
});

test('rejeita protocolos e hosts não-loopback antes de chamar a rede', async (context) => {
  let networkCalls = 0;
  context.mock.method(http, 'get', () => {
    networkCalls += 1;
    throw new Error('rede chamada');
  });

  for (const url of [
    'http://192.0.2.10:8080/',
    'http://example.com:8080/',
    'file:///tmp/index.html',
  ]) {
    await assert.rejects(async () => probeUrl(url), /loopback|http.*https/i);
  }
  assert.equal(networkCalls, 0);
});

test('confirma uma resposta HTTP recebida mesmo quando o socket aborta o body', async (context) => {
  const port = await localServer((_request, response) => {
    response.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
    response.flushHeaders();
    response.write('<html><title>Parcial');
    setImmediate(() => response.socket.destroy());
  }, context);

  assert.deepEqual(await probeUrl(`http://127.0.0.1:${port}/`), {
    title: null,
    kind: 'page',
  });
});

test('confirma em 750 ms uma resposta contínua sem ler indefinidamente', async (context) => {
  const port = await localServer((_request, response) => {
    response.writeHead(200, { 'Content-Type': 'text/plain' });
    const interval = setInterval(() => response.write('.'), 100);
    const end = setTimeout(() => response.end(), 1_500);
    response.once('close', () => {
      clearInterval(interval);
      clearTimeout(end);
    });
  }, context);
  const startedAt = Date.now();

  assert.deepEqual(await probeUrl(`http://127.0.0.1:${port}/`), {
    title: null,
    kind: 'api',
  });
  assert.ok(Date.now() - startedAt < 1_250);
});

test('tenta HTTPS só depois de HTTP falhar e formata IPv6 corretamente', async () => {
  const attempts = [];
  const result = await probeListener({ address: '::1', port: 4321 }, {
    probe: async (url) => {
      attempts.push(url);
      if (url.startsWith('http:')) throw new Error('HTTP indisponível');
      return { title: 'Astro', kind: 'page' };
    },
  });

  assert.deepEqual(attempts, [
    'http://[::1]:4321/',
    'https://[::1]:4321/',
  ]);
  assert.deepEqual(result, {
    title: 'Astro',
    kind: 'page',
    url: 'https://[::1]:4321/',
    protocol: 'https',
  });
});

test('não prova endereços concretos não-loopback e normaliza wildcards', async () => {
  let calls = 0;
  await assert.rejects(probeListener({ address: '192.0.2.10', port: 4321 }, {
    probe: async () => { calls += 1; },
  }), /loopback/i);
  assert.equal(calls, 0);

  for (const [address, expected] of [
    ['0.0.0.0', 'http://127.0.0.1:4321/'],
    ['*', 'http://127.0.0.1:4321/'],
    ['::', 'http://[::1]:4321/'],
  ]) {
    const result = await probeListener({ address, port: 4321 }, {
      probe: async (url) => ({ title: url, kind: 'api' }),
    });
    assert.equal(result.url, expected);
  }
});

test('enumera Windows com PowerShell fixo, deduplica e exclui o próprio PID', async () => {
  const calls = [];
  const output = JSON.stringify([
    { LocalAddress: '127.0.0.1', LocalPort: 5173, OwningProcess: 42, ProcessName: 'node', CommandLine: 'npm exec vite' },
    { LocalAddress: '::1', LocalPort: 5173, OwningProcess: 42, ProcessName: 'node', CommandLine: 'npm exec vite' },
    { LocalAddress: '127.0.0.1', LocalPort: 7331, OwningProcess: 99, ProcessName: 'node', CommandLine: 'node web-local' },
  ]);
  const result = await enumerateListeners({
    platform: 'win32',
    selfPid: 99,
    run: async (command, args) => {
      calls.push({ command, args });
      return output;
    },
  });

  assert.equal(calls.length, 1);
  assert.equal(calls[0].command, 'powershell.exe');
  assert.deepEqual(calls[0].args.slice(0, 3), ['-NoProfile', '-NonInteractive', '-Command']);
  assert.match(calls[0].args[3], /Get-NetTCPConnection/);
  assert.match(calls[0].args[3], /Get-CimInstance Win32_Process/);
  assert.match(calls[0].args[3], /GetOwner/);
  assert.match(calls[0].args[3], /WindowsIdentity.*GetCurrent/);
  assert.match(calls[0].args[3], /OwningProcess -Unique.*Get-CimInstance Win32_Process -Filter/s);
  assert.match(calls[0].args[3], /candidatePids.*node.*\$candidatePids.*GetOwner/s);
  assert.doesNotMatch(calls[0].args[3], /candidatePids[^;]*docker/i);
  assert.deepEqual(result, {
    listeners: [{
      address: '127.0.0.1', port: 5173, pid: 42, processName: 'node',
      commandLine: 'npm exec vite', startedAt: null,
    }],
    warnings: [],
  });
});

test('consulta ownership apenas para runtimes Python versionados no Windows', async () => {
  let script = '';
  await enumerateListeners({
    platform: 'win32',
    run: async (_command, args) => {
      script = args[3];
      return '';
    },
  });

  const source = script.match(/\$p\.Name -match "([^"]+)"/)?.[1];
  assert.ok(source);
  const isOwnershipCandidate = new RegExp(source, 'i');

  for (const name of ['python.exe', 'python3.exe', 'python3.13.exe']) {
    assert.equal(isOwnershipCandidate.test(name), true, name);
  }
  for (const name of ['cpython3.exe', 'python-service.exe', 'python3.13-helper.exe']) {
    assert.equal(isOwnershipCandidate.test(name), false, name);
  }
});

test('enriquece listeners macOS com command line, início e ownership via ps', async () => {
  const psColumns = [];
  const result = await enumerateListeners({
    platform: 'darwin',
    selfPid: 99,
    currentUid: 999,
    currentUser: 'hugo',
    run: async (command, args) => {
      if (command === 'lsof') return 'p321\ncnode\nn*:3000\n';
      psColumns.push(args.at(-1));
      if (args.at(-1) === 'command=') return 'node node_modules/next/dist/bin/next dev\n';
      if (args.at(-1) === 'lstart=') return 'Wed Jul 15 09:10:11 2026\n';
      if (args.at(-1) === 'uid=') return '501\n';
      if (args.at(-1) === 'user=') return 'hugo\n';
      throw new Error('comando inesperado');
    },
  });

  assert.ok(psColumns.includes('user='));
  assert.deepEqual(result, {
    listeners: [{
      address: '*', port: 3000, pid: 321, processName: 'node',
      commandLine: 'node node_modules/next/dist/bin/next dev',
      startedAt: 'Wed Jul 15 09:10:11 2026',
      ownedByCurrentUser: true,
    }],
    warnings: [],
  });
});

test('enriquece Linux por proc e mantém resultados quando há permissões parciais', async () => {
  const files = new Map([
    ['/proc/777/cmdline', 'node\0node_modules/vite/bin/vite.js\0'],
    ['/proc/777/stat', '777 (node) S 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 12345'],
    ['/proc/777/comm', 'node\n'],
    ['/proc/777/status', 'Name:\tnode\nUid:\t1000\t1000\t1000\t1000\n'],
    ['/proc/777/cgroup', '0::/user.slice/user-1000.slice/session-1.scope\n'],
  ]);
  const result = await enumerateListeners({
    platform: 'linux',
    selfPid: 99,
    currentUid: 1000,
    run: async () => [
      'LISTEN 0 511 127.0.0.1:5173 0.0.0.0:* users:(("node",pid=777,fd=20))',
      'LISTEN 0 511 127.0.0.1:8000 0.0.0.0:* users:(("python",pid=888,fd=3))',
    ].join('\n'),
    readFile: async (path) => {
      if (!files.has(path)) throw Object.assign(new Error('denied'), { code: 'EACCES' });
      return files.get(path);
    },
    readlink: async (path) => {
      if (path === '/proc/777/ns/pid' || path === '/proc/self/ns/pid') return 'pid:[4026531836]';
      throw Object.assign(new Error('denied'), { code: 'EACCES' });
    },
    stat: async (path) => path === '/proc/777' ? { uid: 1000 } : Promise.reject(new Error('denied')),
  });

  assert.equal(result.listeners[0].commandLine, 'node node_modules/vite/bin/vite.js');
  assert.equal(result.listeners[0].processName, 'node');
  assert.equal(result.listeners[0].ownedByCurrentUser, true);
  assert.equal(result.listeners[0].startedAt, '12345');
  assert.equal(result.listeners[0].isContainer, false);
  assert.equal(result.listeners[1].commandLine, null);
  assert.equal(result.listeners[1].isContainer, null);
  assert.match(result.warnings.join(' '), /PID 888/);
});

test('marca contentores Linux por namespace PID ou cgroup e falha fechado sem evidência', async (context) => {
  const baseFiles = new Map([
    ['/proc/777/cmdline', 'node\0node_modules/vite/bin/vite.js\0'],
    ['/proc/777/stat', '777 (node) S 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 12345'],
    ['/proc/777/comm', 'node\n'],
    ['/proc/777/status', 'Uid:\t1000\t1000\t1000\t1000\n'],
  ]);
  const listener = 'LISTEN 0 511 127.0.0.1:5173 0.0.0.0:* users:(("node",pid=777,fd=20))';

  for (const [label, cgroup, pidNamespace, expected] of [
    ['host', '0::/user.slice/session.scope\n', 'pid:[1]', false],
    ['namespace', '0::/user.slice/session.scope\n', 'pid:[2]', true],
    ['docker cgroup', '0::/docker/abcdef\n', 'pid:[1]', true],
    ['sem cgroup', null, 'pid:[1]', null],
    ['cgroup vazio', '', 'pid:[1]', null],
    ['sem namespace', '0::/user.slice/session.scope\n', null, null],
  ]) {
    await context.test(label, async () => {
      const result = await enumerateListeners({
        platform: 'linux',
        currentUid: 1000,
        run: async () => listener,
        readFile: async (path) => {
          if (path === '/proc/777/cgroup' && cgroup != null) return cgroup;
          if (baseFiles.has(path)) return baseFiles.get(path);
          throw new Error('SECRET proc failure');
        },
        readlink: async (path) => {
          if (path === '/proc/self/ns/pid') return 'pid:[1]';
          if (pidNamespace != null) return pidNamespace;
          throw new Error('namespace indisponível');
        },
        stat: async () => ({ uid: 1000 }),
      });
      assert.equal(result.listeners[0].isContainer, expected);
      const classification = classifyTermination(result.listeners[0], { selfPid: 100, parentPid: 99 });
      assert.equal(classification.canTerminate, expected === false);
      if (expected !== false) assert.match(classification.terminationBlockedReason, /contentor/i);
    });
  }
});

test('avisa explicitamente quando o comando de enumeração não existe', async () => {
  const result = await enumerateListeners({
    platform: 'linux',
    run: async () => { throw Object.assign(new Error('not found'), { code: 'ENOENT' }); },
  });

  assert.deepEqual(result.listeners, []);
  assert.match(result.warnings[0], /ss.*não está disponível/i);
});

test('limita comandos nativos a 15000 ms com terminação automática', async () => {
  let receivedOptions;
  const output = await runCommand('ss', ['-H', '-ltnp'], {
    exec: async (_command, _args, options) => {
      receivedOptions = options;
      return { stdout: 'ok' };
    },
  });

  assert.equal(output, 'ok');
  assert.equal(receivedOptions.timeout, 15_000);
  assert.equal(receivedOptions.killSignal, 'SIGTERM');
  assert.equal(receivedOptions.windowsHide, true);
  assert.ok(receivedOptions.maxBuffer <= 4 * 1024 * 1024);
});

test('avisa claramente quando um comando nativo excede o timeout', async () => {
  const result = await enumerateListeners({
    platform: 'linux',
    run: async () => {
      throw Object.assign(new Error('killed'), { killed: true });
    },
  });

  assert.deepEqual(result.listeners, []);
  assert.match(result.warnings[0], /ss.*15000 ms.*terminado/i);
});

test('nunca inclui mensagens, stderr ou command lines nos avisos públicos', async () => {
  const result = await enumerateListeners({
    platform: 'linux',
    run: async () => {
      throw Object.assign(new Error('SECRET command line'), { stderr: 'SECRET stderr', code: 'EFAIL' });
    },
  });

  assert.deepEqual(result.listeners, []);
  assert.doesNotMatch(JSON.stringify(result), /SECRET/);
  assert.match(result.warnings[0], /Não foi possível executar ss\./);
});

test('orquestra probes, gera IDs SHA-256 e devolve apenas o contrato público', async () => {
  const raw = {
    address: '127.0.0.1',
    port: 5173,
    pid: 4120,
    processName: 'node',
    commandLine: 'node node_modules/vite/bin/vite.js',
    executable: 'C:\\Program Files\\nodejs\\node.exe',
    startedAt: '2026-07-15T09:10:11.000Z',
    owner: 'secret-user',
    ownedByCurrentUser: true,
    isContainer: false,
  };
  const result = await discoverServices({
    now: () => new Date('2026-07-15T12:00:00.000Z'),
    enumerate: async () => ({
      listeners: [raw, { ...raw, port: 9999, pid: 5000 }],
      warnings: ['Aviso da enumeração.'],
    }),
    probe: async (listener) => {
      if (listener.port === 9999) throw new Error('sem resposta');
      return {
        title: 'Vite App', kind: 'page',
        url: 'http://127.0.0.1:5173/', protocol: 'http',
      };
    },
  });

  assert.equal(result.scannedAt, '2026-07-15T12:00:00.000Z');
  assert.equal(result.services.length, 1);
  assert.match(result.services[0].id, /^[a-f\d]{64}$/);
  assert.deepEqual(Object.keys(result.services[0]), [
    'id', 'title', 'kind', 'url', 'protocol', 'port', 'pid', 'processName',
    'status', 'canTerminate', 'terminationBlockedReason',
  ]);
  assert.deepEqual(result.services[0], {
    id: result.services[0].id,
    title: 'Vite App',
    kind: 'page',
    url: 'http://127.0.0.1:5173/',
    protocol: 'http',
    port: 5173,
    pid: 4120,
    processName: 'node',
    status: 'reachable',
    canTerminate: true,
    terminationBlockedReason: null,
  });
  assert.deepEqual(result.warnings, [
    'Aviso da enumeração.',
  ]);
});

test('mantém o mesmo ID para o mesmo PID dual-stack e usa address sem PID', async () => {
  const base = {
    port: 5173,
    pid: 4120,
    processName: 'node',
    commandLine: 'node C:/app/node_modules/vite/bin/vite.js',
    startedAt: '2026-07-15T09:10:11.000Z',
    ownedByCurrentUser: true,
  };
  const listeners = [
    { ...base, address: '127.0.0.1' },
    { ...base, address: '::1' },
    { ...base, address: '127.0.0.1', pid: null },
    { ...base, address: '::1', pid: null },
  ];
  const result = await discoverServices({
    enumerate: async () => ({ listeners, warnings: [] }),
    probe: async (listener) => ({
      title: null,
      kind: 'api',
      url: `http://${listener.address}:${listener.port}/`,
      protocol: 'http',
    }),
  });

  assert.equal(result.services[0].id, result.services[1].id);
  assert.notEqual(result.services[2].id, result.services[3].id);
});

test('expõe um serviceId estável com o mesmo fingerprint usado pela descoberta', () => {
  assert.equal(typeof discovery.serviceId, 'function');
  const listener = {
    address: '127.0.0.1', port: 5173, pid: 4120,
    startedAt: '2026-07-15T09:10:11.000Z',
  };

  assert.equal(discovery.serviceId(listener), discovery.serviceId({ ...listener, address: '::1' }));
  assert.notEqual(
    discovery.serviceId({ ...listener, pid: null }),
    discovery.serviceId({ ...listener, pid: null, address: '::1' }),
  );
  assert.match(discovery.serviceId(listener), /^[a-f\d]{64}$/);
});

test('não cria warnings para listeners normais que não falam HTTP', async () => {
  const result = await discoverServices({
    enumerate: async () => ({
      listeners: [{ address: '127.0.0.1', port: 5432, pid: 50, processName: 'postgres' }],
      warnings: [],
    }),
    probe: async () => { throw new Error('não é HTTP'); },
  });

  assert.deepEqual(result.services, []);
  assert.deepEqual(result.warnings, []);
});
