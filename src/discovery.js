import http from 'node:http';
import https from 'node:https';
import { createHash } from 'node:crypto';
import { isIP } from 'node:net';
import { enumerateListeners } from './listeners.js';

const protectedProcess = /^(?:system|systemd|svchost|services|launchd|init|kernel_task|wininit|csrss|docker|dockerd|docker-proxy|com\.docker(?:\..+)?|wsl|wslhost|wslservice)$/i;

const normalizeProcessName = (name) => name
  .split(/[\\/]/).at(-1).replace(/\.(?:exe|cmd|bat|ps1)$/i, '').replace(/^["']|["',;:]$/g, '');

const tokenizeCommand = (commandLine) => Array.from(
  commandLine.matchAll(/"([^"]*)"|'([^']*)'|([^\s]+)/g),
  (match) => match[1] ?? match[2] ?? match[3],
);
const scriptName = (token = '') => normalizeProcessName(token).replace(/\.(?:js|mjs|cjs)$/i, '').toLowerCase();
const nodePackagePaths = {
  next: /(?:^|[\\/])node_modules[\\/]next[\\/]dist[\\/]bin[\\/]next(?:\.js)?$/i,
  'next-server': /(?:^|[\\/])node_modules[\\/]next[\\/]dist[\\/]server[\\/](?:[^\\/]+[\\/])*next-server(?:\.[cm]?js)?$/i,
  astro: /(?:^|[\\/])node_modules[\\/]astro[\\/]astro\.js$/i,
  nuxt: /(?:^|[\\/])node_modules[\\/](?:nuxt|nuxi)[\\/]bin[\\/](?:nuxt|nuxi)\.mjs$/i,
  'webpack-dev-server': /(?:^|[\\/])node_modules[\\/]webpack-dev-server[\\/]bin[\\/]webpack-dev-server\.js$/i,
  'react-scripts': /(?:^|[\\/])node_modules[\\/]react-scripts[\\/](?:bin[\\/]react-scripts\.js|scripts[\\/]start\.js)$/i,
  ng: /(?:^|[\\/])node_modules[\\/]@angular[\\/]cli[\\/]bin[\\/]ng\.js$/i,
  'svelte-kit': /(?:^|[\\/])node_modules[\\/]@sveltejs[\\/]kit[\\/]svelte-kit\.js$/i,
};

function isNodeCli(token, name, allowBare = false) {
  if (!/[\\/]/.test(token)) {
    return allowBare && (name === 'nuxt' ? ['nuxt', 'nuxi'] : [name]).includes(scriptName(token));
  }
  return nodePackagePaths[name].test(token);
}

function isDevelopmentCommand(processName, commandLine) {
  const runtime = normalizeProcessName(processName).toLowerCase();
  const tokens = tokenizeCommand(commandLine);
  const executables = tokens.map((token) => normalizeProcessName(token).toLowerCase());

  if (['node', 'nodejs'].includes(runtime)) {
    let cli = ['node', 'nodejs'].includes(executables[0]) ? 1 : 0;
    let packageRunner = false;
    if (executables[0] === 'npx') {
      cli = 1;
      packageRunner = true;
    }
    if (executables[0] === 'npm' && executables[1] === 'exec') {
      cli = 2;
      packageRunner = true;
    }
    const token = tokens[cli] ?? '';
    const action = executables[cli + 1];
    if (scriptName(token) === 'vite' && !/[\\/]/.test(token)) return packageRunner;
    if (/(?:^|[\\/])node_modules[\\/]vite[\\/](?:bin[\\/]vite\.js|dist[\\/]node[\\/]cli\.js)$/i.test(token)) return true;
    if (isNodeCli(token, 'next', packageRunner) && action === 'dev') return true;
    if (isNodeCli(token, 'next-server', packageRunner)) return true;
    if ((isNodeCli(token, 'astro', packageRunner) || isNodeCli(token, 'nuxt', packageRunner)) && action === 'dev') return true;
    if (isNodeCli(token, 'webpack-dev-server', packageRunner)) return true;
    if (isNodeCli(token, 'react-scripts', packageRunner)) {
      return action === 'start' || /[\\/]scripts[\\/]start\.js$/i.test(token);
    }
    if (isNodeCli(token, 'ng', packageRunner) && action === 'serve') return true;
    return isNodeCli(token, 'svelte-kit', packageRunner) && action === 'dev';
  }

  if (/^(?:python(?:\d+(?:\.\d+)*)?|flask|uvicorn)$/.test(runtime)) {
    const first = executables[0];
    const python = /^python(?:\d+(?:\.\d+)*)?$/.test(first);
    if (python && executables[1] === '-m' && executables[2] === 'http.server') return true;
    if (python && executables[1] === '-m' && executables[2] === 'flask' && executables[3] === 'run') return true;
    if (python && executables[1] === '-m' && executables[2] === 'uvicorn' && executables.includes('--reload')) return true;
    if (python && scriptName(tokens[1]) === 'manage.py' && executables[2] === 'runserver') return true;
    if (first === 'flask' && executables[1] === 'run') return true;
    return first === 'uvicorn' && executables.includes('--reload');
  }

  if (runtime === 'php') return executables[0] === 'php' && tokens[1] === '-S';
  if (['ruby', 'rails'].includes(runtime)) {
    return (executables[0] === 'rails' && executables[1] === 'server')
      || (executables[0] === 'ruby' && scriptName(tokens[1]) === 'rails' && executables[2] === 'server');
  }
  if (runtime === 'dotnet') return executables[0] === 'dotnet' && ['watch', 'run'].includes(executables[1]);
  if (['mvn', 'maven', 'gradle', 'gradlew'].includes(runtime)) {
    return ['mvn', 'mvnw', 'gradle', 'gradlew'].includes(executables[0])
      && executables[1] === 'spring-boot:run';
  }
  return false;
}

function isLoopbackAddress(address) {
  const normalized = address.replace(/^\[|]$/g, '');
  return (isIP(normalized) === 4 && normalized.split('.')[0] === '127')
    || (isIP(normalized) === 6 && normalized === '::1');
}

export function classifyTermination(listener, {
  selfPid = process.pid,
  parentPid = process.ppid,
} = {}) {
  const pid = Number(listener.pid);
  const processName = listener.processName ?? '';

  if (!Number.isInteger(pid) || pid <= 4) {
    return { canTerminate: false, terminationBlockedReason: 'Processo de sistema ou PID inválido.' };
  }
  if (pid === selfPid || pid === parentPid) {
    return { canTerminate: false, terminationBlockedReason: 'Processo do próprio WebLocal ou processo pai.' };
  }
  if (protectedProcess.test(normalizeProcessName(processName))) {
    return { canTerminate: false, terminationBlockedReason: 'Processo protegido do sistema, Docker ou WSL.' };
  }
  if (listener.isContainer !== undefined && listener.isContainer !== false) {
    return {
      canTerminate: false,
      terminationBlockedReason: listener.isContainer
        ? 'Processo detetado num contentor.'
        : 'Não foi possível excluir que o processo pertença a um contentor.',
    };
  }
  if (listener.ownedByCurrentUser !== true) {
    return { canTerminate: false, terminationBlockedReason: 'Não foi confirmado que o processo pertence ao utilizador atual.' };
  }
  if (!listener.startedAt) {
    return { canTerminate: false, terminationBlockedReason: 'Não foi possível confirmar o início do processo.' };
  }
  if (!listener.commandLine || !isDevelopmentCommand(processName, listener.commandLine)) {
    return { canTerminate: false, terminationBlockedReason: 'Comando de desenvolvimento não reconhecido.' };
  }

  return { canTerminate: true, terminationBlockedReason: null };
}

export function serviceId(listener) {
  const fingerprint = listener.pid == null
    ? [listener.address, listener.port, listener.startedAt ?? ''].join('|')
    : [listener.pid, listener.port, listener.startedAt ?? ''].join('|');
  return createHash('sha256').update(fingerprint).digest('hex');
}

export function probeUrl(url) {
  const target = new URL(url);
  if (!['http:', 'https:'].includes(target.protocol)) {
    throw new Error('Apenas os protocolos HTTP e HTTPS são permitidos.');
  }
  if (!isLoopbackAddress(target.hostname)) {
    throw new Error('Apenas endereços loopback numéricos são permitidos.');
  }
  const client = target.protocol === 'https:' ? https : http;
  const hostname = target.hostname.replace(/^\[|]$/g, '');

  return new Promise((resolve, reject) => {
    let timer;
    let finishResponse;
    const stopTimer = () => clearTimeout(timer);
    const request = client.get(target, {
      ...(target.protocol === 'https:' && { rejectUnauthorized: false }),
      headers: { Accept: 'text/html, application/json;q=0.9, */*;q=0.1' },
    }, (response) => {
      const chunks = [];
      let bytes = 0;
      let finished = false;
      finishResponse = () => {
        if (finished) return;
        finished = true;
        stopTimer();
        const body = Buffer.concat(chunks).toString('utf8');
        const title = body.match(/<title[^>]*>([\s\S]*?)<\/title>/i)?.[1]
          .replace(/\s+/g, ' ').trim().slice(0, 120) || null;
        const contentType = response.headers['content-type'] ?? '';
        resolve({ title, kind: title || /text\/html/i.test(contentType) ? 'page' : 'api' });
      };

      response.on('data', (chunk) => {
        if (bytes >= 64 * 1024) return;
        const remaining = 64 * 1024 - bytes;
        const kept = chunk.subarray(0, remaining);
        chunks.push(kept);
        bytes += kept.length;
        if (bytes === 64 * 1024) {
          finishResponse();
          response.destroy();
        }
      });
      response.once('end', finishResponse);
      response.once('error', finishResponse);
    });

    timer = setTimeout(() => {
      if (finishResponse) {
        finishResponse();
        request.destroy();
      } else {
        request.destroy(new Error('Tempo limite do probe excedido.'));
      }
    }, 750);
    request.once('error', (error) => {
      if (finishResponse) finishResponse();
      else {
        stopTimer();
        reject(error);
      }
    });
  });
}

export async function probeListener(listener, { probe = probeUrl } = {}) {
  const address = listener.address === '*' || listener.address === '0.0.0.0'
    ? '127.0.0.1'
    : listener.address === '::' ? '::1' : listener.address;
  if (!isLoopbackAddress(address)) {
    throw new Error('O listener não está ligado a um endereço loopback.');
  }
  const host = address.includes(':') ? `[${address}]` : address;

  for (const protocol of ['http', 'https']) {
    const url = `${protocol}://${host}:${listener.port}/`;
    try {
      return { ...await probe(url), url, protocol };
    } catch {
      // HTTPS is the single fallback after HTTP fails.
    }
  }

  throw new Error('Serviço local sem resposta HTTP ou HTTPS.');
}

export async function discoverServices({
  enumerate = enumerateListeners,
  probe = probeListener,
  now = () => new Date(),
} = {}) {
  const { listeners, warnings = [] } = await enumerate();
  const outcomes = await Promise.all(listeners.map(async (listener) => {
    try {
      const reachable = await probe(listener);
      const termination = classifyTermination(listener);

      return {
        id: serviceId(listener),
        title: reachable.title,
        kind: reachable.kind,
        url: reachable.url,
        protocol: reachable.protocol,
        port: listener.port,
        pid: listener.pid,
        processName: listener.processName,
        status: 'reachable',
        canTerminate: termination.canTerminate,
        terminationBlockedReason: termination.terminationBlockedReason,
      };
    } catch {
      return null;
    }
  }));

  return {
    scannedAt: now().toISOString(),
    services: outcomes.filter(Boolean),
    warnings,
  };
}
