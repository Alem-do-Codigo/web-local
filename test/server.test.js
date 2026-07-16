import assert from 'node:assert/strict';
import http from 'node:http';
import { readFile } from 'node:fs/promises';
import test from 'node:test';
import { isAllowedAuthority, resolvePort, startServer } from '../src/server.js';

const csrfToken = '1'.repeat(64);
const serviceId = 'a'.repeat(64);
const securityHeaders = {
  'content-security-policy': "default-src 'self'; base-uri 'none'; connect-src 'self'; img-src 'self'; script-src 'self'; style-src 'self'; object-src 'none'; frame-ancestors 'none'; form-action 'none'",
  'x-content-type-options': 'nosniff',
  'referrer-policy': 'no-referrer',
  'cross-origin-opener-policy': 'same-origin',
  'cross-origin-resource-policy': 'same-origin',
  'cache-control': 'no-store',
};

const closeServer = (server) => new Promise((resolve, reject) => {
  server.close((error) => error ? reject(error) : resolve());
});

const securePost = (port, overrides = {}) => fetch(
  `http://127.0.0.1:${port}/api/services/${serviceId}/terminate`,
  {
    method: 'POST',
    headers: {
      Origin: `http://127.0.0.1:${port}`,
      'Content-Type': 'application/json; charset=utf-8',
      'X-WebLocal-CSRF': csrfToken,
      ...overrides.headers,
    },
    body: overrides.body ?? '{}',
  },
);

const secureGet = (port, overrides = {}) => fetch(
  `http://127.0.0.1:${port}/api/services`,
  {
    ...overrides,
    headers: {
      Accept: 'application/json',
      'X-WebLocal-CSRF': csrfToken,
      ...overrides.headers,
    },
  },
);

test('usa Number(PORT) ou a porta 7331 por defeito', () => {

  assert.equal(resolvePort('8123'), 8123);
  assert.equal(resolvePort('invalid'), 7331);
  assert.equal(resolvePort('0'), 7331);
  assert.equal(resolvePort(undefined), 7331);
});

test('aceita a autoridade HTTP normalizada na porta 80', () => {
  assert.equal(isAllowedAuthority('127.0.0.1', undefined, 80), true);
  assert.equal(isAllowedAuthority('127.0.0.1', 'http://127.0.0.1', 80), true);
  assert.equal(isAllowedAuthority('localhost', 'http://localhost', 80), false);
});

test('exige a porta explícita na autoridade HTTP fora da porta 80', () => {
  assert.equal(isAllowedAuthority('127.0.0.1:7331', 'http://127.0.0.1:7331', 7331), true);
  assert.equal(isAllowedAuthority('127.0.0.1', 'http://127.0.0.1', 7331), false);
  assert.equal(isAllowedAuthority('127.0.0.1:7331', 'http://127.0.0.1', 7331), false);
});

test('serve GET /api/services apenas na interface local com discover injetável', async (context) => {
  const expected = {
    scannedAt: '2026-07-15T10:00:00.000Z',
    services: [],
    warnings: [],
  };
  let discoveryCalls = 0;
  const server = await startServer({
    port: 0,
    csrfToken,
    discover: async () => {
      discoveryCalls += 1;
      return expected;
    },
  });
  context.after(() => new Promise((resolve, reject) => {
    server.close((error) => error ? reject(error) : resolve());
  }));

  const address = server.address();
  assert.equal(address.address, '127.0.0.1');

  const response = await secureGet(address.port);
  assert.equal(response.status, 200);
  assert.equal(response.headers.get('content-type'), 'application/json; charset=utf-8');
  assert.equal(response.headers.get('access-control-allow-origin'), null);
  assert.deepEqual(await response.json(), expected);
  assert.equal(discoveryCalls, 1);
});

test('isola falhas de discovery e serialização e continua operacional', async (context) => {
  const expectedError = {
    error: {
      code: 'DISCOVERY_FAILED',
      message: 'Não foi possível procurar serviços locais.',
    },
  };
  const expectedSuccess = {
    scannedAt: '2026-07-15T11:00:00.000Z',
    services: [],
    warnings: [],
  };
  const circular = {};
  circular.self = circular;
  const outcomes = [
    () => Promise.reject(new Error('detalhe interno')),
    () => circular,
    () => expectedSuccess,
  ];
  const server = await startServer({ port: 0, csrfToken, discover: () => outcomes.shift()() });
  context.after(() => new Promise((resolve, reject) => {
    server.close((error) => error ? reject(error) : resolve());
  }));
  const { port } = server.address();
  const request = () => secureGet(port, {
    signal: AbortSignal.timeout(500),
  });

  for (let attempt = 0; attempt < 2; attempt += 1) {
    const response = await request();
    assert.equal(response.status, 500);
    assert.equal(response.headers.get('content-type'), 'application/json; charset=utf-8');
    assert.deepEqual(await response.json(), expectedError);
  }

  const response = await request();
  assert.equal(response.status, 200);
  assert.deepEqual(await response.json(), expectedSuccess);
});

test('devolve 404 para métodos não suportados', async (context) => {
  const server = await startServer({ port: 0 });
  context.after(() => new Promise((resolve, reject) => {
    server.close((error) => error ? reject(error) : resolve());
  }));
  const { port } = server.address();

  const response = await fetch(`http://127.0.0.1:${port}/api/services`, {
    method: 'POST',
  });

  assert.equal(response.status, 404);
});

test('usa discoverServices como discovery real por defeito', async () => {
  const source = await readFile(new URL('../src/server.js', import.meta.url), 'utf8');

  assert.match(source, /import\s*{\s*discoverServices\s*}\s*from\s*['"]\.\/discovery\.js['"]/);
  assert.match(source, /discover\s*=\s*discoverServices/);
});

test('serve apenas o index e os assets públicos permitidos sem cache', async (context) => {
  const server = await startServer({ port: 0 });
  context.after(() => new Promise((resolve, reject) => {
    server.close((error) => error ? reject(error) : resolve());
  }));
  const { port } = server.address();

  for (const [path, contentType, marker] of [
    ['/', 'text/html; charset=utf-8', '<title>WebLocal</title>'],
    ['/app.js', 'text/javascript; charset=utf-8', 'export'],
    ['/styles.css', 'text/css; charset=utf-8', ':root'],
    ['/favicon.svg', 'image/svg+xml', '<svg'],
  ]) {
    const response = await fetch(`http://127.0.0.1:${port}${path}`);
    assert.equal(response.status, 200, path);
    assert.equal(response.headers.get('content-type'), contentType, path);
    assert.equal(response.headers.get('cache-control'), 'no-store', path);
    assert.match(await response.text(), new RegExp(marker), path);
  }
});

test('não expõe ficheiros fora da allowlist pública', async (context) => {
  const server = await startServer({ port: 0 });
  context.after(() => new Promise((resolve, reject) => {
    server.close((error) => error ? reject(error) : resolve());
  }));
  const { port } = server.address();

  for (const path of [
    '/index.html',
    '/package.json',
    '/..%2fpackage.json',
    '/styles.css/../package.json',
    '/favicon.ico',
  ]) {
    const response = await fetch(`http://127.0.0.1:${port}${path}`);
    assert.equal(response.status, 404, path);
  }
});

test('protege discovery contra GET cross-site sem CSRF antes de iniciar o scan', async (context) => {
  let discoveryCalls = 0;
  const server = await startServer({
    port: 0,
    csrfToken,
    discover: async () => {
      discoveryCalls += 1;
      return { scannedAt: '2026-07-15T12:00:00.000Z', services: [], warnings: [] };
    },
  });
  context.after(() => closeServer(server));
  const { port } = server.address();

  for (const headers of [{}, { 'X-WebLocal-CSRF': 'wrong' }]) {
    const response = await fetch(`http://127.0.0.1:${port}/api/services`, { headers });
    assert.equal(response.status, 403);
    assert.equal((await response.json()).error.code, 'FORBIDDEN');
  }
  assert.equal(discoveryCalls, 0);

  const allowed = await secureGet(port);
  assert.equal(allowed.status, 200);
  assert.equal(discoveryCalls, 1);
});

test('partilha apenas scans concorrentes e liberta o single-flight após sucesso', async (context) => {
  let discoveryCalls = 0;
  let release;
  const pending = new Promise((resolve) => { release = resolve; });
  const payload = { scannedAt: '2026-07-15T12:00:00.000Z', services: [], warnings: [] };
  const server = await startServer({
    port: 0,
    csrfToken,
    discover: async () => {
      discoveryCalls += 1;
      if (discoveryCalls === 1) await pending;
      return payload;
    },
  });
  context.after(() => closeServer(server));
  const { port } = server.address();
  let requestCalls = 0;
  let markRequestsStarted;
  const requestsStarted = new Promise((resolve) => { markRequestsStarted = resolve; });
  server.on('request', () => {
    requestCalls += 1;
    if (requestCalls === 3) markRequestsStarted();
  });

  const concurrent = [secureGet(port), secureGet(port), secureGet(port)];
  await requestsStarted;
  const callsDuringFlight = discoveryCalls;
  release();
  const concurrentResponses = await Promise.all(concurrent);
  assert.deepEqual(concurrentResponses.map(({ status }) => status), [200, 200, 200]);
  await Promise.all(concurrentResponses.map((response) => response.json()));
  assert.equal(callsDuringFlight, 1);

  const later = await secureGet(port);
  assert.equal(later.status, 200);
  await later.json();
  assert.equal(discoveryCalls, 2);
});

test('liberta o single-flight após erro de discovery', async (context) => {
  let discoveryCalls = 0;
  const server = await startServer({
    port: 0,
    csrfToken,
    discover: async () => {
      discoveryCalls += 1;
      if (discoveryCalls === 1) throw new Error('falha interna');
      return { scannedAt: '2026-07-15T12:00:00.000Z', services: [], warnings: [] };
    },
  });
  context.after(() => closeServer(server));
  const { port } = server.address();

  const failed = await secureGet(port);
  assert.equal(failed.status, 500);
  await failed.json();
  const recovered = await secureGet(port);
  assert.equal(recovered.status, 200);
  await recovered.json();
  assert.equal(discoveryCalls, 2);
});

test('injeta um token CSRF no HTML e aplica headers de segurança a todas as respostas', async (context) => {
  const server = await startServer({ port: 0, csrfToken });
  context.after(() => closeServer(server));
  const { port } = server.address();

  for (const path of ['/', '/missing']) {
    const response = await fetch(`http://127.0.0.1:${port}${path}`);
    for (const [name, value] of Object.entries(securityHeaders)) {
      assert.equal(response.headers.get(name), value, `${path}: ${name}`);
    }
    assert.equal(response.headers.get('strict-transport-security'), null);
    assert.equal(response.headers.get('access-control-allow-origin'), null);
    if (path === '/') {
      const html = await response.text();
      assert.match(html, new RegExp(`<meta name="csrf-token" content="${csrfToken}">`));
      assert.doesNotMatch(html, /__WEBLOCAL_CSRF__/);
    }
  }
});

test('gera um token CSRF hexadecimal diferente por instância', async (context) => {
  const servers = await Promise.all([startServer({ port: 0 }), startServer({ port: 0 })]);
  context.after(() => Promise.all(servers.map(closeServer)));
  const tokens = [];
  for (const server of servers) {
    const { port } = server.address();
    const html = await (await fetch(`http://127.0.0.1:${port}/`)).text();
    tokens.push(html.match(/name="csrf-token" content="([a-f0-9]{64})"/)?.[1]);
  }
  assert.equal(tokens.every(Boolean), true);
  assert.notEqual(tokens[0], tokens[1]);
});

test('recusa Host e Origin que não correspondem ao servidor loopback', async (context) => {
  const server = await startServer({ port: 0, csrfToken });
  context.after(() => closeServer(server));
  const { port } = server.address();

  const badHost = await new Promise((resolve, reject) => {
    const request = http.get({
      hostname: '127.0.0.1',
      port,
      path: '/api/services',
      headers: { Host: `localhost:${port}` },
    }, (response) => {
      const chunks = [];
      response.on('data', (chunk) => chunks.push(chunk));
      response.on('end', () => resolve({
        status: response.statusCode,
        json: () => JSON.parse(Buffer.concat(chunks).toString('utf8')),
      }));
    });
    request.on('error', reject);
  });
  assert.equal(badHost.status, 403);
  assert.equal(badHost.json().error.code, 'FORBIDDEN');

  const badOrigin = await fetch(`http://127.0.0.1:${port}/api/services`, {
    headers: { Origin: 'http://evil.invalid' },
  });
  assert.equal(badOrigin.status, 403);
  assert.equal((await badOrigin.json()).error.code, 'FORBIDDEN');
});

test('termina por POST apenas com origem, CSRF, JSON vazio e id exato', async (context) => {
  const calls = [];
  const server = await startServer({
    port: 0,
    csrfToken,
    terminate: async (id) => calls.push(id),
  });
  context.after(() => closeServer(server));
  const { port } = server.address();

  const response = await securePost(port);
  assert.equal(response.status, 204);
  assert.equal(await response.text(), '');
  assert.deepEqual(calls, [serviceId]);
  for (const [name, value] of Object.entries(securityHeaders)) {
    assert.equal(response.headers.get(name), value, name);
  }
});

test('protege o POST contra origem ausente, CSRF inválido e content type incorreto', async (context) => {
  let calls = 0;
  const server = await startServer({
    port: 0,
    csrfToken,
    terminate: async () => { calls += 1; },
  });
  context.after(() => closeServer(server));
  const { port } = server.address();
  const url = `http://127.0.0.1:${port}/api/services/${serviceId}/terminate`;

  const cases = [
    [fetch(url, { method: 'POST', headers: { 'Content-Type': 'application/json', 'X-WebLocal-CSRF': csrfToken }, body: '{}' }), 403],
    [securePost(port, { headers: { 'X-WebLocal-CSRF': 'wrong' } }), 403],
    [securePost(port, { headers: { 'Content-Type': 'text/plain' } }), 400],
  ];
  for (const [pending, status] of cases) {
    const response = await pending;
    assert.equal(response.status, status);
    assert.ok(['FORBIDDEN', 'INVALID_REQUEST'].includes((await response.json()).error.code));
  }
  assert.equal(calls, 0);
});

test('recusa bodies malformados, não vazios ou superiores ao limite', async (context) => {
  let calls = 0;
  const server = await startServer({
    port: 0,
    csrfToken,
    terminate: async () => { calls += 1; },
  });
  context.after(() => closeServer(server));
  const { port } = server.address();

  for (const body of ['', '{', '[]', '{"extra":true}']) {
    const response = await securePost(port, { body });
    assert.equal(response.status, 400, JSON.stringify(body));
    assert.equal((await response.json()).error.code, 'INVALID_REQUEST');
  }
  const oversized = await securePost(port, { body: `{"value":"${'x'.repeat(1024)}"}` });
  assert.equal(oversized.status, 413);
  assert.equal((await oversized.json()).error.code, 'PAYLOAD_TOO_LARGE');
  assert.equal(calls, 0);
});

test('preserva erros públicos de término e oculta falhas inesperadas', async (context) => {
  const outcomes = [
    Object.assign(new Error('interno'), { status: 409, code: 'SERVICE_CHANGED' }),
    Object.assign(new Error('interno'), { status: 503, code: 'REVALIDATION_FAILED' }),
    new Error('segredo'),
  ];
  const server = await startServer({
    port: 0,
    csrfToken,
    terminate: async () => { throw outcomes.shift(); },
  });
  context.after(() => closeServer(server));
  const { port } = server.address();

  for (const [status, code] of [[409, 'SERVICE_CHANGED'], [503, 'REVALIDATION_FAILED'], [500, 'TERMINATION_FAILED']]) {
    const response = await securePost(port);
    assert.equal(response.status, status);
    const payload = await response.json();
    assert.equal(payload.error.code, code);
    assert.doesNotMatch(JSON.stringify(payload), /interno|segredo/);
  }
});
