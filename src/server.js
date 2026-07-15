import http from 'node:http';
import { randomBytes, timingSafeEqual } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { discoverServices } from './discovery.js';
import { terminateService } from './termination.js';

export const resolvePort = (port = process.env.PORT) => Number(port) || 7331;

const contentSecurityPolicy = "default-src 'self'; base-uri 'none'; connect-src 'self'; img-src 'self'; script-src 'self'; style-src 'self'; object-src 'none'; frame-ancestors 'none'; form-action 'none'";
const securityHeaders = {
  'Content-Security-Policy': contentSecurityPolicy,
  'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': 'no-referrer',
  'Cross-Origin-Opener-Policy': 'same-origin',
  'Cross-Origin-Resource-Policy': 'same-origin',
  'Cache-Control': 'no-store',
};

const publicMessages = {
  DISCOVERY_FAILED: 'Não foi possível procurar serviços locais.',
  INVALID_SERVICE_ID: 'O identificador do serviço é inválido.',
  TERMINATION_FORBIDDEN: 'Este processo não pode ser terminado pelo WebLocal.',
  SERVICE_CHANGED: 'O serviço local já não corresponde ao processo detetado.',
  REVALIDATION_FAILED: 'Não foi possível revalidar o serviço local.',
  TERMINATION_FAILED: 'Não foi possível terminar o processo local.',
  INVALID_REQUEST: 'O pedido não é válido.',
  FORBIDDEN: 'O pedido não é permitido.',
  PAYLOAD_TOO_LARGE: 'O corpo do pedido excede o limite permitido.',
  NOT_FOUND: 'O recurso pedido não existe.',
  INTERNAL_ERROR: 'Ocorreu um erro interno no WebLocal.',
};

const publicFiles = new Map([
  ['/', {
    path: new URL('../public/index.html', import.meta.url),
    contentType: 'text/html; charset=utf-8',
  }],
  ['/app.js', {
    path: new URL('../public/app.js', import.meta.url),
    contentType: 'text/javascript; charset=utf-8',
  }],
  ['/styles.css', {
    path: new URL('../public/styles.css', import.meta.url),
    contentType: 'text/css; charset=utf-8',
  }],
  ['/favicon.svg', {
    path: new URL('../public/favicon.svg', import.meta.url),
    contentType: 'image/svg+xml',
  }],
]);

function send(response, status, body = '', headers = {}) {
  response.writeHead(status, { ...securityHeaders, ...headers });
  response.end(body);
}

function sendError(response, status, code) {
  send(response, status, JSON.stringify({
    error: { code, message: publicMessages[code] ?? publicMessages.TERMINATION_FAILED },
  }), { 'Content-Type': 'application/json; charset=utf-8' });
}

function tokenMatches(expected, supplied) {
  if (typeof supplied !== 'string') return false;
  const left = Buffer.from(expected);
  const right = Buffer.from(supplied);
  return left.length === right.length && timingSafeEqual(left, right);
}

function readBody(request) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    let settled = false;
    const finish = (callback, value) => {
      if (settled) return;
      settled = true;
      callback(value);
    };

    request.on('data', (chunk) => {
      size += chunk.length;
      if (size > 1024) {
        finish(reject, Object.assign(new Error(), { status: 413, code: 'PAYLOAD_TOO_LARGE' }));
        request.resume();
        return;
      }
      chunks.push(chunk);
    });
    request.once('end', () => finish(resolve, Buffer.concat(chunks).toString('utf8')));
    request.once('aborted', () => finish(reject, new Error('aborted')));
    request.once('error', (error) => finish(reject, error));
  });
}

export function isAllowedAuthority(host, origin, localPort) {
  const expectedHost = localPort === 80 ? '127.0.0.1' : `127.0.0.1:${localPort}`;
  return host === expectedHost && (origin === undefined || origin === `http://${expectedHost}`);
}

export function createServer({
  discover = discoverServices,
  terminate = terminateService,
  csrfToken = randomBytes(32).toString('hex'),
} = {}) {
  let discoveryInFlight = null;
  const scan = () => {
    if (!discoveryInFlight) {
      discoveryInFlight = Promise.resolve().then(discover).finally(() => {
        discoveryInFlight = null;
      });
    }
    return discoveryInFlight;
  };

  return http.createServer(async (request, response) => {
    const host = request.headers.host;
    const origin = request.headers.origin;
    if (!isAllowedAuthority(host, origin, request.socket.localPort)) {
      sendError(response, 403, 'FORBIDDEN');
      return;
    }

    if (request.method === 'GET') {
      const publicFile = publicFiles.get(request.url);
      if (publicFile) {
        try {
          let body = await readFile(publicFile.path);
          if (request.url === '/') {
            body = body.toString('utf8').replace('__WEBLOCAL_CSRF__', csrfToken);
          }
          send(response, 200, body, { 'Content-Type': publicFile.contentType });
        } catch {
          sendError(response, 500, 'INTERNAL_ERROR');
        }
        return;
      }

      if (request.url === '/api/services') {
        if (!tokenMatches(csrfToken, request.headers['x-weblocal-csrf'])) {
          sendError(response, 403, 'FORBIDDEN');
          return;
        }
        try {
          const body = JSON.stringify(await scan());
          send(response, 200, body, { 'Content-Type': 'application/json; charset=utf-8' });
        } catch {
          sendError(response, 500, 'DISCOVERY_FAILED');
        }
        return;
      }
    }

    const terminationMatch = request.method === 'POST'
      && request.url?.match(/^\/api\/services\/([a-f0-9]{64})\/terminate$/i);
    if (!terminationMatch) {
      sendError(response, 404, 'NOT_FOUND');
      return;
    }

    if (origin === undefined || !tokenMatches(csrfToken, request.headers['x-weblocal-csrf'])) {
      sendError(response, 403, 'FORBIDDEN');
      return;
    }
    if (request.headers['content-type']?.split(';', 1)[0].trim().toLowerCase() !== 'application/json') {
      sendError(response, 400, 'INVALID_REQUEST');
      return;
    }

    try {
      const rawBody = await readBody(request);
      const body = JSON.parse(rawBody);
      if (body === null || Array.isArray(body) || typeof body !== 'object' || Object.keys(body).length !== 0) {
        sendError(response, 400, 'INVALID_REQUEST');
        return;
      }
      await terminate(terminationMatch[1]);
      send(response, 204);
    } catch (error) {
      const allowed = new Map([
        [400, ['INVALID_SERVICE_ID']],
        [403, ['TERMINATION_FORBIDDEN']],
        [409, ['SERVICE_CHANGED']],
        [413, ['PAYLOAD_TOO_LARGE']],
        [503, ['REVALIDATION_FAILED']],
      ]);
      const code = allowed.get(error?.status)?.includes(error?.code)
        ? error.code
        : error?.status === 413 ? 'PAYLOAD_TOO_LARGE' : null;
      if (code) sendError(response, error.status, code);
      else if (error instanceof SyntaxError) sendError(response, 400, 'INVALID_REQUEST');
      else sendError(response, 500, 'TERMINATION_FAILED');
    }
  });
}

export function startServer({ discover, terminate, csrfToken, port = resolvePort() } = {}) {
  const server = createServer({ discover, terminate, csrfToken });

  return new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(port, '127.0.0.1', () => {
      server.off('error', reject);
      resolve(server);
    });
  });
}
