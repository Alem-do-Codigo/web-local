import assert from 'node:assert/strict';
import test from 'node:test';
import { serviceId } from '../src/discovery.js';
import { terminateService } from '../src/termination.js';

const listener = {
  address: '127.0.0.1',
  port: 5173,
  pid: 4120,
  processName: 'node',
  commandLine: 'node C:/app/node_modules/vite/bin/vite.js',
  startedAt: '2026-07-15T09:10:11.000Z',
  ownedByCurrentUser: true,
};

test('revalida e envia SIGTERM uma única vez ao processo identificado', async () => {
  let enumerations = 0;
  const kills = [];

  await terminateService(serviceId(listener).toUpperCase(), {
    enumerate: async () => {
      enumerations += 1;
      return { listeners: [listener], warnings: [] };
    },
    kill: (...args) => kills.push(args),
  });

  assert.equal(enumerations, 1);
  assert.deepEqual(kills, [[4120, 'SIGTERM']]);
});

const expectPublicError = async (promise, status, code) => assert.rejects(
  promise,
  (error) => error.status === status && error.code === code,
);

test('recusa identificadores inválidos antes de enumerar', async () => {
  let enumerated = false;
  await expectPublicError(terminateService('not-an-id', {
    enumerate: async () => {
      enumerated = true;
      return { listeners: [], warnings: [] };
    },
  }), 400, 'INVALID_SERVICE_ID');
  assert.equal(enumerated, false);
});

test('distingue falha de revalidação de serviço alterado', async () => {
  const id = serviceId(listener);
  await expectPublicError(terminateService(id, {
    enumerate: async () => ({ listeners: [], warnings: ['lsof indisponível'] }),
  }), 503, 'REVALIDATION_FAILED');
  await expectPublicError(terminateService(id, {
    enumerate: async () => ({ listeners: [], warnings: [] }),
  }), 409, 'SERVICE_CHANGED');
});

test('recusa processos sem início confirmado ou sem comando reconhecido', async () => {
  for (const candidate of [
    { ...listener, startedAt: null },
    { ...listener, commandLine: 'node server.js' },
  ]) {
    await expectPublicError(terminateService(serviceId(candidate), {
      enumerate: async () => ({ listeners: [candidate], warnings: [] }),
    }), 403, 'TERMINATION_FORBIDDEN');
  }
});

test('mapeia erros do sistema sem expor detalhes internos', async () => {
  for (const [systemCode, status, code] of [
    ['ESRCH', 409, 'SERVICE_CHANGED'],
    ['EPERM', 403, 'TERMINATION_FORBIDDEN'],
    ['EACCES', 403, 'TERMINATION_FORBIDDEN'],
    ['EUNKNOWN', 500, 'TERMINATION_FAILED'],
  ]) {
    let calls = 0;
    await expectPublicError(terminateService(serviceId(listener), {
      enumerate: async () => ({ listeners: [listener], warnings: [] }),
      kill: () => {
        calls += 1;
        throw Object.assign(new Error('segredo interno'), { code: systemCode });
      },
    }), status, code);
    assert.equal(calls, 1);
  }
});
