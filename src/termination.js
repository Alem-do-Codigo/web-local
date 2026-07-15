import { classifyTermination, serviceId } from './discovery.js';
import { enumerateListeners } from './listeners.js';

const publicError = (status, code, message) => Object.assign(new Error(message), { status, code });

export async function terminateService(id, {
  enumerate = enumerateListeners,
  kill = process.kill,
} = {}) {
  if (!/^[a-f0-9]{64}$/i.test(id)) {
    throw publicError(400, 'INVALID_SERVICE_ID', 'O identificador do serviço é inválido.');
  }

  const { listeners = [], warnings = [] } = await enumerate();
  const listener = listeners.find((candidate) => serviceId(candidate) === id.toLowerCase());
  if (!listener) {
    if (warnings.length > 0) {
      throw publicError(503, 'REVALIDATION_FAILED', 'Não foi possível revalidar o serviço local.');
    }
    throw publicError(409, 'SERVICE_CHANGED', 'O serviço local já não corresponde ao processo detetado.');
  }

  if (!listener.startedAt || !classifyTermination(listener).canTerminate) {
    throw publicError(403, 'TERMINATION_FORBIDDEN', 'Este processo não pode ser terminado pelo WebLocal.');
  }

  try {
    kill(listener.pid, 'SIGTERM');
  } catch (error) {
    if (error?.code === 'ESRCH') {
      throw publicError(409, 'SERVICE_CHANGED', 'O serviço local já não corresponde ao processo detetado.');
    }
    if (error?.code === 'EPERM' || error?.code === 'EACCES') {
      throw publicError(403, 'TERMINATION_FORBIDDEN', 'Este processo não pode ser terminado pelo WebLocal.');
    }
    throw publicError(500, 'TERMINATION_FAILED', 'Não foi possível terminar o processo local.');
  }
}
