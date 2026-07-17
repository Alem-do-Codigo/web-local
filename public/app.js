export function safeLoopbackUrl(value) {
  try {
    const url = new URL(value);
    const hostname = url.hostname.replace(/^\[|]$/g, '');
    const ipv4 = hostname.split('.').map(Number);
    const loopback = hostname === '::1'
      || (ipv4.length === 4 && ipv4[0] === 127 && ipv4.every((part) => (
        Number.isInteger(part) && part >= 0 && part <= 255
      )));

    return ['http:', 'https:'].includes(url.protocol)
      && loopback
      && !url.username
      && !url.password
      ? url.href
      : null;
  } catch {
    return null;
  }
}

const cleanText = (value) => typeof value === 'string' && value.trim() ? value.trim() : null;

export function serviceRowKey(service = {}) {
  const id = cleanText(service.id) ?? '';
  const url = safeLoopbackUrl(service.openUrl ?? service.url) ?? '';
  return id || url ? `${id}␟${url}` : '';
}

export function restoreFocusTarget(target, rows, fallback) {
  let control = target?.element;
  if (!control?.isConnected && target?.rowKey) {
    const row = Array.from(rows ?? [])
      .find((candidate) => candidate.dataset.key === target.rowKey);
    control = row?.querySelector('[data-action="terminate"]');
  }

  const canFocus = (candidate) => candidate?.isConnected
    && !candidate.disabled
    && typeof candidate.focus === 'function';
  if (!canFocus(control)) control = fallback;
  if (canFocus(control)) control.focus({ preventScroll: true });
}

export function serviceViewModel(service = {}, statusOverride = null) {
  const id = cleanText(service.id) ?? '';
  const portNumber = Number(service.port);
  const port = Number.isInteger(portNumber) && portNumber > 0 && portNumber <= 65535
    ? String(portNumber)
    : '—';
  const pidNumber = Number(service.pid);
  const pid = Number.isInteger(pidNumber) && pidNumber > 0 ? pidNumber : null;
  const processName = cleanText(service.processName) ?? 'Processo desconhecido';
  const url = cleanText(service.url) ?? 'URL indisponível';
  const fallbackTitle = service.kind === 'api' ? 'API' : 'Página';
  const reachable = service.status === 'reachable';
  const overrideLabel = cleanText(statusOverride?.label);
  const overrideTone = ['success', 'danger', 'neutral'].includes(statusOverride?.tone)
    ? statusOverride.tone
    : null;

  return {
    id,
    title: cleanText(service.title) ?? `${fallbackTitle} na porta ${port}`,
    url,
    openUrl: safeLoopbackUrl(service.url),
    port,
    pid,
    processName,
    processLabel: pid == null ? processName : `${processName} · PID ${pid}`,
    statusLabel: overrideLabel ?? (reachable ? 'Disponível' : 'Estado desconhecido'),
    statusTone: overrideTone ?? (reachable ? 'success' : 'neutral'),
    canTerminate: service.canTerminate === true && Boolean(id) && pid != null,
    terminationBlockedReason: cleanText(service.terminationBlockedReason)
      ?? 'Este processo não pode ser terminado com segurança.',
  };
}

export function nextSort(current, key) {
  return {
    key,
    direction: current?.key === key && current.direction === 'asc' ? 'desc' : 'asc',
  };
}

export function sortServices(services, sort) {
  if (!['title', 'port', 'processName', 'pid'].includes(sort?.key)) return [...services];
  const direction = sort.direction === 'desc' ? -1 : 1;

  return [...services].sort((left, right) => {
    if (['port', 'pid'].includes(sort.key)) {
      const leftNumber = left[sort.key] == null ? null : Number(left[sort.key]);
      const rightNumber = right[sort.key] == null ? null : Number(right[sort.key]);
      if (!Number.isFinite(leftNumber) && !Number.isFinite(rightNumber)) return 0;
      if (!Number.isFinite(leftNumber)) return 1;
      if (!Number.isFinite(rightNumber)) return -1;
      return direction * (leftNumber - rightNumber);
    }

    const field = sort.key === 'title' ? 'title' : 'processName';
    const leftText = serviceViewModel(left)[field];
    const rightText = serviceViewModel(right)[field];
    return direction * leftText.localeCompare(rightText, 'pt-PT', {
      numeric: true,
      sensitivity: 'base',
    });
  });
}

const POLL_DELAY = 5_000;

const element = (tag, className, text) => {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text != null) node.textContent = text;
  return node;
};

function startApp() {
  const dashboardTitle = document.querySelector('#dashboard-title');
  const count = document.querySelector('#service-count');
  const countLabel = document.querySelector('#service-count-label');
  const refreshState = document.querySelector('#refresh-state');
  const refreshButton = document.querySelector('#refresh-button');
  const refreshSpinner = refreshButton.querySelector('.spinner');
  const sortButtons = Array.from(document.querySelectorAll('[data-sort-key]'));
  const messages = document.querySelector('#messages');
  const tableRegion = document.querySelector('#table-region');
  const tableBody = document.querySelector('#services-body');
  const surfaceState = document.querySelector('#surface-state');
  const dialog = document.querySelector('#terminate-dialog');
  const dialogProcess = document.querySelector('#dialog-process');
  const dialogPid = document.querySelector('#dialog-pid');
  const dialogPort = document.querySelector('#dialog-port');
  const dialogError = document.querySelector('#dialog-error');
  const dialogCancel = document.querySelector('#dialog-cancel');
  const dialogConfirm = document.querySelector('#dialog-confirm');
  const csrfToken = document.querySelector('meta[name="csrf-token"]')?.content ?? '';

  let services = [];
  let warnings = [];
  let scannedAt = null;
  let scanError = null;
  let hasLoaded = false;
  let scanning = false;
  let refreshTimer = null;
  let pendingTermination = null;
  let terminationPending = false;
  let returnFocus = null;
  let sort = { key: null, direction: 'asc' };
  const transientStatuses = new Map();

  const makeButton = (label, action) => {
    const button = element('button', 'button', label);
    button.type = 'button';
    button.addEventListener('click', action);
    return button;
  };

  const statusNode = ({ statusLabel, statusTone }) => {
    const status = element('span', 'status', statusLabel);
    status.dataset.tone = statusTone;
    return status;
  };

  const makeCell = (label, child) => {
    const cell = element('td');
    cell.dataset.label = label;
    cell.append(child);
    return cell;
  };

  function restoreDialogFocus() {
    restoreFocusTarget(returnFocus, tableBody.children, dashboardTitle);
    returnFocus = null;
  }

  function closeDialog() {
    dialog.close();
  }

  function showTerminateDialog(view, serviceId, rowKey, trigger) {
    pendingTermination = { ...view, id: serviceId };
    terminationPending = false;
    returnFocus = { element: trigger, rowKey };
    dialogProcess.textContent = view.processName;
    dialogPid.textContent = view.pid == null ? '—' : String(view.pid);
    dialogPort.textContent = view.port;
    dialogError.hidden = true;
    dialogError.textContent = '';
    dialogCancel.disabled = false;
    dialogConfirm.disabled = false;
    dialog.showModal();
    requestAnimationFrame(() => dialogCancel.focus());
  }

  function makeActions(view, serviceId, rowKey) {
    const actions = element('div', 'actions');
    if (view.openUrl) {
      const open = element('a', 'action-link', 'Abrir');
      open.href = view.openUrl;
      open.target = '_blank';
      open.rel = 'noopener noreferrer';
      open.dataset.action = 'open';
      open.setAttribute('aria-label', `Abrir ${view.title} num novo separador`);
      actions.append(open);
    } else {
      const open = makeButton('Abrir', () => {});
      open.disabled = true;
      open.dataset.action = 'open';
      open.title = 'URL local inválido ou indisponível.';
      open.setAttribute('aria-label', `${open.title} A ação Abrir está desativada.`);
      actions.append(open);
    }

    const terminate = makeButton('Terminar', () => (
      showTerminateDialog(view, serviceId, rowKey, terminate)
    ));
    terminate.dataset.action = 'terminate';
    terminate.disabled = !view.canTerminate;
    if (!view.canTerminate) {
      terminate.title = view.terminationBlockedReason;
      terminate.setAttribute('aria-label', `${view.terminationBlockedReason} A ação Terminar está desativada.`);
    } else {
      terminate.setAttribute('aria-label', `Terminar ${view.title}, PID ${view.pid}`);
    }
    actions.append(terminate);
    return actions;
  }

  function makeRow(service, index) {
    const view = serviceViewModel(service, transientStatuses.get(service.id));
    const rowKey = serviceRowKey(view) || `fallback:${index}`;
    const row = element('tr', 'is-entering');
    row.dataset.key = rowKey;
    row.dataset.serviceId = view.id;
    row.dataset.signature = JSON.stringify(view);
    row.addEventListener('animationend', () => row.classList.remove('is-entering'), { once: true });

    const title = element('span', 'page-title', view.title);
    title.title = view.title;
    const url = element('span', 'url-text', view.url);
    url.title = view.url;
    const port = element('span', 'port-text', view.port);
    const process = element('span', null, view.processName);
    const pid = element('span', 'port-text', view.pid == null ? '—' : String(view.pid));
    const statusCell = makeCell('Estado', statusNode(view));
    statusCell.classList.add('status-cell');

    row.append(
      makeCell('Página', title),
      makeCell('URL', url),
      makeCell('Porta', port),
      makeCell('Processo', process),
      makeCell('PID', pid),
      statusCell,
      makeCell('Ações', makeActions(view, service.id, rowKey)),
    );
    return row;
  }

  function renderRows() {
    const nextRows = sortServices(services, sort).map(makeRow);
    const nextKeys = new Set(nextRows.map((row) => row.dataset.key));
    const currentRows = Array.from(tableBody.children);
    const currentByKey = new Map(currentRows.map((row) => [row.dataset.key, row]));

    for (const row of currentRows) {
      if (!nextKeys.has(row.dataset.key)) {
        row.remove();
      }
    }

    for (const next of nextRows) {
      const current = currentByKey.get(next.dataset.key);
      if (!current) {
        tableBody.append(next);
        continue;
      }
      if (current.dataset.signature !== next.dataset.signature) {
        const activeAction = current.contains(document.activeElement)
          ? document.activeElement.dataset.action
          : null;
        current.replaceChildren(...next.childNodes);
        current.dataset.signature = next.dataset.signature;
        current.dataset.serviceId = next.dataset.serviceId;
        if (activeAction) {
          Array.from(current.querySelectorAll('[data-action]'))
            .find((control) => control.dataset.action === activeAction)
            ?.focus({ preventScroll: true });
        }
      }
      tableBody.append(current);
    }
  }

  function renderSort() {
    for (const button of sortButtons) {
      const active = button.dataset.sortKey === sort.key;
      const direction = active ? sort.direction : null;
      const heading = button.closest('th');
      heading?.setAttribute('aria-sort', direction === 'asc'
        ? 'ascending'
        : direction === 'desc' ? 'descending' : 'none');
      button.querySelector('.sort-indicator').textContent = direction === 'asc'
        ? '↑'
        : direction === 'desc' ? '↓' : '↕';
    }
  }

  function renderMessages() {
    const nodes = [];
    if (scanError) nodes.push(element('p', 'message message-error', scanError));
    for (const warning of warnings) {
      if (typeof warning === 'string' && warning.trim()) {
        nodes.push(element('p', 'message', `Aviso: ${warning.trim()}`));
      }
    }
    messages.replaceChildren(...nodes);
  }

  function retryButton(label) {
    const button = makeButton(label, () => refreshServices());
    button.classList.add('button-primary');
    return button;
  }

  function renderSurface() {
    tableRegion.hidden = services.length === 0;
    renderRows();

    if (services.length > 0) {
      surfaceState.replaceChildren();
      return;
    }
    if (!hasLoaded && scanning) {
      surfaceState.replaceChildren(
        element('span', 'surface-spinner'),
        element('p', null, 'A procurar serviços locais…'),
      );
      return;
    }
    if (scanError) {
      surfaceState.replaceChildren(
        element('h3', null, 'Não foi possível atualizar os serviços'),
        element('p', null, 'A lista será mantida e pode tentar novamente.'),
        retryButton('Tentar novamente'),
      );
      return;
    }
    surfaceState.replaceChildren(
      element('h3', null, 'Nenhum serviço HTTP ou HTTPS encontrado'),
      element('p', null, 'Os serviços TCP sem página web não aparecem nesta lista.'),
      retryButton('Procurar novamente'),
    );
  }

  function renderHeader() {
    count.textContent = hasLoaded ? String(services.length) : '—';
    countLabel.textContent = services.length === 1 ? 'serviço' : 'serviços';
    refreshButton.disabled = scanning;
    refreshSpinner.hidden = !scanning;

    if (scanning) {
      refreshState.textContent = hasLoaded ? 'A atualizar…' : 'A procurar…';
    } else if (scanError) {
      refreshState.textContent = 'Última atualização falhou';
    } else if (scannedAt) {
      const date = new Date(scannedAt);
      refreshState.textContent = Number.isNaN(date.getTime())
        ? 'Atualização concluída'
        : `Atualizado às ${date.toLocaleTimeString('pt-PT', { hour: '2-digit', minute: '2-digit', second: '2-digit' })}`;
    } else {
      refreshState.textContent = 'Ainda sem atualização';
    }
  }

  function render() {
    renderHeader();
    renderMessages();
    renderSurface();
  }

  function scheduleRefresh(delay = POLL_DELAY) {
    clearTimeout(refreshTimer);
    refreshTimer = setTimeout(() => refreshServices(), delay);
  }

  async function refreshServices() {
    if (scanning) return;
    clearTimeout(refreshTimer);
    scanning = true;
    render();

    try {
      const response = await fetch('/api/services', {
        headers: { Accept: 'application/json', 'X-WebLocal-CSRF': csrfToken },
      });
      if (!response.ok) throw new Error(`HTTP ${response.status}`);
      const payload = await response.json();
      if (!payload || !Array.isArray(payload.services) || !Array.isArray(payload.warnings)) {
        throw new Error('Resposta inválida');
      }
      services = payload.services;
      warnings = payload.warnings;
      scannedAt = payload.scannedAt ?? new Date().toISOString();
      scanError = null;
      transientStatuses.clear();
    } catch {
      scanError = 'Não foi possível procurar serviços locais. Tente novamente.';
    } finally {
      hasLoaded = true;
      scanning = false;
      render();
      scheduleRefresh();
    }
  }

  function updateServiceStatus(id, label, tone) {
    transientStatuses.set(id, { label, tone });
    for (const row of tableBody.children) {
      if (row.dataset.serviceId !== id) continue;
          const service = services.find((item) => item.id === id);
          const view = serviceViewModel(service, { label, tone });
          row.querySelector('.status-cell')?.replaceChildren(statusNode(view));
          row.dataset.signature = 'transient';
    }
  }

  async function terminateService() {
    if (!pendingTermination || terminationPending) return;
    const service = pendingTermination;
    terminationPending = true;
    dialogCancel.disabled = true;
    dialogConfirm.disabled = true;
    dialogError.hidden = true;

    try {
      const response = await fetch(`/api/services/${encodeURIComponent(service.id)}/terminate`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-WebLocal-CSRF': csrfToken,
        },
        body: JSON.stringify({}),
      });

      if (response.status === 204) {
        closeDialog();
        updateServiceStatus(service.id, 'Terminado', 'neutral');
        scheduleRefresh(650);
        return;
      }
      if (response.status === 409) {
        closeDialog();
        updateServiceStatus(service.id, 'Processo já terminou', 'neutral');
        scheduleRefresh(650);
        return;
      }
      if (response.status === 403) {
        throw new Error('Ação não autorizada. Atualize a página e tente novamente.');
      }
      throw new Error(`Não foi possível terminar o serviço (HTTP ${response.status}).`);
    } catch (error) {
      dialogError.textContent = error instanceof Error
        ? error.message
        : 'Não foi possível terminar o serviço.';
      dialogError.hidden = false;
    } finally {
      terminationPending = false;
      dialogCancel.disabled = false;
      dialogConfirm.disabled = false;
      if (dialog.open && !dialogError.hidden) {
        dialogCancel.focus({ preventScroll: true });
      }
    }
  }

  refreshButton.addEventListener('click', () => refreshServices());
  for (const button of sortButtons) {
    button.addEventListener('click', () => {
      sort = nextSort(sort, button.dataset.sortKey);
      renderSort();
      renderRows();
    });
  }
  dialogCancel.addEventListener('click', closeDialog);
  dialogConfirm.addEventListener('click', terminateService);
  dialog.addEventListener('cancel', (event) => {
    if (terminationPending) event.preventDefault();
  });
  dialog.addEventListener('close', restoreDialogFocus);
  renderSort();
  refreshServices();
}

if (typeof document !== 'undefined') startApp();
