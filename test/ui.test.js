import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import test from 'node:test';
import * as app from '../public/app.js';

test('aceita apenas URLs HTTP(S) com hostname loopback numérico', () => {
  assert.equal(typeof app.safeLoopbackUrl, 'function');

  assert.equal(
    app.safeLoopbackUrl('http://127.0.0.1:5173/path'),
    'http://127.0.0.1:5173/path',
  );
  assert.equal(
    app.safeLoopbackUrl('https://[::1]:4321/'),
    'https://[::1]:4321/',
  );

  for (const value of [
    'http://localhost:3000/',
    'http://admin@127.0.0.1:3000/',
    'http://admin:secret@[::1]:3000/',
    'http://192.0.2.1:3000/',
    'https://example.com/',
    'file:///tmp/app.html',
    'javascript:alert(1)',
    'não é uma URL',
    null,
  ]) {
    assert.equal(app.safeLoopbackUrl(value), null, String(value));
  }
});

test('compõe a key visual com id e URL segura para distinguir dual-stack', () => {
  assert.equal(typeof app.serviceRowKey, 'function');

  const ipv4 = app.serviceRowKey({
    id: 'same-process',
    url: 'http://127.0.0.1:5173/',
  });
  const ipv6 = app.serviceRowKey({
    id: 'same-process',
    url: 'http://[::1]:5173/',
  });

  assert.notEqual(ipv4, ipv6);
  assert.match(ipv4, /^same-process.+http:\/\/127\.0\.0\.1:5173\/$/);
  assert.match(ipv6, /^same-process.+http:\/\/\[::1\]:5173\/$/);
  assert.equal(app.serviceRowKey({ id: 'unsafe', url: 'https://example.com/' }), 'unsafe␟');
  assert.equal(app.serviceRowKey({}), '');
});

test('normaliza um serviço num view model com fallbacks legíveis', () => {
  assert.equal(typeof app.serviceViewModel, 'function');

  const view = app.serviceViewModel({
    id: 'service-1',
    title: null,
    kind: 'api',
    url: 'http://127.0.0.1:5173/',
    port: 5173,
    pid: null,
    processName: null,
    status: 'reachable',
    canTerminate: false,
    terminationBlockedReason: null,
  });

  assert.deepEqual(view, {
    id: 'service-1',
    title: 'API na porta 5173',
    url: 'http://127.0.0.1:5173/',
    openUrl: 'http://127.0.0.1:5173/',
    port: '5173',
    pid: null,
    processName: 'Processo desconhecido',
    processLabel: 'Processo desconhecido',
    statusLabel: 'Disponível',
    statusTone: 'success',
    canTerminate: false,
    terminationBlockedReason: 'Este processo não pode ser terminado com segurança.',
  });
});

test('desativa ações quando faltam dados seguros e aceita estado transitório', () => {
  const view = app.serviceViewModel({
    id: '',
    title: '  Aplicação local  ',
    url: 'https://example.com/',
    port: 'inválida',
    pid: -1,
    processName: '  node  ',
    canTerminate: true,
  }, { label: 'Processo já terminou', tone: 'neutral' });

  assert.equal(view.title, 'Aplicação local');
  assert.equal(view.url, 'https://example.com/');
  assert.equal(view.openUrl, null);
  assert.equal(view.port, '—');
  assert.equal(view.pid, null);
  assert.equal(view.processLabel, 'node');
  assert.equal(view.statusLabel, 'Processo já terminou');
  assert.equal(view.statusTone, 'neutral');
  assert.equal(view.canTerminate, false);
});

test('ordena serviços pelas colunas suportadas sem alterar a lista original', () => {
  assert.equal(typeof app.sortServices, 'function');
  assert.equal(typeof app.nextSort, 'function');

  const services = [
    { title: 'Zeta', port: 3000, processName: 'python', pid: 6784 },
    { title: 'Álgebra', port: 80, processName: 'wslrelay', pid: 20876 },
    { title: 'Beta', port: 5173, processName: 'node', pid: 4 },
  ];

  assert.deepEqual(
    app.sortServices(services, { key: 'title', direction: 'asc' }).map(({ title }) => title),
    ['Álgebra', 'Beta', 'Zeta'],
  );
  assert.deepEqual(
    app.sortServices(services, { key: 'port', direction: 'desc' }).map(({ port }) => port),
    [5173, 3000, 80],
  );
  assert.deepEqual(
    app.sortServices(services, { key: 'processName', direction: 'asc' })
      .map(({ processName }) => processName),
    ['node', 'python', 'wslrelay'],
  );
  assert.deepEqual(
    app.sortServices(services, { key: 'pid', direction: 'desc' }).map(({ pid }) => pid),
    [20876, 6784, 4],
  );
  assert.deepEqual(services.map(({ title }) => title), ['Zeta', 'Álgebra', 'Beta']);
  assert.deepEqual(app.nextSort({ key: null, direction: 'asc' }, 'title'), {
    key: 'title', direction: 'asc',
  });
  assert.deepEqual(app.nextSort({ key: 'title', direction: 'asc' }, 'title'), {
    key: 'title', direction: 'desc',
  });
});

test('recupera o foco do botão substituído pela atualização da tabela', () => {
  assert.equal(typeof app.restoreFocusTarget, 'function');

  let originalFocuses = 0;
  let replacementFocuses = 0;
  let fallbackFocuses = 0;
  const original = {
    isConnected: false,
    disabled: false,
    focus() { originalFocuses += 1; },
  };
  const replacement = {
    isConnected: true,
    disabled: false,
    focus(options) {
      assert.deepEqual(options, { preventScroll: true });
      replacementFocuses += 1;
    },
  };
  const fallback = {
    isConnected: true,
    disabled: false,
    focus() { fallbackFocuses += 1; },
  };
  const rows = [{
    dataset: { key: 'service-1␟http://127.0.0.1:5173/' },
    querySelector(selector) {
      assert.equal(selector, '[data-action="terminate"]');
      return replacement;
    },
  }];

  app.restoreFocusTarget({
    element: original,
    rowKey: 'service-1␟http://127.0.0.1:5173/',
  }, rows, fallback);

  assert.equal(originalFocuses, 0);
  assert.equal(replacementFocuses, 1);
  assert.equal(fallbackFocuses, 0);
});

test('usa o título estável quando a ação já não pode receber foco', () => {
  let disabledFocuses = 0;
  let fallbackFocuses = 0;
  const disabledReplacement = {
    isConnected: true,
    disabled: true,
    focus() { disabledFocuses += 1; },
  };
  const fallback = {
    isConnected: true,
    disabled: false,
    focus(options) {
      assert.deepEqual(options, { preventScroll: true });
      fallbackFocuses += 1;
    },
  };

  app.restoreFocusTarget({ element: { isConnected: false }, rowKey: 'service-1' }, [{
    dataset: { key: 'service-1' },
    querySelector: () => disabledReplacement,
  }], fallback);

  assert.equal(disabledFocuses, 0);
  assert.equal(fallbackFocuses, 1);
});

test('HTML define a superfície acessível e assets locais sem código inline', async () => {
  const html = await readFile(new URL('../public/index.html', import.meta.url), 'utf8');

  assert.match(html, /<meta name="csrf-token" content="__WEBLOCAL_CSRF__">/);
  assert.match(html, /<h1 id="dashboard-title" tabindex="-1">WebLocal<\/h1>/);
  assert.match(html, /Todos os serviços locais num só painel\./);
  assert.match(html, /Página[\s\S]*URL[\s\S]*Porta[\s\S]*Processo[\s\S]*PID[\s\S]*Estado[\s\S]*Ações/);
  assert.doesNotMatch(html, /<th[^>]*>Processo \/ PID<\/th>/);
  assert.match(html, /<th[^>]*id="title-heading"[^>]*aria-sort="none"[\s\S]*data-sort-key="title"/);
  assert.match(html, /<th[^>]*id="port-heading"[^>]*aria-sort="none"[\s\S]*data-sort-key="port"/);
  assert.match(html, /<th[^>]*id="process-heading"[^>]*aria-sort="none"[\s\S]*data-sort-key="processName"/);
  assert.match(html, /<th[^>]*id="pid-heading"[^>]*aria-sort="none"[\s\S]*data-sort-key="pid"/);
  assert.match(html, /<dialog[^>]*id="terminate-dialog"/);
  assert.match(html, /<script type="module" src="\/app\.js"><\/script>/);
  assert.match(html, /<link rel="stylesheet" href="\/styles\.css">/);
  assert.match(html, /<link rel="icon" href="\/favicon\.svg" type="image\/svg\+xml">/);
  assert.doesNotMatch(html, /<(?:script|style)(?![^>]*\bsrc=)[^>]*>[^<]+/i);
  assert.doesNotMatch(html, /\son[a-z]+\s*=|\sstyle\s*=/i);
  assert.doesNotMatch(html, /(?:src|href)="https?:\/\//i);
});

test('cliente usa DOM seguro, polling sequencial e cobre terminação', async () => {
  const source = (await readFile(new URL('../public/app.js', import.meta.url), 'utf8'))
    .replace(/\r\n/g, '\n');
  const css = await readFile(new URL('../public/styles.css', import.meta.url), 'utf8');

  assert.match(source, /fetch\(['"]\/api\/services['"]/);
  assert.match(source, /fetch\(['"]\/api\/services['"][\s\S]*?['"]X-WebLocal-CSRF['"]\s*:\s*csrfToken/);
  assert.match(source, /setTimeout/);
  assert.doesNotMatch(source, /setInterval/);
  assert.match(source, /replaceChildren/);
  assert.match(source, /Array\.from\(tableBody\.children\)/);
  assert.match(source, /dataset\.signature/);
  assert.match(source, /function updateServiceStatus[\s\S]*?row\.dataset\.signature\s*=\s*['"]transient['"]/);
  assert.match(source, /document\.activeElement/);
  assert.match(source, /dataset\.action/);
  assert.match(source, /focus\(\{\s*preventScroll:\s*true\s*}\)/);
  assert.match(source, /document\.querySelector\(['"]#dashboard-title['"]\)/);
  assert.match(source, /restoreFocusTarget\(returnFocus, tableBody\.children, dashboardTitle\)/);
  assert.match(source, /addEventListener\(['"]cancel['"][\s\S]*?preventDefault\(\)/);
  const closeDialogSource = source.match(/function closeDialog\(\) \{([\s\S]*?)\n  \}/)?.[1] ?? '';
  assert.match(closeDialogSource, /dialog\.close\(\)/);
  assert.doesNotMatch(closeDialogSource, /restoreDialogFocus/);
  assert.match(source, /dialog\.addEventListener\(['"]close['"], restoreDialogFocus\)/);
  assert.match(source, /terminationPending/);
  const terminateSource = source.match(
    /async function terminateService\(\) \{[\s\S]*?\n  }\n\n  refreshButton/,
  )?.[0] ?? '';
  const catchSource = terminateSource.match(/catch \(error\) \{([\s\S]*?)\n    } finally/)?.[1] ?? '';
  assert.ok(catchSource);
  assert.doesNotMatch(catchSource, /dialogCancel\.focus\(/);
  assert.match(source, /finally \{[\s\S]*?dialogCancel\.disabled = false;[\s\S]*?dialogConfirm\.disabled = false;[\s\S]*?dialog\.open[\s\S]*?dialogCancel\.focus\(\{ preventScroll: true }\)/);
  assert.doesNotMatch(source, /REMOVE_DELAY|is-leaving/);
  assert.match(source, /createElement/);
  assert.match(source, /textContent/);
  assert.doesNotMatch(source, /innerHTML|insertAdjacentHTML|\beval\s*\(/);
  assert.match(source, /method:\s*['"]POST['"]/);
  assert.match(source, /['"]X-WebLocal-CSRF['"]/);
  assert.match(source, /response\.status\s*===\s*204/);
  assert.match(source, /response\.status\s*===\s*403/);
  assert.match(source, /response\.status\s*===\s*409/);
  assert.match(css, /prefers-reduced-motion:\s*reduce/);
  assert.match(css, /min-(?:block-)?size:\s*44px|min-height:\s*44px/);
  assert.doesNotMatch(css, /thead\s*{[^}]*display:\s*none/s);
  assert.match(css, /@media \(max-width: 760px\)[\s\S]*thead\s*{[^}]*position:\s*absolute/s);
  assert.doesNotMatch(css, /is-leaving|row-out/);
});
