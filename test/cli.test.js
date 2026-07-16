import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

const cli = fileURLToPath(new URL('../bin/web-local.js', import.meta.url));
const { version } = JSON.parse(
  readFileSync(new URL('../package.json', import.meta.url), 'utf8'),
);

function runCli(flag) {
  return spawnSync(process.execPath, [cli, flag], {
    encoding: 'utf8',
    timeout: 5_000,
  });
}

test('mostra ajuda e termina sem iniciar o servidor', () => {
  for (const flag of ['--help', '-h']) {
    const result = runCli(flag);

    assert.equal(result.status, 0);
    assert.match(result.stdout, /Uso:\s+web-local \[opções\]/);
    assert.match(result.stdout, /--version/);
  }
});

test('mostra a versão do pacote e termina sem iniciar o servidor', () => {
  for (const flag of ['--version', '-v']) {
    const result = runCli(flag);

    assert.equal(result.status, 0);
    assert.equal(result.stdout, `${version}\n`);
  }
});
