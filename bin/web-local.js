#!/usr/bin/env node

import { readFile } from 'node:fs/promises';

import { startServer } from '../src/server.js';

const args = new Set(process.argv.slice(2));

if (args.has('--help') || args.has('-h')) {
  console.log(`WebLocal — Todos os serviços locais num só painel.

Uso:
  web-local [opções]

Opções:
  -h, --help       Mostrar esta ajuda
  -v, --version    Mostrar a versão

Ambiente:
  PORT             Porta do painel (predefinição: 7331)`);
} else if (args.has('--version') || args.has('-v')) {
  const packageJson = JSON.parse(
    await readFile(new URL('../package.json', import.meta.url), 'utf8'),
  );
  console.log(packageJson.version);
} else {
  const server = await startServer();
  const { port } = server.address();
  console.log(`WebLocal disponível em http://127.0.0.1:${port}`);
}
