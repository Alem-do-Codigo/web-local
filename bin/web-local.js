#!/usr/bin/env node

import { startServer } from '../src/server.js';

const server = await startServer();
const { port } = server.address();
console.log(`WebLocal disponível em http://127.0.0.1:${port}`);
