#!/usr/bin/env node

/**
 * Crossfire Proxy runner — spawned as the MCP server wrapper.
 * Delegates to the Python proxy runner.
 */

const { spawn } = require('child_process');
const path = require('path');

const args = process.argv.slice(2);
const mainPy = path.join(__dirname, '..', 'proxy', 'main.py');

const proc = spawn('python', [mainPy, 'proxy', ...args], {
    stdio: 'inherit',
    cwd: process.cwd(),
});

proc.on('exit', (code) => {
    process.exit(code || 0);
});
