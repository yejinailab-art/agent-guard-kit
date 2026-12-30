#!/usr/bin/env node
import { main } from '../src/cli.mjs';

// For the guard hook an unexpected crash must block (exit 2), not slip through.
const guarding = process.argv[2] === 'hook' && process.argv[3] === 'guard';
main(process.argv.slice(2)).then((code) => { process.exitCode = code; }, (e) => {
  process.stderr.write(`agent-guard: ${e?.message ?? e}\n`);
  process.exitCode = guarding ? 2 : 1;
});
