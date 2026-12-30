// Local JSONL log. Nothing is sent anywhere. Commands are redacted first,
// and commands that passed are counted without their text.
import { appendFileSync, closeSync, fstatSync, mkdirSync, openSync, readSync, renameSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { guardHome } from './config.mjs';

export const logFile = (env = process.env) => join(guardHome(env), 'log.jsonl');

/** Best effort: a full disk must not change a guard decision. */
export function appendLog(entry, config, env = process.env) {
  if (!config.log?.enabled) return false;
  try {
    const file = logFile(env);
    mkdirSync(guardHome(env), { recursive: true, mode: 0o700 });
    try { if (statSync(file).size > config.log.maxBytes) renameSync(file, `${file}.1`); } catch { /* no file yet */ }
    appendFileSync(file, `${JSON.stringify(entry)}\n`, { mode: 0o600 });
    return true;
  } catch { return false; }
}

/** Parsed entries, newest last. `tail` limits how many bytes are read. */
export function readLog(file, tail = Infinity) {
  let fd;
  try { fd = openSync(file, 'r'); } catch { return { entries: [], broken: 0, cut: false }; }
  try {
    const { size } = fstatSync(fd);
    const len = Math.min(size, tail);
    const buf = Buffer.alloc(len);
    readSync(fd, buf, 0, len, size - len);
    const lines = buf.toString('utf8').split('\n');
    const cut = len < size;
    if (cut) lines.shift();
    const entries = [];
    let broken = 0;
    for (const line of lines) {
      if (!line.trim()) continue;
      try {
        const e = JSON.parse(line);
        if (e && typeof e === 'object' && typeof e.decision === 'string') entries.push(e); else broken++;
      } catch { broken++; }
    }
    return { entries, broken, cut };
  } finally { closeSync(fd); }
}
