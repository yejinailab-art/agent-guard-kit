// Settings live in one JSON file. A broken file is never ignored in silence:
// loadConfig returns the defaults plus `error`, and the guard then asks.
import { readFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { join } from 'node:path';
import { DEFAULT_PROTECTED } from './git.mjs';
import { MESSAGES } from './messages.mjs';

export const DEFAULTS = {
  lang: 'ko',
  protectedBranches: DEFAULT_PROTECTED,
  secretFiles: [],
  secretFilesAllow: [],
  builtin: {},
  rules: [],
  onBadInput: 'ask',
  chime: { enabled: true, volume: 0.5, bell: true, quietHours: null, events: { done: true, needs: true, error: true } },
  log: { enabled: true, maxBytes: 5_000_000 },
  redact: { allow: [] },
};

/** Folder for config, log and sounds. */
export function guardHome(env = process.env) {
  if (env.AGENT_GUARD_HOME) return env.AGENT_GUARD_HOME;
  return join(env.XDG_CONFIG_HOME || join(env.HOME || homedir(), '.config'), 'agent-guard');
}

export function loadConfig(env = process.env) {
  const file = join(guardHome(env), 'config.json');
  let text;
  try { text = readFileSync(file, 'utf8'); } catch (e) {
    return e.code === 'ENOENT' ? { ...DEFAULTS, error: null, file } : { ...DEFAULTS, error: e.code ?? 'read error', file };
  }
  try { return { ...normalize(JSON.parse(text.replace(/^\uFEFF/, ''))), error: null, file }; } catch (e) {
    return { ...DEFAULTS, error: String(e.message).slice(0, 160), file };
  }
}

const strings = (v, name) => {
  if (!Array.isArray(v) || v.some((x) => typeof x !== 'string')) throw new Error(`${name} must be a list of strings`);
  return v;
};
const oneOf = (v, list, name) => { if (!list.includes(v)) throw new Error(`${name} must be one of ${list.join(', ')}`); return v; };

export function normalize(raw) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) throw new Error('config must be an object');
  for (const k of Object.keys(raw)) if (!(k in DEFAULTS) && k !== '$schema') throw new Error(`unknown setting "${k}"`);
  const c = { ...DEFAULTS, ...raw, chime: { ...DEFAULTS.chime, ...raw.chime }, log: { ...DEFAULTS.log, ...raw.log }, redact: { ...DEFAULTS.redact, ...raw.redact } };
  c.chime.events = { ...DEFAULTS.chime.events, ...raw.chime?.events };
  oneOf(c.lang, ['ko', 'en'], 'lang');
  oneOf(c.onBadInput, ['ask', 'deny'], 'onBadInput');
  for (const k of ['protectedBranches', 'secretFiles', 'secretFilesAllow']) strings(c[k], k);
  strings(c.redact.allow, 'redact.allow');
  for (const [id, v] of Object.entries(c.builtin)) {
    if (!(id in MESSAGES)) throw new Error(`builtin: unknown rule "${id}"`);
    oneOf(v, ['off', 'ask', 'deny'], `builtin.${id}`);
  }
  const q = c.chime.quietHours;
  if (q && !(/^([01]\d|2[0-3]):[0-5]\d$/.test(q.from) && /^([01]\d|2[0-3]):[0-5]\d$/.test(q.to))) throw new Error('chime.quietHours needs from and to as "HH:MM"');
  if (typeof c.chime.volume !== 'number' || c.chime.volume < 0 || c.chime.volume > 1) throw new Error('chime.volume must be 0 to 1');
  if (!Array.isArray(c.rules)) throw new Error('rules must be a list');
  c.rules = c.rules.map((r, i) => {
    const at = `rules[${i}]`;
    if (!r || typeof r !== 'object') throw new Error(`${at} must be an object`);
    for (const k of Object.keys(r)) if (!['id', 'program', 'args', 'regex', 'action', 'reason'].includes(k)) throw new Error(`${at}: unknown key "${k}"`);
    oneOf(r.action, ['ask', 'deny', 'allow'], `${at}.action`);
    if (!r.program && !r.args && !r.regex) throw new Error(`${at} needs program, args or regex`);
    if (r.program) strings([].concat(r.program), `${at}.program`);
    if (r.args) strings([].concat(r.args), `${at}.args`);
    let regex = null;
    if (r.regex) { try { regex = new RegExp(r.regex); } catch { throw new Error(`${at}.regex is not valid`); } }
    return { ...r, id: String(r.id ?? i + 1), regex };
  });
  return c;
}
