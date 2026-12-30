// Adds our hooks to a Claude Code settings.json and takes them out again.
// Rules: never touch entries that are not ours, never write over a file we
// could not parse, always make a backup before a write.
import { chmodSync, copyFileSync, existsSync, mkdirSync, readFileSync, realpathSync, renameSync, statSync, writeFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { basename, dirname, join } from 'node:path';
import { guardHome } from './config.mjs';

const BIN = 'agent-guard.mjs';
const NOTIFY = 'permission_prompt|elicitation_dialog|elicitation_url_dialog|agent_needs_input|quota_auto_resume_stale';

export function settingsPath({ scope = 'user', cwd = process.cwd(), env = process.env } = {}) {
  if (scope === 'project') return join(cwd, '.claude', 'settings.json');
  if (scope === 'local') return join(cwd, '.claude', 'settings.local.json');
  return join(env.CLAUDE_CONFIG_DIR || join(env.HOME || homedir(), '.claude'), 'settings.json');
}

/** The entries we add. `bin` is the absolute path of bin/agent-guard.mjs. */
export function ourHooks(bin, { node = 'node', parts = ['guard', 'chime'] } = {}) {
  const run = (what, extra) => ({ type: 'command', command: node, args: [bin, 'hook', what], ...extra });
  const hooks = {};
  if (parts.includes('guard')) {
    // onFailure "block": if the hook itself cannot run, the call is not let through.
    // Monitor runs shell commands too; naming it covers versions where a Bash matcher does not.
    hooks.PreToolUse = [{ matcher: 'Bash|PowerShell|Monitor|Read|Grep', hooks: [run('guard', { timeout: 10, onFailure: 'block' })] }];
  }
  if (parts.includes('chime')) {
    hooks.Stop = [{ hooks: [run('chime', { timeout: 5 })] }];
    hooks.StopFailure = [{ hooks: [run('chime', { timeout: 5 })] }];
    hooks.Notification = [{ matcher: NOTIFY, hooks: [run('chime', { timeout: 5 })] }];
  }
  return hooks;
}

const isOurs = (h) => h?.type === 'command' && Array.isArray(h.args) && h.args[1] === 'hook' && basename(String(h.args[0]).replace(/\\/g, '/')) === BIN;
const isOurStatus = (s) => typeof s?.command === 'string' && s.command.includes(BIN) && /\bstatusline\b/.test(s.command);

/** Remove our entries. Only containers that we emptied are dropped. */
export function removeOurs(settings) {
  const out = structuredClone(settings);
  if (out.hooks && typeof out.hooks === 'object') {
    let touched = false;
    for (const [event, groups] of Object.entries(out.hooks)) {
      if (!Array.isArray(groups)) continue;
      const next = [];
      for (const g of groups) {
        if (!Array.isArray(g?.hooks) || !g.hooks.some(isOurs)) { next.push(g); continue; }
        touched = true;
        const rest = g.hooks.filter((h) => !isOurs(h));
        if (rest.length) next.push({ ...g, hooks: rest });
      }
      if (next.length || !groups.length) out.hooks[event] = next;
      else delete out.hooks[event];
    }
    if (touched && !Object.keys(out.hooks).length) delete out.hooks;
  }
  if (isOurStatus(out.statusLine)) delete out.statusLine;
  return out;
}

/** Our entries go after the existing ones; an old copy of ours is replaced. */
export function merge(settings, bin, options = {}) {
  const { node = 'node', parts = ['guard', 'chime', 'statusline'], replaceStatusLine = false } = options;
  const out = removeOurs(settings);
  const notes = [];
  if (out.hooks !== undefined && (typeof out.hooks !== 'object' || out.hooks === null || Array.isArray(out.hooks))) throw new Error('"hooks" is not an object');
  const add = ourHooks(bin, { node, parts });
  if (Object.keys(add).length) out.hooks ??= {};
  for (const [event, groups] of Object.entries(add)) {
    if (out.hooks[event] !== undefined && !Array.isArray(out.hooks[event])) throw new Error(`"hooks.${event}" is not a list`);
    out.hooks[event] = [...(out.hooks[event] ?? []), ...groups];
  }
  if (parts.includes('statusline')) {
    if (out.statusLine && !replaceStatusLine) notes.push('statusline-kept');
    else out.statusLine = { type: 'command', command: `${quote(node)} ${quote(bin)} statusline` };
  }
  if (settings.disableAllHooks === true) notes.push('hooks-disabled');
  return { settings: out, notes };
}

const quote = (s) => (/^[\w@%+=:,./-]+$/.test(s) ? s : `"${s.replace(/\\/g, '/').replace(/(["$`])/g, '\\$1')}"`);

export function readSettings(file) {
  if (!existsSync(file)) return { exists: false, text: '', data: {}, indent: 2 };
  const text = readFileSync(file, 'utf8');
  let data;
  try { data = text.trim() ? JSON.parse(text.replace(/^\uFEFF/, '')) : {}; } catch (e) { throw new Error(`${file}: not valid JSON, nothing was changed (${e.message})`); }
  if (!data || typeof data !== 'object' || Array.isArray(data)) throw new Error(`${file}: not a JSON object, nothing was changed`);
  return { exists: true, text, data, indent: /^\{\r?\n([ \t]+)"/.exec(text)?.[1] ?? 2 };
}

export const stringify = (data, indent) => `${JSON.stringify(data, null, indent)}\n`;

/** Backup, then write to a temp file and rename, so a crash leaves a whole file. */
export function writeSettings(file, text, now = new Date()) {
  const real = existsSync(file) ? realpathSync(file) : file; // keep symlinked dotfiles
  mkdirSync(dirname(real), { recursive: true });
  let backup = null;
  if (existsSync(real)) {
    const stamp = now.toISOString().replace(/[-:]/g, '').replace(/\.\d+Z$/, 'Z');
    backup = `${real}.agent-guard-${stamp}.bak`;
    for (let n = 2; existsSync(backup); n++) backup = `${real}.agent-guard-${stamp}-${n}.bak`;
    copyFileSync(real, backup);
  }
  const tmp = `${real}.agent-guard-${process.pid}.tmp`;
  writeFileSync(tmp, text, { mode: 0o600 });
  if (backup) chmodSync(tmp, statSync(real).mode & 0o777);
  renameSync(tmp, real);
  return backup;
}

// The replaced status line is kept aside so that uninstall can put it back.
const statusFile = (env) => join(guardHome(env), 'replaced-statusline.json');
function savedStatus(env) {
  try { return JSON.parse(readFileSync(statusFile(env), 'utf8')); } catch { return {}; }
}

export function install({ file, bin, write = false, env = process.env, ...options }) {
  const before = readSettings(file);
  const { settings, notes } = merge(before.data, bin, options);
  const text = stringify(settings, before.indent);
  const same = before.exists && JSON.stringify(settings) === JSON.stringify(before.data);
  let backup = null;
  if (write && !same) {
    const old = before.data.statusLine;
    if (old && !isOurStatus(old) && isOurStatus(settings.statusLine)) {
      mkdirSync(guardHome(env), { recursive: true, mode: 0o700 });
      writeFileSync(statusFile(env), stringify({ ...savedStatus(env), [file]: old }, 2), { mode: 0o600 });
    }
    backup = writeSettings(file, text);
  }
  return { file, before: before.exists ? before.text : '', after: text, same, notes, backup, written: write && !same };
}

export function uninstall({ file, write = false, env = process.env }) {
  const before = readSettings(file);
  const settings = removeOurs(before.data);
  const old = savedStatus(env)[file];
  if (old && isOurStatus(before.data.statusLine)) settings.statusLine = old;
  const same = JSON.stringify(settings) === JSON.stringify(before.data);
  const text = stringify(settings, before.indent);
  const backup = write && !same ? writeSettings(file, text) : null;
  return { file, before: before.text, after: same ? before.text : text, same, notes: [], backup, written: write && !same };
}

/** Plain line diff with a little context. */
export function diff(a, b, context = 2) {
  const x = a ? a.replace(/\n$/, '').split('\n') : [];
  const y = b ? b.replace(/\n$/, '').split('\n') : [];
  const L = Array.from({ length: x.length + 1 }, () => new Uint32Array(y.length + 1));
  for (let i = x.length - 1; i >= 0; i--) for (let j = y.length - 1; j >= 0; j--) L[i][j] = x[i] === y[j] ? L[i + 1][j + 1] + 1 : Math.max(L[i + 1][j], L[i][j + 1]);
  const rows = [];
  for (let i = 0, j = 0; i < x.length || j < y.length;) {
    if (i < x.length && j < y.length && x[i] === y[j]) { rows.push(['  ', x[i++]]); j++; }
    else if (i < x.length && (j >= y.length || L[i + 1][j] >= L[i][j + 1])) rows.push(['- ', x[i++]]);
    else rows.push(['+ ', y[j++]]);
  }
  const near = rows.map((_, k) => rows.slice(Math.max(0, k - context), k + context + 1).some((r) => r[0] !== '  '));
  const out = [];
  rows.forEach((r, k) => { if (near[k]) out.push(r[0] + r[1]); else if (near[k - 1]) out.push('  …'); });
  return out.join('\n');
}
