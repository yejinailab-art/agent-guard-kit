// Walks the syntax tree with a tiny symbolic shell: known variables, the
// working directory and functions are tracked, everything else is "unknown".
// Every simple command that could run is handed to the rules in rules.mjs.
import { parseShell, asAssign, ShellSyntaxError } from './shell.mjs';
import { checkCommand, checkRedirect, checkPipeline } from './rules.mjs';
import { UNKNOWN, SOME, REMOTE, SECRET, protect, plain, show } from './marks.mjs';
import { posix } from 'node:path';

const MAX_CALLS = 24;
const MAX_LOOP = 24;
const MAX_STEPS = 4000;

export function analyze(command, options = {}) {
  const root = {
    findings: [],
    commands: [],
    steps: 0,
    config: options.config ?? {},
    branchOf: options.branchOf ?? (() => null),
    env: options.env ?? {},
  };
  const ctx = {
    root,
    cwd: options.cwd ? posix.normalize(options.cwd) : null,
    startCwd: options.cwd ? posix.normalize(options.cwd) : null,
    home: options.home ?? null,
    vars: new Map(),
    funcs: new Map(),
    stack: [],
    downloads: new Set(),
    depth: 0,
    capture: null,
    remote: '', // "ssh" or "container" once we are inside another machine
  };
  runScript(String(command).replace(/[\uE000-\uE01F]/g, '\uFFFD'), ctx);
  return { findings: root.findings, commands: root.commands };
}

/** Parse and walk a nested script such as the text after `bash -c`. */
export function runScript(text, ctx) {
  if (ctx.depth > 10) {
    report(ctx, 'unparsed', 'ask', { why: 'depth' }, text);
    return;
  }
  let tree;
  try {
    tree = parseShell(text);
  } catch (e) {
    if (!(e instanceof ShellSyntaxError)) throw e;
    report(ctx, 'unparsed', 'ask', { why: e.message }, text);
    return;
  }
  ctx.depth++;
  walkList(tree, ctx);
  ctx.depth--;
}

export function report(ctx, id, level, data, text) {
  // Another machine or a container: we know less, so never claim certainty.
  if (ctx.remote && level === 'deny') level = 'ask';
  const f = { id, level, data: data ?? {}, text: show(String(text ?? '')).trim().slice(0, 300) };
  if (!ctx.root.findings.some((x) => x.id === f.id && x.text === f.text && x.level === f.level)) ctx.root.findings.push(f);
}

const fork = (ctx) => ({ ...ctx, vars: new Map(ctx.vars), funcs: new Map(ctx.funcs) });

function walkList(list, ctx) {
  for (const item of list.items) walkPipe(item.node, item.sep === '&' ? fork(ctx) : ctx);
}

function walkPipe(pipe, ctx) {
  if (pipe.stages.length === 1) { walk(pipe.stages[0], ctx, null, null); return; }
  const seen = [];
  const last = pipe.stages[pipe.stages.length - 1];
  const sink = last.type === 'simple' ? last.words.map((w) => w.map((p) => p.v ?? '').join('')) : [];
  for (const stage of pipe.stages) {
    const sub = fork(ctx);
    const info = walk(stage, sub, seen[seen.length - 1] ?? null, sink);
    seen.push(info ?? { argv: [], prog: '', output: null });
  }
  checkPipeline(seen, ctx);
}

// Returns a description of the command when the node is a simple one.
function walk(node, ctx, upstream, sink) {
  if (++ctx.root.steps > MAX_STEPS) {
    report(ctx, 'unparsed', 'ask', { why: 'too large' }, '');
    return null;
  }
  const redirs = () => expandRedirs(node.redirs ?? [], ctx);
  switch (node.type) {
    case 'list': walkList(node, ctx); return null;
    case 'pipe': walkPipe(node, ctx); return null;
    case 'subshell': redirs(); walkList(node.body, fork(ctx)); return null;
    case 'group': redirs(); walkList(node.body, ctx); return null;
    case 'if': redirs(); node.parts.forEach((p) => walkList(p, ctx)); return null;
    case 'while': redirs(); walkList(node.cond, ctx); walkList(node.body, ctx); return null;
    case 'case': expand(node.subject, ctx); node.clauses.forEach((c) => walkList(c, ctx)); return null;
    case 'cond': node.words.forEach((w) => expand(w, ctx)); return null;
    case 'arith': return null;
    case 'func': ctx.funcs.set(node.name, node.body); return null;
    case 'for': {
      redirs();
      const values = node.words ? node.words.flatMap((w) => expand(w, ctx)) : [UNKNOWN];
      if (!values.length) return null;
      const tooMany = values.length > MAX_LOOP;
      for (const v of tooMany ? [...values.slice(0, MAX_LOOP), UNKNOWN] : values) {
        // A glob in the list yields matching names, which are never empty.
        ctx.vars.set(node.name, v);
        walkList(node.body, ctx);
      }
      return null;
    }
    case 'simple': return walkSimple(node, ctx, upstream, sink);
    default: return null;
  }
}

function walkSimple(node, ctx, upstream, sink) {
  const values = node.assigns.map((a) => [a, assignValue(a, ctx)]);
  const argv = node.words.flatMap((w) => expand(w, ctx));
  const redirs = expandRedirs(node.redirs, ctx);
  if (!argv.length) {
    for (const [a, v] of values) setVar(ctx, a, v);
    checkRedirect(redirs, ctx, node.text);
    return { argv, prog: '', output: null, redirs };
  }
  const local = fork(ctx);
  for (const [a, v] of values) setVar(local, a, v);
  // The argument words were expanded with the outer variables, as a shell does.
  const call = { argv, redirs, text: node.text, upstream, sink, prog: '', output: null };
  checkRedirect(redirs, ctx, node.text);
  const name = plain(argv[0]);
  if (ctx.funcs.has(name)) { callFunction(name, argv, ctx, node.text); return call; }
  if (builtin(name, argv, ctx, node)) { call.prog = name; return call; }
  checkCommand(call, ctx);
  return call;
}

function callFunction(name, argv, ctx, text) {
  if (ctx.stack.includes(name)) {
    if (ctx.stack.filter((n) => n === name).length === 1 && isForkBomb(ctx.funcs.get(name), name)) {
      report(ctx, 'fork-bomb', 'deny', {}, text);
    }
    return;
  }
  if (ctx.stack.length > MAX_CALLS) return;
  const saved = new Map(ctx.vars);
  for (let n = 1; n <= 9; n++) ctx.vars.set(String(n), argv[n] ?? '');
  ctx.vars.set('@', argv.slice(1).join(' '));
  ctx.vars.set('*', argv.slice(1).join(' '));
  ctx.stack.push(name);
  walk(ctx.funcs.get(name), ctx, null, null);
  ctx.stack.pop();
  for (const k of ['1', '2', '3', '4', '5', '6', '7', '8', '9', '@', '*']) {
    if (saved.has(k)) ctx.vars.set(k, saved.get(k)); else ctx.vars.delete(k);
  }
}

// f() { f | f & } : calls itself at least twice, piped or in the background.
function isForkBomb(body, name) {
  let calls = 0;
  let spread = false;
  const visit = (n) => {
    if (!n || typeof n !== 'object') return;
    if (n.type === 'list') n.items.forEach((i) => { if (i.sep === '&') spread = true; visit(i.node); });
    else if (n.type === 'pipe') { if (n.stages.length > 1) spread = true; n.stages.forEach(visit); }
    else if (n.type === 'simple') { if (n.words[0]?.map((p) => p.v ?? '').join('') === name) calls++; }
    else [n.body, n.cond, ...(n.parts ?? []), ...(n.clauses ?? [])].forEach(visit);
  };
  visit(body);
  return calls >= 1 && spread;
}

// Shell builtins that change our symbolic state. Returns true when handled.
function builtin(name, argv, ctx, node) {
  const args = argv.slice(1);
  switch (name) {
    case 'cd':
    case 'pushd': {
      const to = args.filter((a) => !/^-[LPe@n]+$/.test(a))[0];
      ctx.cwd = to === undefined ? ctx.home : to === '-' ? null : resolvePath(to, ctx);
      if (ctx.cwd) ctx.vars.set('PWD', protect(ctx.cwd));
      return true;
    }
    case 'popd': ctx.cwd = null; return true;
    case 'export':
    case 'declare':
    case 'typeset':
    case 'local':
    case 'readonly': {
      for (const w of node.words.slice(1)) {
        const a = asAssign(w);
        if (a) setVar(ctx, a, assignValue(a, ctx));
      }
      return true;
    }
    case 'unset': args.forEach((a) => ctx.vars.set(a, '')); return true;
    case 'read':
    case 'mapfile':
    case 'readarray': args.forEach((a) => { if (/^[A-Za-z_]\w*$/.test(a)) ctx.vars.set(a, UNKNOWN); }); return true;
    case 'set': {
      const i = argv.indexOf('--');
      if (i > 0) argv.slice(i + 1).forEach((v, n) => ctx.vars.set(String(n + 1), v));
      return true;
    }
    case 'trap': if (args[0] && !args[0].startsWith('-')) runScript(plain(args[0]), fork(ctx)); return true;
    case ':':
    case 'true':
    case 'false':
    case 'test':
    case '[': return true;
    default: return false;
  }
}

function setVar(ctx, a, value) {
  if (a.indexed) { ctx.vars.set(a.name, UNKNOWN); return; }
  ctx.vars.set(a.name, a.append ? (lookup(a.name, ctx) ?? '') + value : value);
}

function assignValue(a, ctx) {
  const arr = a.value[0]?.k === 'array' ? a.value[0] : null;
  if (arr) return arr.words.flatMap((w) => expand(w, ctx)).join(' ');
  return expand(a.value, ctx, true)[0] ?? '';
}

function lookup(name, ctx) {
  if (ctx.vars.has(name)) return ctx.vars.get(name);
  if (/^[$?#!0-9-]$/.test(name)) return name === '$' || name === '#' || name === '?' ? SOME : UNKNOWN;
  if (name === 'HOME') return ctx.home ? protect(ctx.home) : UNKNOWN;
  if (name === 'PWD') return ctx.cwd ? protect(ctx.cwd) : UNKNOWN;
  if (name === 'RANDOM' || name === 'SECONDS' || name === 'UID' || name === 'BASHPID') return SOME;
  const v = ctx.remote ? undefined : ctx.root.env[name];
  return v === undefined ? undefined : protect(String(v));
}

/** Expand a word into zero or more arguments. */
export function expand(word, ctx, single = false) {
  if (!word) return [];
  let cur = '';
  let started = false;
  const out = [];
  const addSplit = (v) => {
    // Unquoted values are split on whitespace, as a shell does.
    const bits = v.split(/[ \t\n]+/);
    bits.forEach((b, i) => {
      if (i > 0) { if (started) out.push(cur); cur = ''; started = false; }
      if (b) { cur += b; started = true; }
    });
  };
  word.forEach((p, idx) => {
    if (p.k === 'lit') {
      let v = p.v;
      if (p.q) v = protect(v);
      else if (idx === 0) v = tilde(v, ctx);
      cur += v;
      started = true;
      return;
    }
    let v;
    if (p.k === 'var') v = varValue(p, ctx);
    else if (p.k === 'cmd') v = commandValue(p.body, ctx);
    else if (p.k === 'proc') v = commandValue(p.body, ctx).includes(REMOTE) ? REMOTE : SOME;
    else if (p.k === 'arith') v = SOME;
    else v = UNKNOWN;
    // "$@" and "${list[@]}" stay separate words even inside quotes.
    const many = p.k === 'var' && !single && (p.name === '@' || p.sub === '[@]');
    if (many) addSplit(v);
    else if (p.q || single) {
      // Values that came out of an unquoted assignment keep their globs.
      cur += p.q ? protect(v) : v;
      started = true;
    } else addSplit(v);
  });
  if (started) out.push(cur);
  return single ? [out.join(' ')] : out.flatMap((a) => braces(a));
}

function tilde(v, ctx) {
  if (v[0] !== '~' || !ctx.home) return v;
  return v === '~' || v[1] === '/' ? protect(ctx.home) + v.slice(1) : v;
}

// {a,b} expansion, unquoted only.
function braces(arg, budget = { n: 64 }) {
  const open = arg.indexOf('{');
  if (open < 0) return [arg];
  let depth = 0;
  const cuts = [];
  for (let i = open; i < arg.length; i++) {
    const c = arg[i];
    if (c === '{') depth++;
    else if (c === ',' && depth === 1) cuts.push(i);
    else if (c === '}' && --depth === 0) {
      if (!cuts.length || budget.n <= 0) return [arg];
      const pts = [open, ...cuts, i];
      const parts = pts.slice(1).map((p, k) => arg.slice(pts[k] + 1, p));
      budget.n -= parts.length;
      return parts.flatMap((x) => braces(arg.slice(0, open) + x + arg.slice(i + 1), budget));
    }
  }
  return [arg];
}

function varValue(p, ctx) {
  const known = p.sub && !/^\[[@*]\]$/.test(p.sub) ? undefined : lookup(p.name, ctx);
  const arg = () => expand(p.arg ?? [], ctx, true)[0] ?? '';
  const hasUnknown = known !== undefined && known.includes(UNKNOWN);
  switch (p.op) {
    case '': return known ?? UNKNOWN;
    case ':-':
    case '-':
    case ':=':
    case '=': {
      const v = known === undefined || known === '' ? arg() : known;
      if (p.op.endsWith('=')) ctx.vars.set(p.name, v);
      return v;
    }
    case ':?':
    case '?': arg(); return known && !hasUnknown ? known : SOME;
    case ':+':
    case '+': return known ? arg() : UNKNOWN;
    case 'x': return SOME;
    default: arg(); return UNKNOWN;
  }
}

const FETCHERS = new Set(['curl', 'wget', 'fetch', 'http', 'https', 'xh', 'aria2c', 'lynx']);
export const isFetcher = (prog) => FETCHERS.has(prog);

// Walks the commands inside $(...) and guesses what they print.
function commandValue(body, ctx) {
  const sub = fork(ctx);
  sub.capture = { secret: false }; // output goes into a value, not to the screen
  const before = ctx.root.commands.length;
  walkList(body, sub);
  const ran = ctx.root.commands.slice(before);
  if (sub.capture.secret) return SECRET;
  if (ran.some((c) => FETCHERS.has(c.prog))) return REMOTE;
  if (body.items.length !== 1 || body.items[0].node.stages.length !== 1) return UNKNOWN;
  const node = body.items[0].node.stages[0];
  if (node.type !== 'simple') return UNKNOWN;
  const argv = node.words.flatMap((w) => expand(w, sub));
  const args = argv.slice(1);
  switch (argv[0]) {
    case 'pwd': return ctx.cwd ? protect(ctx.cwd) : UNKNOWN;
    case 'mktemp': return `/tmp/${SOME}`;
    case 'echo': return args.filter((a) => !/^-[neE]+$/.test(a)).join(' ');
    case 'printf': return args.length === 1 && !args[0].includes('%') ? args[0] : UNKNOWN;
    case 'date':
    case 'hostname':
    case 'whoami':
    case 'uuidgen':
    case 'nproc':
    case 'uname': return SOME;
    case 'git': return args.join(' ') === 'rev-parse --show-toplevel' ? ctx.cwd ? protect(ctx.cwd) : UNKNOWN : UNKNOWN;
    default: return UNKNOWN;
  }
}

function expandRedirs(redirs, ctx) {
  return redirs.map((r) => ({
    op: r.op,
    fd: r.fd,
    target: r.op.startsWith('<<') && r.op !== '<<<' ? '' : expand(r.word, ctx, true)[0] ?? '',
    body: r.pieces ? expand(r.pieces, ctx, true)[0] ?? '' : r.op === '<<<' ? expand(r.word, ctx, true)[0] ?? '' : null,
  }));
}

/** Absolute, normalised path; null when the working directory is not known. */
export function resolvePath(p, ctx) {
  let v = p;
  if (v.startsWith('~') && ctx.home && (v === '~' || v[1] === '/')) v = ctx.home + v.slice(1);
  if (v.includes(UNKNOWN) || v.includes(REMOTE)) return null;
  if (v.startsWith('/')) return posix.normalize(v);
  return ctx.cwd ? posix.normalize(posix.join(ctx.cwd, v)) : null;
}

export { fork };
