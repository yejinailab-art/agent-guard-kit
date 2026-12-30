// A small reader for PowerShell. Narrower than the bash side on purpose:
// it covers deletes, disks, downloads that run, git, SQL and secret files.
import { UNKNOWN, REMOTE, protect, plain, show } from './marks.mjs';
import { report } from './analyze.mjs';
import { checkCommand, checkPipeline } from './rules.mjs';

const DELETE = new Set(['remove-item', 'ri', 'rm', 'del', 'rd', 'erase', 'rmdir']);
const FETCH = new Set(['invoke-webrequest', 'iwr', 'invoke-restmethod', 'irm', 'curl', 'wget', 'start-bitstransfer']);

export function analyzePowerShell(text, ctx) {
  ctx.root.powershell = true;
  ctx.vars.set('env:userprofile', ctx.home ?? UNKNOWN);
  const all = [];
  for (const pipe of readPowerShell(text, ctx)) {
    const seen = [];
    pipe.forEach((argv, i) => {
      if (!argv.length) return;
      const m = /^\$([\w:]+)$/.exec(argv[0]);
      if (m && argv[1] === '=') { ctx.vars.set(m[1].toLowerCase(), argv.length === 3 ? argv[2] : UNKNOWN); argv = argv.slice(2); }
      const call = { argv, redirs: [], text: show(argv.join(' ')), upstream: seen[i - 1] ?? null, sink: pipe[pipe.length - 1] };
      call.fetches = argv.some((a) => FETCH.has(a.toLowerCase()) || a.includes(REMOTE));
      checkCommand(call, ctx);
      seen.push(call);
      all.push(call);
    });
    checkPipeline(seen, ctx);
  }
  // iex (iwr ...) : parentheses were split off, so look at the whole text.
  if (all.some((c) => c.readsScript && !c.args?.length) && all.some((c) => c.fetches)) {
    if (!ctx.root.findings.some((f) => f.id === 'pipe-to-shell')) report(ctx, 'pipe-to-shell', 'ask', {}, text);
  }
}

/** Returns true when the command is a PowerShell one and fully handled. */
export function checkPowerShell(call, ctx, { checkSecretRead }) {
  const name = call.prog.toLowerCase();
  const say = (id, level, data) => report(ctx, id, level, data, call.text);
  if (DELETE.has(name)) {
    const recurse = call.args.some((a) => /^(-r(e(c(u(r(s(e)?)?)?)?)?)?|-rf|-fr|\/s)$/i.test(a));
    for (const a of call.args) {
      if (/^-|^\/[sq]$/i.test(a)) continue;
      const hit = windowsTarget(a, ctx);
      if (hit && (recurse || hit.level === 'deny')) say(hit.id, recurse ? hit.level : 'ask', { path: show(a), kind: hit.kind });
    }
    return true;
  }
  if (/^(format-volume|clear-disk|initialize-disk|remove-partition|diskpart|format)$/.test(name)) { say('disk-write', 'deny', { device: show(call.args.join(' ')) }); return true; }
  if (/^(stop-computer|restart-computer)$/.test(name)) { say('power', 'ask'); return true; }
  if (name === 'iex' || name === 'invoke-expression') {
    call.readsScript = true;
    if (call.args.some((a) => a.includes(REMOTE) || /\b(iwr|irm|curl|wget|downloadstring|invoke-webrequest|invoke-restmethod)\b/i.test(a))) say('pipe-to-shell', 'ask');
    return true;
  }
  if (name === 'gc' || name === 'get-content' || name === 'type' || name === 'select-string') { checkSecretRead(call, ctx); return true; }
  return false;
}

function windowsTarget(arg, ctx) {
  let p = plain(arg).replace(/\\/g, '/');
  const home = (ctx.home ?? '').replace(/\\/g, '/');
  if (p.includes(UNKNOWN)) {
    return /[^/.*\uE000]/.test(p) ? null : { id: 'rm-unknown', level: 'ask', kind: 'unknown' };
  }
  p = p.replace(/\/\*(\.\*)?$/, '').replace(/(.)\/+$/, '$1');
  if (p === '~' || (home && p.toLowerCase() === home.toLowerCase()) || /^([a-z]:)?\/(users|home)(\/[^/]+)?$/i.test(p)) return { id: 'rm-home', level: 'deny', kind: 'home' };
  if (/^[a-z]:$/i.test(p) || p === '/' || p === '/*') return { id: 'rm-root', level: 'deny', kind: 'root' };
  if (/^[a-z]:\/(windows|program files( \(x86\))?|programdata)(\/system32)?$/i.test(p)) return { id: 'rm-system', level: 'deny', kind: 'system' };
  const cwd = (ctx.cwd ?? '').replace(/\\/g, '/');
  if (/^(\.|\.\.(\/\.\.)*|\*)$/.test(p) || p.toLowerCase() === cwd.toLowerCase()) return { id: 'rm-broad', level: 'ask', kind: 'cwd' };
  if (/^(\.\/)?\.git$/.test(p)) return { id: 'rm-broad', level: 'ask', kind: 'git' };
  return null;
}

// Splits into pipelines of argument lists. Braces and parentheses act as separators.
function readPowerShell(src, ctx) {
  const pipes = [[]];
  let argv = [];
  let cur = null;
  const add = (v) => { cur = (cur ?? '') + v; };
  const word = () => { if (cur !== null) { argv.push(cur); cur = null; } };
  const command = () => { word(); if (argv.length) pipes[pipes.length - 1].push(argv); argv = []; };
  const statement = () => { command(); if (pipes[pipes.length - 1].length) pipes.push([]); };
  const variable = (at) => {
    const m = /^\$(?:\{([^}]+)\}|((?:env:|global:|script:)?\w+))/i.exec(src.slice(at, at + 120));
    if (!m) return null;
    const name = (m[1] ?? m[2]).toLowerCase();
    const known = name === 'home' ? ctx.home : name === 'pwd' ? ctx.cwd : ctx.vars.get(name);
    return { len: m[0].length, value: known ? protect(known) : UNKNOWN, raw: m[0] };
  };
  for (let i = 0; i < src.length; i++) {
    const c = src[i];
    const two = src.slice(i, i + 2);
    if (c === '`') { add(protect(src[++i] ?? '')); continue; }
    if (c === "'") {
      let j = i + 1;
      let v = '';
      for (; j < src.length; j++) { if (src[j] === "'") { if (src[j + 1] === "'") j++; else break; } v += src[j]; }
      add(protect(v));
      i = j;
    } else if (c === '"') {
      let v = '';
      let j = i + 1;
      for (; j < src.length && src[j] !== '"'; j++) {
        if (src[j] === '`') v += src[++j] ?? '';
        else if (src[j] === '$') { const x = variable(j); if (x) { v += x.value; j += x.len - 1; } else v += '$'; } else v += protect(src[j]);
      }
      add(v);
      i = j;
    } else if (c === '$') {
      const x = variable(i);
      if (!x) { add(c); continue; }
      // An assignment keeps the name, any other use takes the value.
      add(cur === null && !argv.length && /^\s*=/.test(src.slice(i + x.len)) ? x.raw : x.value);
      i += x.len - 1;
    } else if (c === '#' && cur === null) {
      while (i + 1 < src.length && src[i + 1] !== '\n') i++;
    } else if (two === '&&' || two === '||') { statement(); i++; }
    else if (c === '|') command();
    else if (';\n{}()'.includes(c)) statement();
    else if (c === '&' && cur === null) { /* call operator */ }
    else if (/\s/.test(c)) word();
    else add(c);
  }
  statement();
  return pipes.filter((p) => p.length);
}
