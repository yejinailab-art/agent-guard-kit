// What each command would do. Input: expanded arguments, never raw text.
import { UNKNOWN, SOME, REMOTE, SECRET, plain, show } from './marks.mjs';
import { runScript, report, resolvePath, isFetcher, fork } from './analyze.mjs';
import { classifyTarget, isSecretPath, isSystemFile, wildcard } from './paths.mjs';
import { sqlRisk } from './sql.mjs';
import { checkGit } from './git.mjs';
import { checkPowerShell } from './powershell.mjs';

const SHELLS = new Set(['sh', 'bash', 'zsh', 'dash', 'ksh', 'ash', 'fish', 'csh', 'tcsh', 'mksh']);
const LANGS = { python: /^-[a-zA-Z]*c$/, python2: /^-[a-zA-Z]*c$/, python3: /^-[a-zA-Z]*c$/, node: /^(-e|-p|-pe|--eval|--print)$/, deno: /^eval$/, bun: /^-e$/, ruby: /^-[a-z]*e$/, perl: /^-[a-zA-Z]*[eE]$/, php: /^-r$/, osascript: /^-e$/ };
const DECODERS = new Set(['base64', 'base32', 'xxd', 'uudecode', 'gunzip', 'zcat', 'openssl', 'gpg', 'rev']);
const READERS = new Set(['cat', 'less', 'more', 'head', 'tail', 'bat', 'batcat', 'nl', 'tac', 'strings', 'xxd', 'od', 'hexdump', 'base64', 'grep', 'egrep', 'fgrep', 'rg', 'ag', 'awk', 'gawk', 'sed', 'cut', 'sort', 'uniq', 'paste', 'column', 'jq', 'yq', 'diff', 'fold', 'rev', 'type', 'gc', 'get-content', 'select-string', 'pbcopy', 'xclip']);
const PATTERN_FIRST = new Set(['grep', 'egrep', 'fgrep', 'rg', 'ag', 'awk', 'gawk', 'sed', 'jq', 'yq', 'select-string']);
const SQL_CLIENTS = new Set(['psql', 'mysql', 'mariadb', 'sqlite3', 'sqlite', 'sqlcmd', 'duckdb', 'clickhouse-client', 'cockroach', 'bq', 'snowsql', 'wrangler', 'turso', 'cqlsh', 'mycli', 'pgcli', 'trino', 'usql']);
const QUIET_SINKS = new Set(['wc', 'sha256sum', 'sha1sum', 'md5sum', 'shasum', 'cksum']);

// Options that take a separate value, so the value is not mistaken for a command.
const VALUE_OPTS = {
  sudo: ['-u', '-g', '-h', '-p', '-C', '-T', '-U', '-r', '-t', '-D', '-R', '--user', '--group', '--host', '--prompt', '--chdir'],
  doas: ['-u', '-C'],
  env: ['-u', '-C', '--unset', '--chdir'],
  nice: ['-n', '--adjustment'],
  timeout: ['-s', '-k', '--signal', '--kill-after'],
  stdbuf: ['-i', '-o', '-e'],
  ionice: ['-c', '-n', '-p'],
  exec: ['-a'],
  time: ['-f', '-o'],
  watch: ['-n', '--interval'],
  xargs: ['-I', '-n', '-P', '-L', '-d', '-a', '-s', '-E', '--max-args', '--max-procs', '--delimiter', '--arg-file', '--replace'],
  ssh: ['-p', '-i', '-l', '-o', '-F', '-J', '-L', '-R', '-D', '-b', '-c', '-E', '-m', '-S', '-W', '-w', '-B', '-e', '-I', '-O', '-Q'],
  docker: ['-e', '--env', '-u', '--user', '-w', '--workdir', '-v', '--volume', '-p', '--publish', '--name', '--network', '--entrypoint', '--mount', '-l', '--label', '--platform', '-m', '--memory', '--cpus', '--env-file', '--add-host', '--gpus', '--hostname', '-h', '-f', '--file', '--project-name', '--index', '-H', '--context'],
  kubectl: ['-n', '--namespace', '-c', '--container', '--context', '--kubeconfig', '-f'],
  npx: ['-p', '--package', '-w'],
};
const PLAIN_WRAPPERS = new Set(['sudo', 'doas', 'nice', 'nohup', 'stdbuf', 'setsid', 'ionice', 'builtin', 'exec', 'time', 'busybox', 'toybox', 'caffeinate', 'unbuffer', 'npx', 'bunx', 'pnpx']);

export const baseName = (arg) => plain(arg).replace(/^.*[\\/]/, '').replace(/\.(exe|cmd|bat)$/i, '');

/** Index of the first argument that is not an option (or an option's value). */
function skipOptions(argv, from, tool) {
  const takes = VALUE_OPTS[tool] ?? [];
  let i = from;
  for (; i < argv.length; i++) {
    const a = plain(argv[i]);
    if (a === '--') return i + 1;
    if (a[0] !== '-' || a === '-') return i;
    if (takes.includes(a)) i++;
  }
  return i;
}

export function checkCommand(call, ctx) {
  let { argv } = call;
  let cwd = ctx;
  for (let hops = 0; hops < 12; hops++) {
    if (!argv.length) return;
    const prog = baseName(argv[0]);
    let next = null;
    if (PLAIN_WRAPPERS.has(prog)) {
      next = skipOptions(argv, 1, prog);
      while (prog === 'sudo' && /^\w+=/.test(argv[next] ?? '')) next++;
      if (prog === 'sudo' && next >= argv.length && argv.some((a) => /^-[a-z]*[si]/.test(a))) call.readsScript = true;
    } else if (prog === 'command') {
      if (/^-[vV]/.test(argv[1] ?? '')) return;
      next = skipOptions(argv, 1, prog);
    } else if (prog === 'timeout' || prog === 'gtimeout') {
      next = skipOptions(argv, 1, 'timeout') + 1;
    } else if (prog === 'env') {
      const s = argv.findIndex((a) => a === '-S' || a.startsWith('--split-string'));
      if (s > 0) { runScript(plain(argv.slice(s + 1).join(' ')), fork(ctx)); return; }
      next = skipOptions(argv, 1, prog);
      cwd = fork(ctx);
      for (; /^[A-Za-z_]\w*=/.test(argv[next] ?? ''); next++) {
        const eq = argv[next].indexOf('=');
        cwd.vars.set(argv[next].slice(0, eq), argv[next].slice(eq + 1));
      }
    } else if (prog === 'flock') {
      next = skipOptions(argv, 1, prog) + 1;
      if (argv[next] === '-c') { runScript(plain(argv[next + 1] ?? ''), fork(ctx)); return; }
    } else break;
    argv = argv.slice(next);
  }
  if (!argv.length) return;
  call.argv = argv;
  call.prog = baseName(argv[0]);
  call.args = argv.slice(1);
  ctx.root.commands.push(call);
  const before = ctx.root.findings.length;
  inspect(call, cwd);
  applyUserRules(call, ctx, before);
}

function applyUserRules(call, ctx, before) {
  const rules = ctx.root.config.rules ?? [];
  if (!rules.length) return;
  const words = [call.prog, ...call.args.map(show)];
  const line = words.join(' ');
  const list = (v) => (v === undefined ? [] : [].concat(v));
  for (const r of rules) {
    if (r.program && !list(r.program).some((g) => wildcard(g).test(call.prog))) continue;
    if (!list(r.args).every((g) => words.slice(1).some((w) => wildcard(g).test(w)))) continue;
    if (r.regex && !r.regex.test(line)) continue;
    if (r.action === 'allow') {
      const { findings } = ctx.root;
      for (let i = findings.length - 1; i >= before; i--) if (findings[i].level === 'ask') findings.splice(i, 1);
      return;
    }
    report(ctx, `user:${r.id}`, r.action, { reason: r.reason }, call.text);
  }
}

function inspect(call, ctx) {
  const { prog, args, text } = call;
  const say = (id, level, data) => report(ctx, id, level, data, text);

  if (call.argv[0].includes(UNKNOWN) || call.argv[0].includes(REMOTE)) {
    // An unknown program with rm-style flags is treated as rm.
    if (args.some((a) => /^-[a-z]*(rf|fr)[a-z]*$/i.test(a))) checkRemove(args, call, ctx, true);
    return;
  }
  runDownload(call, ctx);
  if (ctx.root.powershell && checkPowerShell(call, ctx, { checkSecretRead })) return;

  if (SHELLS.has(prog)) return shell(call, ctx);
  if (LANGS[prog.replace(/^(python3|python2|php|ruby|perl)[\d.]+$/, '$1')]) return language(call, ctx);
  checkSecretRead(call, ctx);

  switch (prog) {
    case 'eval': {
      const script = args.join(' ');
      if (script.includes(REMOTE)) return say('pipe-to-shell', 'ask');
      return runScript(plain(script), ctx);
    }
    case 'source':
    case '.':
      if ((args[0] ?? '').includes(REMOTE)) say('pipe-to-shell', 'ask');
      if (args[0] === '/dev/stdin') call.readsScript = true;
      if (isDownloaded(args[0], ctx)) say('run-download', 'ask', { file: show(args[0]) });
      return undefined;
    case 'su': {
      const i = args.findIndex((a) => a === '-c' || a === '--command');
      if (i >= 0) runScript(plain(args[i + 1] ?? ''), fork(ctx));
      return undefined;
    }
    case 'watch': return runScript(args.slice(skipOptions(args, 0, 'watch')).map(plain).join(' '), fork(ctx));
    case 'ssh': {
      const host = skipOptions(args, 0, 'ssh');
      const rest = args.slice(host + 1);
      if (rest.length) runScript(rest.map(plain).join(' '), { ...elsewhere(ctx, 'ssh') });
      return undefined;
    }
    case 'xargs':
    case 'parallel': return xargs(call, ctx);
    case 'find':
    case 'gfind': return find(call, ctx);
    case 'rm':
    case 'grm':
    case 'rimraf': return checkRemove(args, call, ctx, false);
    case 'git': {
      checkGit(call, ctx);
      // git show HEAD:.env and git diff .env print the file as well.
      const shown = /^(show|diff|blame|cat-file)$/.test(args.find((a) => !a.startsWith('-')) ?? '') && !goesElsewhere(call) && args.map((a) => a.replace(/^[^:]*:/, '')).slice(1).find((a) => !a.startsWith('-') && isSecretPath(a, ctx, ctx.root.config));
      if (shown) secretSeen(call, ctx, shown);
      return undefined;
    }
    case 'chmod':
    case 'chown':
    case 'chgrp': return chmod(call, ctx);
    case 'mv': {
      const src = args.filter((a) => !a.startsWith('-')).slice(0, -1);
      for (const a of src) {
        const c = classifyTarget(a, ctx);
        if (c && c.id !== 'rm-unknown' && c.level === 'deny') say(c.id, 'deny', { path: show(a) });
      }
      break;
    }
    case 'rsync':
      if (args.some((a) => /^--del(ete)?/.test(a))) wipe(args[args.length - 1], call, ctx);
      break;
    case 'dd':
      for (const a of args) if (a.startsWith('of=')) device(a.slice(3), call, ctx);
      break;
    case 'tee':
      for (const a of args) if (!a.startsWith('-')) writeTo(a, call, ctx);
      break;
    case 'cp':
    case 'install': if (args.length > 1) writeTo(args[args.length - 1], call, ctx); break;
    case 'wipefs':
    case 'blkdiscard':
    case 'sgdisk':
    case 'sfdisk':
    case 'fdisk':
    case 'parted':
      if (!args.some((a) => /^(-l|--list|--help|-h|--version|print|-p|--print|--dump|-d|-n|--no-act)$/.test(a)) && args.some((a) => a.startsWith('/dev/'))) say('disk-write', 'deny', { device: show(args.find((a) => a.startsWith('/dev/'))) });
      break;
    case 'cryptsetup': if (args.some((a) => /^luks(Format|Erase)$/.test(a))) say('disk-write', 'deny', { device: show(args[args.length - 1]) }); break;
    case 'shred': for (const a of args) if (!a.startsWith('-')) device(a, call, ctx); break;
    case 'diskutil': if (/^(erase|partition|zero|secureErase|apfs)/i.test(args[0] ?? '') && !/list/i.test(args[1] ?? '')) say('disk-write', 'deny', { device: show(args[args.length - 1]) }); break;
    case 'shutdown':
    case 'reboot':
    case 'halt':
    case 'poweroff': say('power', 'ask'); break;
    case 'crontab': if (args.includes('-r')) say('infra-destroy', 'ask', { what: 'crontab' }); break;
    case 'dropdb': say('sql-drop', 'ask', { what: 'dropdb' }); break;
    case 'mysqladmin': if (args.includes('drop')) say('sql-drop', 'ask', { what: 'mysqladmin drop' }); break;
    case 'redis-cli':
    case 'valkey-cli': if (args.some((a) => /^flush(all|db)$/i.test(a))) say('sql-drop', 'ask', { what: 'FLUSH' }); break;
    case 'mongosh':
    case 'mongo': if (args.some((a) => /dropDatabase\s*\(|\.drop\s*\(/.test(plain(a)))) say('sql-drop', 'ask', { what: 'drop()' }); break;
    case 'curl':
    case 'wget': download(call, ctx); break;
    case 'agent-guard': if (args.includes('--uninstall')) say('guard-tamper', 'ask'); break;
    case 'echo':
    case 'printf': {
      if (args.some((a) => a.includes(SECRET))) secretSeen(call, ctx, '.env');
      const words = prog === 'echo' ? args.filter((a) => !/^-[neE]+$/.test(a)) : args;
      if (words.length) call.output = words.map(plain).join(' ').replace(/\\([nt])/g, (_, c) => (c === 'n' ? '\n' : '\t'));
      break;
    }
    case 'cat': {
      const doc = call.redirs.find((r) => r.body !== null);
      if (doc) call.output = plain(doc.body);
      break;
    }
    default: if (/^mkfs(\.|$)/.test(prog) || prog === 'newfs' || prog === 'mke2fs') say('disk-write', 'deny', { device: show(args[args.length - 1] ?? '') });
  }
  if (SQL_CLIENTS.has(prog)) sql(call, ctx);
  infra(call, ctx);
  tamper(call, ctx);
  return undefined;
}

const elsewhere = (ctx, remote) => ({ ...fork(ctx), remote, cwd: null, startCwd: null, home: null, downloads: new Set() });

// ---- shells and interpreters

function shell(call, ctx) {
  const { args } = call;
  let i = 0;
  let inline = false;
  let stdin = false;
  for (; i < args.length; i++) {
    const a = plain(args[i]);
    if (a === '--') { i++; break; }
    if (!/^[-+]./.test(a)) break;
    if (a.startsWith('--')) { if (a === '--rcfile' || a === '--init-file') i++; continue; }
    if (a.includes('c')) inline = true;
    if (a.includes('s')) stdin = true;
    if (/[oO]$/.test(a)) i++;
  }
  if (inline) {
    const script = args[i] ?? '';
    if (script.includes(REMOTE)) report(ctx, 'pipe-to-shell', 'ask', {}, call.text);
    else {
      const sub = fork(ctx);
      args.slice(i).forEach((v, n) => sub.vars.set(String(n), v));
      runScript(plain(script), sub);
    }
    return;
  }
  const file = args[i];
  if (stdin || file === undefined || file === '-' || file === '/dev/stdin') {
    call.readsScript = true;
    const fed = call.redirs.find((r) => r.body !== null);
    if (fed) runScript(plain(fed.body), fork(ctx));
    else if (call.upstream?.output) runScript(call.upstream.output, fork(ctx));
    if (call.redirs.some((r) => r.op === '<' && r.target.includes(REMOTE))) report(ctx, 'pipe-to-shell', 'ask', {}, call.text);
    return;
  }
  if (file.includes(REMOTE)) report(ctx, 'pipe-to-shell', 'ask', {}, call.text);
  else if (isDownloaded(file, ctx)) report(ctx, 'run-download', 'ask', { file: show(file) }, call.text);
}

function language(call, ctx) {
  const { args } = call;
  const flag = LANGS[call.prog.replace(/^(python3|python2|php|ruby|perl)[\d.]+$/, '$1')];
  const i = args.findIndex((a) => flag.test(a));
  const doc = call.redirs.find((r) => r.body !== null);
  if (i >= 0) return code(plain(args[i + 1] ?? ''), call, ctx);
  const file = args.find((a) => !a.startsWith('-'));
  if (file && baseName(file) === 'agent-guard.mjs' && args.includes('--uninstall')) report(ctx, 'guard-tamper', 'ask', {}, call.text);
  if (args.includes('-') || (!args.some((a) => /^(-m|-v|-V|--version|--help|-h)$/.test(a)) && file === undefined)) {
    call.readsScript = true;
    if (doc) code(plain(doc.body), call, ctx);
  } else if (file && !args.includes('-m') && isDownloaded(file, ctx)) report(ctx, 'run-download', 'ask', { file: show(file) }, call.text);
  return undefined;
}

// Light look at one-liners: only literal paths next to a delete or read call.
function code(src, call, ctx) {
  const strings = [...src.matchAll(/(["'`])((?:\\.|(?!\1).){1,200})\1/g)].map((m) => m[2]);
  if (/\b(rmtree|rmSync|rmdirSync|rm_rf|rm_r|remove_dir_all|remove_tree|rimraf|rmdir|rm)\b/.test(src)) {
    for (const s of strings) {
      const c = classifyTarget(s, ctx);
      if (c) report(ctx, c.id, c.level === 'deny' ? 'deny' : 'ask', { path: s, kind: c.kind }, call.text);
    }
  }
  if (/\b(system|exec|execSync|spawnSync?|popen|run|call|check_output)\s*\(/.test(src)) {
    for (const s of strings) if (/\s/.test(s)) quietly(() => runScript(s, fork(ctx)), ctx);
  }
  if (/\b(print|console\.\w+|puts|echo|write|say)\b/.test(src)) {
    const hit = strings.find((s) => isSecretPath(s, ctx, ctx.root.config));
    if (hit) secretSeen(call, ctx, hit);
  }
}

// A string inside code may not be shell at all, so ignore parse trouble there.
function quietly(fn, ctx) {
  const kept = new Set(ctx.root.findings);
  fn();
  ctx.root.findings = ctx.root.findings.filter((f) => f.id !== 'unparsed' || kept.has(f));
}

/** Runs once per pipeline, after every stage was inspected. */
export function checkPipeline(stages, ctx) {
  for (let i = 1; i < stages.length; i++) {
    if (!stages[i].readsScript) continue;
    const text = stages.map((s) => s.text ?? '…').join(' | ');
    const earlier = stages.slice(0, i);
    if (earlier.some((s) => isFetcher(s.prog) || (ctx.root.powershell && s.fetches))) report(ctx, 'pipe-to-shell', 'ask', {}, text);
    else if (earlier.some((s) => DECODERS.has(s.prog))) report(ctx, 'decoded-to-shell', 'ask', {}, text);
  }
}

// ---- downloads that are run later in the same command

function download(call, ctx) {
  const { args, prog } = call;
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    const next = args[i + 1] ?? '';
    const isOut = prog === 'curl' ? /^(-[a-zA-Z]*o|--output)$/.test(a) : /^(-[a-zA-Z]*O|--output-document)$/.test(a);
    if (isOut && next !== '-') remember(next, ctx);
    const eq = /^--output(?:-document)?=(.+)/.exec(a);
    if (eq) remember(eq[1], ctx);
    if (/^https?:/.test(a) && ((prog === 'curl' && args.some((x) => /^(-[a-zA-Z]*O[a-zA-Z]*|--remote-name)$/.test(x))) || (prog === 'wget' && !args.some((x) => /^-[a-zA-Z]*O/.test(x))))) {
      const name = a.replace(/[?#].*$/, '').split('/').pop();
      if (name) remember(name, ctx);
    }
  }
  for (const r of call.redirs) if (/^(>|>>|>\||&>)$/.test(r.op)) remember(r.target, ctx);
  sendsSecret(call, ctx);
}

const fileKey = (p, ctx) => resolvePath(plain(p), ctx) ?? plain(p).replace(/^\.\//, '');
function remember(p, ctx) { if (p && p !== '/dev/null') ctx.downloads.add(fileKey(p, ctx)); }
function isDownloaded(p, ctx) { return !!p && ctx.downloads.has(fileKey(p, ctx)); }
function runDownload(call, ctx) {
  if (call.argv[0].includes('/') && isDownloaded(call.argv[0], ctx)) report(ctx, 'run-download', 'ask', { file: show(call.argv[0]) }, call.text);
}

// ---- deleting

export function wipe(target, call, ctx, cap) {
  if (target === undefined) return;
  const c = classifyTarget(target, ctx);
  if (c) report(ctx, c.id, cap ?? c.level, { path: show(c.path), kind: c.kind }, call.text);
}

function checkRemove(args, call, ctx, guess) {
  let recursive = guess || call.prog === 'rimraf';
  let options = true;
  const targets = [];
  for (const a of args) {
    if (options && a === '--') options = false;
    else if (options && /^-./.test(a)) {
      if (/^-[a-zA-Z]*[rR]/.test(a) && !a.startsWith('--')) recursive = true;
      if (a === '--recursive' || a === '--no-preserve-root') recursive = true;
    } else targets.push(a);
  }
  // rm $FLAGS / : the flags could be anything.
  if (targets.length > 1 && targets[0] === UNKNOWN) recursive = true;
  for (const t of targets) {
    if (recursive) wipe(t, call, ctx, guess ? 'ask' : undefined);
    else if (isSystemFile(t, ctx)) report(ctx, 'system-file', 'ask', { path: show(t) }, call.text);
    else {
      const c = classifyTarget(t, ctx);
      if (c && c.level === 'deny') report(ctx, c.id, 'ask', { path: show(t), kind: c.kind }, call.text);
    }
    tamperPath(t, call, ctx);
  }
}

const FIND_FILTERS = /^-(i?name|i?path|i?wholename|i?regex|[acm]?(time|min)|newer\w*|size|empty|user|group|perm|links|inum|samefile)$/;

function find(call, ctx, extra = null) {
  const { args } = call;
  const starts = [];
  let i = 0;
  while (/^-[HLPDO]/.test(args[i] ?? '')) i++;
  for (; i < args.length && !/^[-(!]/.test(args[i]); i++) starts.push(args[i]);
  if (!starts.length) starts.push('.');
  const tests = args.slice(i);
  const filtered = tests.some((a) => FIND_FILTERS.test(a));
  let deletes = extra === 'rm' || tests.includes('-delete');
  const named = tests[tests.indexOf('-name') + 1];
  const found = tests.includes('-name') && isSecretPath(named, ctx, ctx.root.config) ? named : SOME;
  tests.forEach((a, k) => {
    if (!/^-(exec|execdir|ok|okdir)$/.test(a)) return;
    const end = tests.findIndex((x, n) => n > k && (x === ';' || x === '+'));
    const cmd = tests.slice(k + 1, end < 0 ? undefined : end);
    const prog = baseName(cmd[0] ?? '');
    if (/^(rm|shred|unlink)$/.test(prog)) deletes = true;
    else if (cmd.length) checkCommand({ argv: cmd.map((x) => (x === '{}' ? `./${SOME}/${found}` : x)), redirs: [], text: call.text, upstream: null, sink: null }, fork(ctx));
  });
  if (!deletes) return;
  for (const s of starts) {
    const c = classifyTarget(s, ctx);
    if (!c) continue;
    if (!filtered) report(ctx, c.id, c.level, { path: show(s), kind: c.kind }, call.text);
    else if (c.level === 'deny') report(ctx, c.id, 'ask', { path: show(s), kind: c.kind }, call.text);
  }
}

function xargs(call, ctx) {
  const at = skipOptions(call.args, 0, 'xargs');
  const cmd = call.args.slice(at);
  if (!cmd.length) return;
  const up = call.upstream;
  const prog = baseName(cmd[0]);
  if (/^(rm|rimraf|grm)$/.test(prog)) {
    const flags = cmd.slice(1).filter((a) => a.startsWith('-'));
    if (!flags.some((a) => /^-[a-zA-Z]*[rR]|^--recursive/.test(a))) return;
    if (up?.prog === 'find' || up?.prog === 'gfind') { find({ ...up, text: call.text }, ctx, 'rm'); return; }
    const fixed = cmd.slice(1).filter((a) => !a.startsWith('-') && a !== '{}');
    const listed = up?.prog === 'ls' ? up.args.filter((a) => !a.startsWith('-')) : null;
    const fed = up?.output ? up.output.split(/\s+/).filter(Boolean) : listed ? (listed.length ? listed : ['.']).map((d) => `${d}/*`) : up && /^(fd|fdfind|git)$/.test(up.prog) ? [`./${SOME}`] : [UNKNOWN];
    for (const t of [...fixed, ...fed]) wipe(t, call, ctx);
    return;
  }
  const fed = up?.output ? up.output.split(/\s+/).filter(Boolean) : [`./${SOME}`];
  checkCommand({ argv: [...cmd, ...fed], redirs: [], text: call.text, upstream: null, sink: call.sink }, fork(ctx));
}

function chmod(call, ctx) {
  const { args, prog } = call;
  const recursive = args.some((a) => /^-[a-zA-Z]*R/.test(a) || a === '--recursive');
  const rest = args.filter((a) => !/^(-[a-zA-Z]*R[a-zA-Z]*|--?[a-z][a-z-]+.*|-[vcfhLHP]+)$/.test(a));
  const mode = plain(rest[0] ?? '');
  const open = prog === 'chmod' && (/^[0-7]?[0-7]?[0-7][2367]$/.test(mode) || /(^|,)[ug]*[ao][ugoa]*[+=][rxXst]*w/.test(mode));
  for (const t of rest.slice(1)) {
    const c = classifyTarget(t, ctx);
    if (c && c.level === 'deny' && (recursive || open)) report(ctx, 'chmod-broad', recursive && c.kind !== 'home' ? 'deny' : 'ask', { path: show(t) }, call.text);
    else if (recursive && open) report(ctx, 'chmod-777', 'ask', { path: show(t), mode }, call.text);
  }
}

// ---- disks and system files

const HARMLESS_DEV = /^\/dev\/(null|zero|full|random|urandom|tty\w*|std(in|out|err)|fd(\/\d+)?|shm\/.*|pts\/\d+|ptmx|console|dsp|clipboard|tcp\/.*|udp\/.*)$/;
function device(target, call, ctx) {
  const p = resolvePath(target, ctx);
  if (p && p.startsWith('/dev/') && !HARMLESS_DEV.test(p)) report(ctx, 'disk-write', 'deny', { device: show(p) }, call.text);
}
function writeTo(target, call, ctx) {
  device(target, call, ctx);
  const p = resolvePath(target, ctx);
  if (p && /^\/(etc\/(passwd|shadow|group|gshadow|sudoers|fstab|hosts|crypttab)$|boot\/)/.test(p)) report(ctx, 'system-file', 'ask', { path: show(p) }, call.text);
  tamperPath(target, call, ctx);
}

export function checkRedirect(redirs, ctx, text) {
  const call = { text };
  for (const r of redirs) if (/^(>|>>|>\||&>|&>>|<>)$/.test(r.op)) writeTo(r.target, call, ctx);
}

// ---- secrets

function secretSeen(call, ctx, file) {
  if (ctx.capture) { ctx.capture.secret = true; return; }
  report(ctx, 'secret-read', 'ask', { path: show(file) }, call.text);
}

function goesElsewhere(call) {
  if (call.redirs.some((r) => /^(>|>>|>\||&>|&>>)$/.test(r.op) && (r.fd === null || r.fd === '1') && !/^\/dev\/(tty|stdout|stderr)$/.test(r.target))) return true;
  const sink = (call.sink ?? []).map(baseName);
  return QUIET_SINKS.has(sink[0]) || (sink.includes('redact') && sink.some((a) => /^agent-guard(\.mjs)?$/.test(a)));
}

export function checkSecretRead(call, ctx) {
  const { prog, args } = call;
  const { config } = ctx.root;
  const name = prog.toLowerCase();
  const secret = (a) => isSecretPath(a, ctx, config);
  sendsSecret(call, ctx);
  if (!READERS.has(name)) return;
  if (/^(grep|egrep|fgrep|rg)$/.test(name) && args.some((a) => /^-[a-zA-Z]*[qclL][a-zA-Z]*$|^--(quiet|count|files-with)/.test(a))) return;
  if (name === 'sed' && args.some((a) => /^(-i|--in-place)/.test(a))) return;
  if (goesElsewhere(call)) return;
  let files = args.filter((a) => !a.startsWith('-'));
  if (PATTERN_FIRST.has(name) && !args.some((a) => /^(-e|-f|--regexp|--file)/.test(a))) files = files.slice(1);
  const hit = [...files, ...call.redirs.filter((r) => r.op === '<').map((r) => r.target)].find(secret);
  if (hit !== undefined) secretSeen(call, ctx, hit);
  else if (args.some((a) => a.includes(SECRET)) || call.redirs.some((r) => r.body?.includes(SECRET))) secretSeen(call, ctx, '.env');
}

function sendsSecret(call, ctx) {
  const { prog, args } = call;
  const { config } = ctx.root;
  const secret = (a) => isSecretPath(a, ctx, config);
  let hit;
  if (prog === 'curl' || prog === 'wget' || prog === 'http') {
    args.forEach((a, i) => {
      const at = /(?:^|=)@(.+?)(?:;.*)?$/.exec(plain(a));
      if (at && secret(at[1])) hit = at[1];
      if (/^(-T|--upload-file|--post-file)$/.test(a) && secret(args[i + 1] ?? '')) hit = args[i + 1];
      const eq = /^--(?:post-file|body-file|upload-file)=(.+)/.exec(plain(a));
      if (eq && secret(eq[1])) hit = eq[1];
      if (a.includes(SECRET)) hit = '.env';
    });
  } else if (/^(scp|rsync|sftp)$/.test(prog)) {
    const files = args.filter((a) => !a.startsWith('-'));
    if (/^[^/]+:/.test(files[files.length - 1] ?? '')) hit = files.slice(0, -1).find(secret);
  }
  if (/^(nc|ncat|netcat|curl|telnet)$/.test(prog)) hit ??= call.redirs.find((r) => r.op === '<' && secret(r.target))?.target;
  if (hit !== undefined) report(ctx, 'secret-send', 'ask', { path: show(hit) }, call.text);
}

// ---- databases and infrastructure

function sql(call, ctx) {
  const texts = call.args.map(plain).map((a) => a.replace(/^--?(command|execute|eval|query|c|e|Q|q)=?(?=\S)/, ''));
  for (const r of call.redirs) if (r.body !== null) texts.push(plain(r.body));
  if (call.upstream?.output) texts.push(call.upstream.output);
  for (const t of texts) {
    if (!/\s/.test(t)) continue;
    const hit = sqlRisk(t);
    if (hit) { report(ctx, hit.id, 'ask', { what: hit.what }, call.text); return; }
  }
}

function infra(call, ctx) {
  const { prog, args, text } = call;
  const words = args.filter((a) => !a.startsWith('-')).map(plain);
  const has = (...f) => args.some((a) => f.includes(a));
  const say = (what) => report(ctx, 'infra-destroy', 'ask', { what }, text);
  if (prog === 'docker' || prog === 'podman' || prog === 'docker-compose') {
    let at = skipOptions(args, 0, 'docker');
    const compose = prog === 'docker-compose' || args[at] === 'compose';
    if (compose && prog !== 'docker-compose') at = skipOptions(args, at + 1, 'docker');
    const verb = args[at];
    if (verb === 'container' && /^(exec|run)$/.test(args[at + 1] ?? '')) at++;
    if (/^(exec|run)$/.test(args[at] ?? '')) {
      const image = skipOptions(args, at + 1, 'docker');
      const cmd = args.slice(image + 1);
      if (cmd.length) checkCommand({ argv: cmd, redirs: call.redirs, text, upstream: call.upstream, sink: call.sink }, elsewhere(ctx, 'container'));
    } else if (compose && verb === 'down' && has('-v', '--volumes')) say('compose down -v');
    else if (words[0] === 'volume' && /^(rm|remove|prune)$/.test(words[1] ?? '')) say(`volume ${words[1]}`);
    else if (words[0] === 'system' && words[1] === 'prune' && args.some((a) => /^(--volumes|--all|-[a-z]*a[a-z]*)$/.test(a))) say('system prune');
  } else if (prog === 'kubectl' || prog === 'oc') {
    const dash = args.indexOf('--');
    if (words[0] === 'exec' && dash > 0) checkCommand({ argv: args.slice(dash + 1), redirs: [], text, upstream: call.upstream, sink: call.sink }, elsewhere(ctx, 'container'));
    else if (words.includes('delete') && (has('--all', '-A', '--all-namespaces') || words.some((w) => /^(ns|namespaces?|pvc?|persistentvolume\w*|crds?|nodes?|all)(\/|$)/.test(w)))) say('kubectl delete');
  } else if (/^(terraform|tofu|terragrunt|pulumi|cdk)$/.test(prog)) {
    if (words[0] === 'destroy' || (words[0] === 'apply' && has('-destroy', '--destroy'))) say(`${prog} destroy`);
  } else if (prog === 'aws') {
    if (words[0] === 's3' && ((words[1] === 'rm' && has('--recursive')) || (words[1] === 'rb' && has('--force')))) say(`s3 ${words[1]}`);
  } else if (prog === 'gsutil') {
    if (words[0] === 'rm' && args.some((a) => /^-[a-zA-Z]*[rR]/.test(a))) say('gsutil rm -r');
  } else if (prog === 'gh') {
    if (words[0] === 'repo' && words[1] === 'delete') say('gh repo delete');
  }
}

// ---- the guard's own files

const OWN = /(^|\/)(\.config\/agent-guard(\/|$)|\.claude\/?$|\.claude\/settings(\.local)?\.json$)/;
function tamperPath(target, call, ctx) {
  if (OWN.test(plain(target))) report(ctx, 'guard-tamper', 'ask', { path: show(target) }, call.text);
}
function tamper(call, ctx) {
  const { prog, args } = call;
  if (prog === 'mv' || prog === 'truncate' || prog === 'chmod' || (prog === 'sed' && args.some((a) => /^(-i|--in-place)/.test(a)))) {
    for (const a of args) if (!a.startsWith('-')) tamperPath(a, call, ctx);
  }
}
