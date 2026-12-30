// Command line entry. Modules load on demand to keep the guard hook quick.
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';

const BIN = join(dirname(dirname(fileURLToPath(import.meta.url))), 'bin', 'agent-guard.mjs');
const MAX_INPUT = 8 * 1024 * 1024;

const HELP = `agent-guard: Claude Code용 안전 도구 모음

  agent-guard check "<명령>"        명령을 실행하지 않고 판정만 봅니다
  agent-guard redact < log.txt      비밀 값과 개인정보를 가립니다 (--summary, --only a,b)
  agent-guard chime done|needs|error   알림음을 들어 봅니다 (--wav 파일)
  agent-guard statusline            상태 줄 (stdin으로 JSON을 받습니다)
  agent-guard report                로컬 기록 요약 (--days N, --json)
  agent-guard install               바뀔 내용만 보여 줍니다 (--dry-run과 같음)
      --write        실제로 저장 (백업을 먼저 만듭니다)
      --uninstall    우리 항목만 제거 (미리 보기, 저장하려면 --write 추가)
      --scope user|project|local   --settings <파일>
      --parts guard,chime,statusline   --node <node 경로>   --replace-statusline
  agent-guard hook guard|chime      Claude Code가 부르는 훅

English: check a command, redact text, play a chime, print the status line,
summarise the log, or preview and write the settings.json change.
`;

/** Whole stdin, with a size cap and a deadline: a stuck pipe must not hang a hook. */
export function readStdin({ limit = MAX_INPUT, ms = 5000 } = {}) {
  return new Promise((resolve) => {
    const chunks = [];
    let size = 0;
    const done = (why) => {
      clearTimeout(timer);
      process.stdin.removeAllListeners();
      process.stdin.on('error', () => {});
      process.stdin.pause();
      resolve({ text: Buffer.concat(chunks).toString('utf8'), problem: why });
    };
    const timer = setTimeout(() => done('stdin timeout'), ms);
    process.stdin.on('data', (c) => { size += c.length; if (size > limit) done('stdin too large'); else chunks.push(c); });
    process.stdin.on('end', () => done(null));
    process.stdin.on('error', () => done('stdin error'));
  });
}

const option = (args, name) => {
  const i = args.indexOf(name);
  if (i >= 0) return args[i + 1];
  return args.find((a) => a.startsWith(`${name}=`))?.slice(name.length + 1);
};

export async function main(argv, env = process.env) {
  const [cmd, ...args] = argv;
  switch (cmd) {
    case 'hook': return args[0] === 'chime' ? hookChime(env) : args[0] === 'guard' ? hookGuard(env) : usage();
    case 'check': return check(args, env);
    case 'redact': return redactCommand(args, env);
    case 'chime': return chimeCommand(args, env);
    case 'statusline': return statusline(env);
    case 'report': return report(args, env);
    case 'install': return installCommand(args, env);
    case undefined:
    case 'help':
    case '-h':
    case '--help': process.stdout.write(HELP); return 0;
    default: return usage();
  }
}

function usage() { process.stderr.write(HELP); return 64; }

// Fail-safe order: a readable verdict, else "ask", else exit 2 (block).
async function hookGuard(env) {
  const started = performance.now();
  try {
    const [{ judgeHook, hookOutput }, { loadConfig }] = await Promise.all([import('./guard.mjs'), import('./config.mjs')]);
    const config = loadConfig(env);
    const { text, problem } = await readStdin();
    let input = null;
    if (!problem) { try { input = JSON.parse(text.replace(/^\uFEFF/, '')); } catch { /* judged below */ } }
    const result = judgeHook(input, { config, env });
    process.stdout.write(hookOutput(result, config.lang));
    await record(input, result, performance.now() - started, config, env);
    return 0;
  } catch (e) {
    process.stderr.write(`agent-guard: 내부 오류로 이 명령을 막았습니다 / blocked, internal error: ${e?.message ?? e}\n`);
    return 2;
  }
}

async function record(input, result, ms, config, env) {
  const { appendLog } = await import('./log.mjs');
  const entry = { ts: new Date().toISOString(), session: typeof input?.session_id === 'string' ? input.session_id : null, tool: typeof input?.tool_name === 'string' ? input.tool_name : null, decision: result.decision, ms: Math.round(ms * 10) / 10 };
  if (result.decision !== 'pass') {
    const { redact } = await import('./redact.mjs');
    entry.rules = [...new Set(result.findings.map((f) => f.id))];
    const raw = result.findings[0].text || String(input?.tool_input?.command ?? '');
    entry.command = redact(raw, { home: env.HOME, allow: config.redact.allow }).replace(/\s+/g, ' ').slice(0, 200);
  }
  appendLog(entry, config, env);
}

// Exit code 2 on Stop would keep Claude working, so this hook always exits 0.
async function hookChime(env) {
  try {
    const [{ chime, kindFor }, { loadConfig }] = await Promise.all([import('./chime.mjs'), import('./config.mjs')]);
    const { text } = await readStdin({ ms: 2000 });
    const kind = kindFor(JSON.parse(text));
    if (kind && (await chime(kind, loadConfig(env), { env })) === 'bell') process.stdout.write(JSON.stringify({ terminalSequence: '\x07' }));
  } catch { /* silence is the safe answer */ }
  return 0;
}

async function check(args, env) {
  const [{ judge }, { loadConfig }, { message }, { homedir }] = await Promise.all([import('./guard.mjs'), import('./config.mjs'), import('./messages.mjs'), import('node:os')]);
  const config = loadConfig(env);
  const json = args.includes('--json');
  const shell = option(args, '--shell') ?? 'bash';
  const words = args.filter((a, i) => a !== '--json' && !a.startsWith('--shell') && args[i - 1] !== '--shell');
  const command = words.length && words[0] !== '-' ? words.join(' ') : (await readStdin()).text;
  const r = judge(command, { cwd: process.cwd(), home: env.HOME || homedir(), env, config, shell });
  if (json) process.stdout.write(`${JSON.stringify({ decision: r.decision, findings: r.findings.map((f) => ({ id: f.id, level: f.level, reason: message(f, config.lang) })) })}\n`);
  else {
    const word = config.lang === 'en' ? { pass: 'PASS', ask: 'ASK', deny: 'DENY' } : { pass: '통과', ask: '확인', deny: '차단' };
    const color = process.stdout.isTTY && !env.NO_COLOR ? { pass: '\x1b[32m', ask: '\x1b[33m', deny: '\x1b[31m' }[r.decision] : '';
    process.stdout.write(`${color}${word[r.decision]}${color && '\x1b[0m'}  ${command.trim()}\n`);
    for (const f of r.findings) process.stdout.write(`      ${f.id}: ${message(f, config.lang)}\n`);
  }
  return { pass: 0, ask: 10, deny: 11 }[r.decision];
}

async function redactCommand(args, env) {
  const [{ createRedactor }, { loadConfig }] = await Promise.all([import('./redact.mjs'), import('./config.mjs')]);
  const config = loadConfig(env);
  if (config.error) process.stderr.write(`agent-guard: config.json 오류, 기본값 사용 / using defaults: ${config.error}\n`);
  const r = createRedactor({ allow: config.redact.allow, only: option(args, '--only')?.split(','), home: env.HOME });
  process.stdin.setEncoding('utf8');
  process.stdout.on('error', () => process.exit(0)); // the reader went away
  let rest = '';
  for await (const chunk of process.stdin) {
    rest += chunk;
    const lines = rest.split('\n');
    rest = lines.pop();
    let out = '';
    for (const l of lines) {
      const cr = l.endsWith('\r');
      const m = r.line(cr ? l.slice(0, -1) : l);
      if (m !== null) out += `${m}${cr ? '\r' : ''}\n`;
    }
    if (out && !process.stdout.write(out)) await new Promise((ok) => process.stdout.once('drain', ok));
  }
  if (rest) process.stdout.write(r.line(rest) ?? '');
  if (args.includes('--summary')) {
    const n = Object.entries(r.counts);
    process.stderr.write(`${n.length ? n.map(([k, v]) => `${k} ${v}`).join(', ') : '0'}\n`);
  }
  return 0;
}

async function chimeCommand(args, env) {
  const [{ chime, KINDS }, { loadConfig }] = await Promise.all([import('./chime.mjs'), import('./config.mjs')]);
  const kind = args[0];
  if (!KINDS.includes(kind)) { process.stderr.write(`${KINDS.join(' | ')}\n`); return 64; }
  const config = loadConfig(env);
  const out = option(args, '--wav');
  if (out) {
    const [{ wav }, { writeFileSync }] = await Promise.all([import('./synth.mjs'), import('node:fs')]);
    writeFileSync(out, wav(kind, config.chime.volume));
    process.stdout.write(`${out}\n`);
    return 0;
  }
  const result = await chime(kind, config, { env });
  process.stdout.write(`${result === 'bell' ? '\x07' : ''}${kind}: ${result}\n`);
  return 0;
}

async function statusline(env) {
  const { renderStatus } = await import('./statusline.mjs');
  const { loadConfig } = await import('./config.mjs');
  const { text } = await readStdin({ ms: 2000 });
  let input = null;
  try { input = JSON.parse(text); } catch { /* shown as missing below */ }
  const config = loadConfig(env);
  if (!input || typeof input !== 'object') { process.stdout.write(config.lang === 'en' ? 'agent-guard: no status data\n' : 'agent-guard: 상태 정보를 읽지 못했습니다\n'); return 0; }
  process.stdout.write(`${renderStatus(input, { env, lang: config.lang })}\n`);
  return 0;
}

async function report(args, env) {
  const [{ readLog, logFile }, { summarize, formatReport }, { loadConfig }] = await Promise.all([import('./log.mjs'), import('./report.mjs'), import('./config.mjs')]);
  const { entries, broken } = readLog(logFile(env));
  const days = option(args, '--days');
  if (days !== undefined && !(Number(days) > 0)) { process.stderr.write('--days N\n'); return 64; }
  const s = summarize(entries, { days: days ? Number(days) : null });
  process.stdout.write(args.includes('--json') ? `${JSON.stringify({ ...s, broken })}\n` : `${formatReport(s, { lang: loadConfig(env).lang, broken })}\n`);
  return 0;
}

const NOTES = {
  'statusline-kept': '이미 쓰는 statusLine이 있어 그대로 두었습니다. 바꾸려면 --replace-statusline',
  'hooks-disabled': 'disableAllHooks가 true라서 훅이 실행되지 않습니다',
};

async function installCommand(args, env) {
  const { install, uninstall, settingsPath, diff } = await import('./install.mjs');
  const scope = option(args, '--scope') ?? 'user';
  const parts = (option(args, '--parts') ?? 'guard,chime,statusline').split(',');
  if (!['user', 'project', 'local'].includes(scope) || parts.some((p) => !['guard', 'chime', 'statusline'].includes(p))) return usage();
  const write = args.includes('--write') && !args.includes('--dry-run');
  const removing = args.includes('--uninstall');
  if (!removing && /[\\/]_npx[\\/]/.test(BIN)) {
    process.stderr.write('npx 임시 폴더에서는 설치하지 않습니다. 저장소를 내려받거나 npm install -g로 설치한 뒤 다시 실행해 주세요.\n');
    return 1;
  }
  const file = option(args, '--settings') ?? settingsPath({ scope, env });
  let r;
  try {
    r = removing ? uninstall({ file, write, env }) : install({ file, bin: BIN, write, env, node: option(args, '--node') ?? 'node', parts, replaceStatusLine: args.includes('--replace-statusline') });
  } catch (e) { process.stderr.write(`agent-guard: ${e.message}\n`); return 1; }
  const out = [`${removing ? '제거' : '설치'} 대상: ${file}`];
  if (r.same) out.push('바꿀 것이 없습니다.');
  else out.push('', diff(r.before, r.after), '');
  for (const n of r.notes) out.push(`참고: ${NOTES[n]}`);
  if (r.written) out.push(...(r.backup ? [`백업: ${r.backup}`] : []), '저장했습니다. Claude Code에서 /hooks로 확인할 수 있습니다.');
  else if (!r.same) out.push('미리 보기입니다. 저장하려면 --write를 붙여 주세요.');
  process.stdout.write(`${out.join('\n')}\n`);
  return 0;
}
