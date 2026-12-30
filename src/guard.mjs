// The PreToolUse hook. Contract, from the official hooks reference:
//   stdin   JSON with tool_name, tool_input, cwd, session_id
//   stdout  hookSpecificOutput.permissionDecision = "ask" | "deny", exit 0
//   silence means "no opinion": the normal permission flow goes on.
// This hook never answers "allow", so it cannot loosen anything.
import { homedir } from 'node:os';
import { analyze } from './analyze.mjs';
import { analyzePowerShell } from './powershell.mjs';
import { isSecretPath } from './paths.mjs';
import { message } from './messages.mjs';
import { currentBranch } from './branch.mjs';
import { DEFAULTS } from './config.mjs';

export const MAX_COMMAND = 200_000;
const RANK = { pass: 0, ask: 1, deny: 2 };

/** Judge one shell command. Pure apart from reading .git/HEAD. */
export function judge(command, options = {}) {
  const config = options.config ?? DEFAULTS;
  const opts = { cwd: options.cwd, home: options.home, env: options.env, config, branchOf: options.branchOf ?? currentBranch };
  let findings;
  if (command.length > MAX_COMMAND) findings = [{ id: 'unparsed', level: 'ask', data: { why: 'too long' }, text: command.slice(0, 200) }];
  else if (options.shell === 'powershell') findings = judgePowerShell(command, opts);
  else findings = analyze(command, opts).findings;
  return settle(findings, config);
}

function judgePowerShell(command, opts) {
  const root = { findings: [], commands: [], steps: 0, config: opts.config, branchOf: opts.branchOf, env: {} };
  const cwd = opts.cwd ?? null;
  analyzePowerShell(command, { root, cwd, startCwd: cwd, home: opts.home ?? null, vars: new Map(), funcs: new Map(), stack: [], downloads: new Set(), depth: 0, capture: null, remote: '' });
  return root.findings;
}

function settle(found, config) {
  const findings = [];
  for (const f of found) {
    const set = config.builtin?.[f.id];
    if (set === 'off') continue;
    findings.push(set ? { ...f, level: set } : f);
  }
  if (config.error) findings.push({ id: 'config-error', level: 'ask', data: { why: config.error }, text: '' });
  findings.sort((a, b) => RANK[b.level] - RANK[a.level]);
  return { decision: findings[0]?.level ?? 'pass', findings };
}

/** Judge a whole hook payload (already parsed JSON). */
export function judgeHook(input, { config = DEFAULTS, env = process.env } = {}) {
  const bad = (why) => settle([{ id: 'bad-input', level: config.onBadInput ?? 'ask', data: { why }, text: '' }], config);
  if (!input || typeof input !== 'object' || Array.isArray(input)) return bad('not an object');
  const tool = input.tool_name;
  if (typeof tool !== 'string') return bad('no tool_name');
  const args = input.tool_input;
  const home = env.HOME || env.USERPROFILE || homedir();
  const cwd = typeof input.cwd === 'string' ? input.cwd : null;
  if (tool === 'Bash' || tool === 'PowerShell' || tool === 'Monitor') {
    // A Monitor call can watch a socket and then carries no command.
    if (tool === 'Monitor' && args && args.command === undefined) return settle([], { ...config, error: null });
    if (typeof args?.command !== 'string') return bad('no command');
    return judge(args.command, { cwd, home, env, config, shell: tool === 'PowerShell' ? 'powershell' : 'bash' });
  }
  if (tool === 'Read' || tool === 'Grep') {
    const path = tool === 'Read' ? args?.file_path : args?.path;
    if (path === undefined && tool === 'Grep') return settle([], { ...config, error: null });
    if (typeof path !== 'string') return bad('no path');
    const hit = isSecretPath(path, { cwd, home }, config);
    return settle(hit ? [{ id: 'secret-read', level: 'ask', data: { path }, text: `${tool} ${path}` }] : [], config);
  }
  return { decision: 'pass', findings: [] };
}

/** The JSON for stdout, or '' when the guard has no opinion. */
export function hookOutput(result, lang) {
  if (result.decision === 'pass') return '';
  const lines = [...new Set(result.findings.filter((f) => f.level === result.decision).map((f) => message(f, lang)))].slice(0, 4);
  const tip = result.decision === 'deny' && lang !== 'en' ? '\n이 명령은 실행하지 않았습니다. 꼭 필요하면 사용자가 직접 실행해야 합니다.'
    : result.decision === 'deny' ? '\nThe command was not run. If it is really needed, the user has to run it.' : '';
  return JSON.stringify({
    hookSpecificOutput: { hookEventName: 'PreToolUse', permissionDecision: result.decision, permissionDecisionReason: `agent-guard: ${lines.join(' / ')}${tip}` },
  });
}
