// One line for Claude Code's statusLine: context, cost, branch, guard counts.
import { currentBranch } from './branch.mjs';
import { logFile, readLog } from './log.mjs';

const TAIL = 512 * 1024;
const paint = (on) => (code, s) => (on ? `\x1b[${code}m${s}\x1b[0m` : s);

export function guardCounts(sessionId, env) {
  const { entries } = readLog(logFile(env), TAIL);
  const n = { pass: 0, ask: 0, deny: 0 };
  for (const e of entries) if (e.session === sessionId && e.decision in n) n[e.decision]++;
  return n;
}

const compact = (n) => (n >= 1e6 ? `${(n / 1e6).toFixed(1)}M` : n >= 1000 ? `${Math.round(n / 1000)}k` : String(n));
const wide = (s) => [...s].reduce((w, c) => w + (/[\u1100-\u115f\u2e80-\ua4cf\uac00-\ud7a3\uf900-\ufaff\ufe30-\ufe6f\uff00-\uff60\uffe0-\uffe6]/.test(c) ? 2 : 1), 0);
const clean = (s) => String(s).replace(/[\x00-\x1f\x7f-\x9f]/g, '');

/** Every field may be missing or null; a part without data is left out. */
export function renderStatus(input, { env = process.env, lang = 'ko', color = !env.NO_COLOR, counts, branch } = {}) {
  const c = paint(color);
  const en = lang === 'en';
  const parts = []; // [priority, plain, painted]
  const push = (rank, plain, painted) => parts.push({ rank, plain, painted });
  const w = input?.context_window ?? {};
  const pct = typeof w.used_percentage === 'number' ? Math.max(0, Math.min(100, Math.round(w.used_percentage))) : null;
  if (pct !== null) {
    const cells = 10;
    const full = pct === 0 ? 0 : Math.max(1, Math.round((pct / 100) * cells));
    const tone = pct >= 85 ? '31' : pct >= 65 ? '33' : '32';
    const used = typeof w.total_input_tokens === 'number' && w.total_input_tokens > 0 ? ` ${compact(w.total_input_tokens)}` : '';
    const label = en ? 'context' : '컨텍스트';
    push(1, `${label} ${'━'.repeat(cells)} ${pct}%${used}`, `${label} ${c(tone, '━'.repeat(full))}${c('90', '━'.repeat(cells - full))} ${c(tone, `${pct}%`)}${c('90', used)}`);
  }
  const usd = input?.cost?.total_cost_usd;
  if (typeof usd === 'number' && usd >= 0) {
    const s = `$${usd.toFixed(2)}`;
    push(3, s, c('36', s));
  }
  const b = clean(branch !== undefined ? branch ?? '' : currentBranch(input?.workspace?.current_dir ?? input?.cwd) ?? '');
  if (b) { const s = `⎇ ${b.length > 28 ? `${b.slice(0, 27)}…` : b}`; push(4, s, c('35', s)); }
  const n = counts ?? (input?.session_id ? guardCounts(input.session_id, env) : { pass: 0, ask: 0, deny: 0 });
  const total = n.pass + n.ask + n.deny;
  const g = en ? [`guard ${total}`, `deny ${n.deny}`, `ask ${n.ask}`] : [`가드 ${total}건`, `차단 ${n.deny}`, `확인 ${n.ask}`];
  push(2, g.join(' · '), [g[0], c(n.deny ? '31' : '90', g[1]), c(n.ask ? '33' : '90', g[2])].join(c('90', ' · ')));

  // Claude Code passes the terminal width in COLUMNS and needs 4 columns itself.
  const max = (Number(env.COLUMNS) || 200) - 4;
  const width = () => parts.reduce((s, p) => s + wide(p.plain), 0) + 3 * (parts.length - 1);
  while (parts.length > 1 && width() > max) parts.splice(parts.indexOf(parts.reduce((a, p) => (p.rank > a.rank ? p : a))), 1);
  return parts.map((p) => p.painted).join(c('90', ' │ '));
}
