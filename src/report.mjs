// Summary of the local log.

const pick = (sorted, q) => (sorted.length ? sorted[Math.min(sorted.length - 1, Math.floor(q * sorted.length))] : null);

export function summarize(entries, { days = null, now = Date.now() } = {}) {
  const since = days ? now - days * 86400_000 : -Infinity;
  const list = entries.filter((e) => !days || Date.parse(e.ts) >= since);
  const out = { total: list.length, pass: 0, ask: 0, deny: 0, sessions: new Set(list.map((e) => e.session).filter(Boolean)).size, rules: {}, recent: [], msP50: null, msP95: null, from: list[0]?.ts ?? null, to: list[list.length - 1]?.ts ?? null };
  for (const e of list) {
    if (e.decision in out) out[e.decision]++;
    for (const r of e.rules ?? []) out.rules[r] = (out.rules[r] ?? 0) + 1;
  }
  out.rules = Object.fromEntries(Object.entries(out.rules).sort((a, b) => b[1] - a[1]));
  out.recent = list.filter((e) => e.decision !== 'pass').slice(-5).reverse();
  const ms = list.map((e) => e.ms).filter((x) => typeof x === 'number').sort((a, b) => a - b);
  out.msP50 = pick(ms, 0.5);
  out.msP95 = pick(ms, 0.95);
  return out;
}

export function formatReport(s, { lang = 'ko', broken = 0 } = {}) {
  const t = (ko, en) => (lang === 'en' ? en : ko);
  if (!s.total) return t('아직 기록이 없습니다.', 'No entries yet.') + (broken ? t(` (읽지 못한 줄 ${broken}개)`, ` (${broken} unreadable lines)`) : '');
  const max = Math.max(...Object.values(s.rules), 1);
  const day = (ts) => String(ts).slice(0, 10);
  return [
    `agent-guard ${t('기록 요약', 'report')}  ${day(s.from)} ~ ${day(s.to)}`,
    '',
    `  ${t('검사', 'checked')} ${s.total}   ${t('통과', 'pass')} ${s.pass}   ${t('확인 요청', 'ask')} ${s.ask}   ${t('차단', 'deny')} ${s.deny}   ${t('세션', 'sessions')} ${s.sessions}`,
    ...(s.msP50 === null ? [] : [`  ${t('판단 시간', 'judging time')}  p50 ${s.msP50.toFixed(1)}ms   p95 ${s.msP95.toFixed(1)}ms ${t('(node 시작 시간 제외)', '(without node start-up)')}`]),
    ...(Object.keys(s.rules).length ? ['', `  ${t('많이 걸린 규칙', 'rules')}`] : []),
    ...Object.entries(s.rules).slice(0, 8).map(([r, n]) => `    ${r.padEnd(26)} ${'■'.repeat(Math.max(1, Math.round((n / max) * 16)))} ${n}`),
    ...(s.recent.length ? ['', `  ${t('최근에 멈춘 명령', 'latest stops')}`] : []),
    ...s.recent.map((e) => `    ${String(e.ts).slice(5, 16).replace('T', ' ')}  ${e.decision.padEnd(4)}  ${e.command ?? ''}`),
    ...(broken ? ['', `  ${t(`읽지 못해 건너뛴 줄 ${broken}개`, `${broken} unreadable lines skipped`)}`] : []),
  ].join('\n');
}

