// git subcommands that lose work or rewrite shared history.
import { UNKNOWN, plain, show } from './marks.mjs';
import { report, runScript, resolvePath, fork } from './analyze.mjs';
import { wildcard } from './paths.mjs';

const GLOBAL_VALUE = new Set(['-C', '-c', '--git-dir', '--work-tree', '--namespace', '--exec-path', '--super-prefix']);
export const DEFAULT_PROTECTED = ['main', 'master', 'trunk', 'develop', 'production', 'release', 'release/*'];

export function checkGit(call, ctx) {
  const args = call.args.map((a) => (a.includes(UNKNOWN) ? a : plain(a)));
  let dir = ctx.cwd;
  let i = 0;
  const alias = new Map();
  for (; i < args.length && args[i].startsWith('-'); i++) {
    if (!GLOBAL_VALUE.has(args[i])) continue;
    const v = args[++i] ?? '';
    const from = args[i - 1];
    if (from === '-C') dir = resolvePath(v, ctx);
    const m = from === '-c' && /^alias\.([^=]+)=([\s\S]*)$/.exec(v);
    if (m) alias.set(m[1], m[2]);
  }
  const verb = args[i];
  const rest = args.slice(i + 1);
  if (alias.has(verb)) {
    const body = alias.get(verb);
    runScript(body.startsWith('!') ? body.slice(1) : `git ${body}`, fork(ctx));
    return;
  }
  const say = (id, level, data) => report(ctx, id, level, data, call.text);
  const has = (...names) => rest.some((a) => names.includes(a));
  const short = (letter) => rest.some((a) => new RegExp(`^-[a-zA-Z]*${letter}`).test(a));
  const words = rest.filter((a) => !a.startsWith('-'));
  const isProtected = (b) => (ctx.root.config.protectedBranches ?? DEFAULT_PROTECTED).some((g) => wildcard(g).test(b));

  switch (verb) {
    case 'push': return push();
    case 'reset': if (has('--hard')) say('git-reset-hard', 'ask'); return;
    case 'clean':
      if ((short('f') || has('--force')) && !short('n') && !has('--dry-run')) say('git-clean', 'ask');
      return;
    case 'checkout':
    case 'restore': {
      const stagedOnly = verb === 'restore' && (has('--staged') || short('S')) && !has('--worktree') && !short('W');
      const whole = words.some((w) => /^(\.\/?|:\/|\*|:\(top\))$/.test(w));
      if ((whole && !stagedOnly) || (verb === 'checkout' && (short('f') || has('--force')))) say('git-discard', 'ask');
      return;
    }
    case 'switch': if (short('f') || has('--force', '--discard-changes')) say('git-discard', 'ask'); return;
    case 'branch':
      if ((short('D') || (has('--delete', '-d') && has('--force', '-f'))) && words.some(isProtected)) say('git-branch-delete', 'ask', { branch: words.find(isProtected) });
      return;
    case 'stash': if (words[0] === 'clear') say('git-discard', 'ask'); return;
    case 'filter-branch':
    case 'filter-repo': say('git-history', 'ask', { what: verb }); return;
    case 'reflog': if (words[0] === 'expire' && rest.some((a) => /^--expire(-unreachable)?=(now|all)/.test(a))) say('git-history', 'ask', { what: 'reflog expire' }); return;
    case 'gc': if (has('--prune=now', '--prune=all')) say('git-history', 'ask', { what: 'gc --prune=now' }); return;
    case 'update-ref': if (has('-d', '--delete')) say('git-history', 'ask', { what: 'update-ref -d' }); return;
    case 'submodule': {
      const k = rest.indexOf('foreach');
      if (k >= 0) runScript(rest.slice(k + 1).filter((a) => a !== '--recursive').join(' '), fork(ctx));
      return;
    }
    default:
  }

  function push() {
    if (short('n') || has('--dry-run')) return;
    const takes = new Set(['-o', '--push-option', '--repo', '--receive-pack', '--exec']);
    const pos = rest.filter((a, k) => !a.startsWith('-') && !takes.has(rest[k - 1]));
    let force = has('--force') || short('f');
    if (rest.lastIndexOf('--no-force') > rest.lastIndexOf('--force') && has('--no-force')) force = false;
    const lease = rest.some((a) => /^--force-with-lease(=|$)/.test(a));
    const remove = has('--delete') || short('d');
    if (has('--mirror')) { say('git-force-push', 'ask', { branch: '--mirror' }); return; }
    const refs = pos.slice(1);
    if (force && has('--all', '--branches')) { say('git-force-push-protected', 'deny', { branch: '--all' }); return; }
    const targets = refs.length ? refs : force || lease ? ['HEAD'] : [];
    for (const raw of targets) {
      const plus = raw.startsWith('+');
      const spec = plus ? raw.slice(1) : raw;
      const colon = spec.indexOf(':');
      let dst = (colon < 0 ? spec : spec.slice(colon + 1)).replace(/^refs\/heads\//, '');
      const gone = remove || (colon === 0 && dst !== '');
      if (dst === 'HEAD' || dst === '@') dst = ctx.root.branchOf(dir) ?? UNKNOWN;
      const branch = show(dst);
      const guess = dst.includes(UNKNOWN) || /[*?]/.test(dst);
      if (gone) { if (isProtected(dst)) say('git-delete-remote', 'deny', { branch }); continue; }
      if (force || plus) {
        if (isProtected(dst)) say('git-force-push-protected', 'deny', { branch });
        else if (guess) say('git-force-push', 'ask', { branch: refs.length ? branch : '?' });
      } else if (lease && isProtected(dst)) say('git-force-push', 'ask', { branch });
    }
  }
}
