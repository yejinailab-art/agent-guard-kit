// Reads the current branch from .git directly, so no git process is started.
import { readFileSync, statSync } from 'node:fs';
import { dirname, isAbsolute, join } from 'node:path';

export function currentBranch(dir) {
  try {
    for (let d = dir; d; d = dirname(d)) {
      let git = join(d, '.git');
      let st;
      try { st = statSync(git); } catch { if (dirname(d) === d) return null; continue; }
      if (st.isFile()) {
        const to = /^gitdir:\s*(.+)/.exec(readFileSync(git, 'utf8'))?.[1].trim();
        if (!to) return null;
        git = isAbsolute(to) ? to : join(d, to);
      }
      const head = readFileSync(join(git, 'HEAD'), 'utf8').trim();
      return /^ref: refs\/heads\/(.+)$/.exec(head)?.[1] ?? null;
    }
  } catch { /* unreadable */ }
  return null;
}
