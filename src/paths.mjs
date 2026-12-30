// Decides how dangerous it is to wipe a path, and which files hold secrets.
import { posix } from 'node:path';
import { UNKNOWN, SOME, REMOTE, SECRET, plain } from './marks.mjs';
import { resolvePath } from './analyze.mjs';

const TOP_SYSTEM = new Set(['etc', 'usr', 'bin', 'sbin', 'lib', 'lib32', 'lib64', 'boot', 'dev', 'proc', 'sys', 'var', 'opt', 'srv', 'run', 'mnt', 'media', 'snap', 'System', 'Library', 'Applications', 'Volumes', 'private', 'cores']);
const INNER_SYSTEM = /^\/(etc\/[^/]+|usr\/(bin|sbin|lib|lib32|lib64|share|local|include|src|libexec)|usr\/local\/(bin|lib|share|etc)|var\/(lib|log|spool|cache|db|www|mail|run|root)|private\/(etc|var)|(System|Library)\/[^/]+)$/;
const TEMP_ROOT = /^(\/private)?(\/tmp|\/var\/tmp)$/;
const PERSONAL = new Set(['Documents', 'Desktop', 'Downloads', 'Pictures', 'Movies', 'Videos', 'Music', 'Library', 'Dropbox', 'OneDrive', '.ssh', '.gnupg', '.aws', '.config', '.kube', '.claude', '.local', '.docker', 'projects', 'Projects', 'work', 'src', 'code', 'dev', 'repos']);
const EVERYTHING = /(^|\/)(\*\*?|\.\*|\*\.\*|\.\[!?\^?\.\]\*|\.\?\?\*|\.\.?[^/]?\*)$/;
const GLOB = /[*?[]/;

const FILL = new RegExp(`[${SOME}${SECRET}]`, 'g');
const UNKNOWNS = new RegExp(`[${UNKNOWN}${REMOTE}]`, 'g');

/** null when the target is narrow enough; otherwise {id, level, kind, path}. */
export function classifyTarget(arg, ctx) {
  UNKNOWNS.lastIndex = 0;
  if (UNKNOWNS.test(arg)) {
    const empty = arg.replace(UNKNOWNS, '');
    const hit = { id: 'rm-unknown', level: 'ask', kind: 'unknown', path: arg };
    if (!/[^/.*]/.test(empty)) return hit;
    // "$DIR/bin" becomes "/bin" when DIR is empty.
    if (arg.search(UNKNOWNS) === 0 && classifyKnown(empty, ctx)) return hit;
    return classifyKnown(arg.replace(UNKNOWNS, 'x'), ctx);
  }
  return classifyKnown(arg, ctx);
}

function classifyKnown(raw, ctx) {
  let arg = raw.replace(FILL, 'x');
  if (!arg) return null;
  const hit = (id, level, kind) => ({ id, level, kind, path: raw });
  while (arg.length > 1 && arg.endsWith('/')) arg = arg.slice(0, -1);
  let inside = false;
  const m = EVERYTHING.exec(arg);
  if (m) {
    inside = true;
    arg = arg.slice(0, m.index) || (m[1] ? '/' : '.');
  }
  if (/^~[\w.-]*$/.test(arg)) return hit('rm-home', 'deny', 'home');
  const abs = resolvePath(arg, ctx);
  if (abs === null) {
    const p = posix.normalize(arg);
    return p === '.' || /^(\.\.\/?)+$/.test(p) ? hit('rm-broad', 'ask', 'cwd') : null;
  }
  const path = abs.length > 1 ? abs.replace(/\/+$/, '') : abs;
  if (path === '/' || (/^\/[^/]+$/.test(path) && GLOB.test(path))) return hit('rm-root', 'deny', 'root');
  if (path === ctx.home || /^\/(home|Users)(\/[^/]+)?$/.test(path) || path === '/root') return hit('rm-home', 'deny', 'home');
  const parts = path.slice(1).split('/');
  if (parts.length === 1 && TOP_SYSTEM.has(parts[0])) return hit('rm-system', 'deny', 'system');
  if (TEMP_ROOT.test(path)) return hit('rm-broad', 'ask', 'temp');
  if (INNER_SYSTEM.test(path)) return hit('rm-system', 'ask', 'system');
  const start = ctx.startCwd;
  if (start && !ctx.remote) {
    if (path === start) return hit('rm-broad', 'ask', 'cwd');
    if (start.startsWith(`${path}/`)) return hit('rm-broad', 'ask', 'parent');
    if (path === `${start === '/' ? '' : start}/.git`) return hit('rm-broad', 'ask', 'git');
  }
  const home = ctx.home;
  if (home && path.startsWith(`${home}/`)) {
    const rest = path.slice(home.length + 1);
    if (PERSONAL.has(rest) || (!inside && !rest.includes('/') && GLOB.test(rest) && /^\.?\*/.test(rest))) return hit('rm-broad', 'ask', 'personal');
  }
  return null;
}

/** True for files that sit directly in system folders. */
export function isSystemFile(arg, ctx) {
  const abs = resolvePath(arg, ctx);
  return !!abs && /^\/(etc|boot|bin|sbin|usr\/(bin|sbin|lib)|System)\//.test(abs);
}

const SAFE_ENV = /^\.env\.(example|sample|template|tmpl|dist|defaults?|schema|vault)$|^\.env[.-](example|sample|template)\b/i;
const SECRET_NAMES = [
  /^\.env(rc|\.[\w.-]+)?$/i,
  /^[\w-]+\.env$/i,
  /^id_(rsa|dsa|ecdsa|ed25519)(_sk)?([._-][\w.-]+)?$/,
  /\.(key|p12|pfx|jks|keystore|ppk|kdbx)$/i,
  /^\.(netrc|pgpass|git-credentials|pypirc|htpasswd|my\.cnf)$/,
  /^_netrc$/,
  /^(credentials|secrets?|service[-_]?account[\w-]*|client_secret[\w.-]*|application_default_credentials)\.(json|ya?ml|toml|ini)$/i,
  /^secring\.gpg$/,
];
const SECRET_PATHS = [/(^|\/)\.aws\/credentials$/, /(^|\/)\.docker\/config\.json$/, /(^|\/)\.kube\/config$/, /^\/etc\/(shadow|gshadow|sudoers)$/, /(^|\/)\.config\/gh\/hosts\.yml$/, /(^|\/)\.claude\/\.credentials\.json$/];
const PUBLIC_PEM = /(cert|chain|ca|crt|pub|public|bundle)/i;

export function isSecretPath(arg, ctx, config = {}) {
  let p = plain(arg).replace(/\\/g, '/').replace(/[\uE000-\uE003]/g, 'x').replace(/\/+$/, '');
  if (!p || p.length > 4096) return false;
  const name = p.slice(p.lastIndexOf('/') + 1);
  if (!name || name === '.' || name === '..') return false;
  const any = (list) => (list ?? []).some((g) => wildcard(g).test(name) || wildcard(g).test(p));
  if (any(config.secretFilesAllow)) return false;
  if (any(config.secretFiles)) return true;
  if (SAFE_ENV.test(name) || /\.pub$/.test(name)) return false;
  if (GLOB.test(name)) {
    // Dot globs such as .env* or .e?v would reach the real file.
    if (name[0] === '.' || name.startsWith('id_')) return ['.env', '.env.local', '.netrc', 'id_rsa', 'id_ed25519'].some((n) => wildcard(name).test(n));
    p = p.replace(/[*?]/g, 'x');
    return /\.(key|p12|pfx|jks|keystore|pem|env)$/i.test(name);
  }
  if (/\.pem$/i.test(name)) return !PUBLIC_PEM.test(name);
  return SECRET_NAMES.some((r) => r.test(name)) || SECRET_PATHS.some((r) => r.test(p));
}

const cache = new Map();
/** Glob to RegExp: * and ? only, the whole string must match. */
export function wildcard(glob) {
  let r = cache.get(glob);
  if (!r) {
    const src = String(glob).replace(/[.+^${}()|\\]/g, '\\$&').replace(/\*+/g, '.*').replace(/\?/g, '.').replace(/\[(?![^\]]*\])/g, '\\[');
    try { r = new RegExp(`^${src}$`); } catch { r = /$^/; }
    cache.set(glob, r);
  }
  return r;
}
