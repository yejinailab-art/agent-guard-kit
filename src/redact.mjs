// Masks secrets and personal details in text, line by line.
// Every rule reports spans on the plain text (colour codes removed), then the
// line is rebuilt so that colours survive.
const B = '(?<![A-Za-z0-9_])'; // left edge of a token
const E = '(?![A-Za-z0-9_])'; // right edge

// Fixed shapes. The name is what the mask shows.
const SHAPES = [
  ['anthropic-key', `${B}sk-ant-[A-Za-z0-9_-]{16,}`],
  ['openai-key', `${B}sk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{20,}`, keyLike],
  ['github-token', `${B}(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})`],
  ['gitlab-token', `${B}glpat-[A-Za-z0-9_-]{16,}`],
  ['aws-key-id', `${B}(?:AKIA|ASIA)[A-Z0-9]{16}${E}`],
  ['google-key', `${B}AIza[A-Za-z0-9_-]{30,}`],
  ['google-token', `${B}ya29\\.[A-Za-z0-9_-]{20,}`],
  ['slack-token', `${B}(?:xox[abeoprs]-[A-Za-z0-9-]{10,}|xapp-[A-Za-z0-9-]{10,})`],
  ['slack-webhook', 'https://hooks\\.slack\\.com/(?:services|workflows)/[A-Za-z0-9/_-]+'],
  ['discord-webhook', 'https://(?:\\w+\\.)?discord(?:app)?\\.com/api/webhooks/\\d+/[A-Za-z0-9_-]+'],
  ['stripe-key', `${B}(?:sk|rk|pk)_(?:live|test)_[A-Za-z0-9]{16,}`],
  ['webhook-secret', `${B}whsec_[A-Za-z0-9+/=]{16,}`],
  ['npm-token', `${B}npm_[A-Za-z0-9]{30,}`],
  ['pypi-token', `${B}pypi-[A-Za-z0-9_-]{40,}`],
  ['huggingface-token', `${B}hf_[A-Za-z0-9]{20,}`],
  ['sendgrid-key', `${B}SG\\.[A-Za-z0-9_-]{16,}\\.[A-Za-z0-9_-]{16,}`],
  ['shopify-token', `${B}shp(?:at|ca|pa|ss)_[a-fA-F0-9]{24,}`],
  ['digitalocean-token', `${B}do[oprt]_v1_[a-f0-9]{40,}`],
  ['telegram-token', `${B}\\d{8,10}:AA[A-Za-z0-9_-]{30,}`],
  ['jwt', `${B}eyJ[A-Za-z0-9_-]{8,}\\.eyJ[A-Za-z0-9_-]{8,}(?:\\.[A-Za-z0-9_-]*)?`],
].map(([name, src, test]) => ({ name, re: new RegExp(src, 'g'), test }));

// "sk-" also starts ordinary CSS class names, so ask for a key-like mix.
function keyLike(s) { return /\d/.test(s) && (/[A-Z]/.test(s) || /^sk-[a-z0-9]{32,}$/.test(s)); }

const KEYWORD = '(?:pass(?:word|wd|phrase)?|pwd|secret(?:[_-]?(?:access)?[_-]?key)?|(?:api|access|private|signing|encryption|auth|client)[_-]?(?:key|secret|token)|token|credential|authorization)';
// NAME=value, "name": "value", name: value
const ASSIGN = new RegExp(`(?<![A-Za-z0-9])((?:[A-Za-z0-9]{1,40}[_-]){0,6}${KEYWORD})(["']?\\s*(?::=|=>|[:=])\\s*)("[^"\\n]*"|'[^'\\n]*'|[^\\s,;)}\\]"'&]+)`, 'gi');
const CAMEL = new RegExp(`(?<![A-Za-z0-9])([a-z][A-Za-z0-9]*(?:Password|Secret|ApiKey|AccessKey|PrivateKey|SecretKey|Token))(["']?\\s*[:=]\\s*)("[^"\\n]*"|'[^'\\n]*'|[^\\s,;)}\\]"'&]+)`, 'g');
// Shell and .env style: the value runs to the next space, whatever it contains.
const ENV_LINE = /(?<![A-Za-z0-9_])((?:[A-Z0-9]{1,40}_){0,6}(?:PASS(?:WORD|WD|PHRASE)?|PWD|SECRET|TOKEN|API_?KEY|ACCESS_KEY|PRIVATE_KEY)(?:_[A-Z0-9_]{1,60})?)(=)([^\s"'][^\s]*)/g;
const FLAG = /(?<![\w-])(--(?:password|passwd|token|api-key|secret|access-token|auth-token|client-secret))[ =]("[^"\n]*"|'[^'\n]*'|[^\s"']+)/g;
const AUTH_HEADER = /\b(Bearer|Basic|Token)\s+([A-Za-z0-9._~+/=-]{12,})/g;
const URL_PASS = /(?<=\b[a-z][a-z0-9+.-]{1,20}:\/\/[^\s/:@]{0,100}:)([^\s/@]{1,200})(?=@)/gi;

const PLACEHOLDER = /^\[REDACTED:|^(?:\*+|x{3,}|\.{3,}|…|-+|<.*>|\[.*\]|\{.*|\$.*|%.*%|null|nil|none|undefined|true|false|yes|no|string|number|boolean|str|int|any|bytes|object|optional|required|redacted|hidden|masked|changeme|change[_-]me|example|placeholder|dummy|your[_-].*|my[_-]?(?:password|secret|token)|todo|empty|unset|missing|invalid|expired|password|secret|token|key)[.,!?]?$/i;
const CODE_REF = /^(?:process\.env|os\.|env\.|config\.|self\.|this\.|req\.|import\.|settings\.|secrets\.|vars\.)|\(|^[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)+$|^=|^>/;

const EMAIL = /(?<![A-Za-z0-9._%+-])([A-Za-z0-9][A-Za-z0-9._%+-]{0,63})@((?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,24})(?![A-Za-z0-9-])/g;
const FILE_TLD = /\.(png|jpe?g|gif|svg|webp|avif|ico|css|scss|js|mjs|cjs|ts|tsx|jsx|json|map|html?|md|py|rb|go|rs|txt|lock|tgz|zip|gz)$/i;

const PHONES = [
  // Korea: mobile, area codes, 070 and toll-free, with or without +82
  /(?<![\w.+-])(?:\+82[ .-]?(?:0\)?)?1[016-9]|01[016-9])[ .-]?\d{3,4}[ .-]?\d{4}(?![\w-]|\.\d)/g,
  /(?<![\w.+-])(?:\+82[ .-]?(?:2|[3-6]\d|70)|0(?:2|[3-6][1-5]|70|80|50\d?))[)]?[ .-]\d{3,4}[ .-]\d{4}(?![\w-]|\.\d)/g,
  // North America
  /(?<![\w.+-])(?:\+?1[ .-])?(?:\([2-9]\d{2}\) ?|[2-9]\d{2}[.-])[2-9]\d{2}[ .-]\d{4}(?![\w-]|\.\d)/g,
  // International with a plus sign
  /(?<![\w.+-])\+[1-9]\d{0,2}(?:[ .-]?\(?\d{1,4}\)?){2,5}(?![\w-]|\.\d)/g,
];

const HOMES = [
  /(?<![\w.:-])\/(?:home|Users)\/(?!Shared(?:\/|\b))[A-Za-z0-9._-]+/g,
  /(?<![A-Za-z])[A-Za-z]:(?:\\\\?|\/)Users(?:\\\\?|\/)(?!Public\b)[^\\/\s"'<>|:]+/g,
];

const ENTROPY_TOKEN = /(?<![A-Za-z0-9+/_=-])[A-Za-z0-9+/_-]{28,}={0,2}(?![A-Za-z0-9+/_=-])/g;

export function entropy(s) {
  const n = new Map();
  for (const c of s) n.set(c, (n.get(c) ?? 0) + 1);
  let h = 0;
  for (const k of n.values()) h -= (k / s.length) * Math.log2(k / s.length);
  return h;
}

// Random-looking: all three character classes, high entropy, no word shapes.
function looksRandom(s) {
  const core = s.replace(/=+$/, '');
  if (!/[a-z]/.test(core) || !/[A-Z]/.test(core) || (core.match(/\d/g) ?? []).length < 3) return false;
  if ((core.match(/\//g) ?? []).length > 2) return false; // more likely a path
  if (entropy(core) < 4.1) return false;
  // Identifiers and slugs are made of words; count how much of the text is words.
  const words = (core.match(/[A-Z]?[a-z]{4,}|[A-Z]{5,}/g) ?? []).join('').length;
  return words / core.length < 0.45;
}

const PEM_BEGIN = /-----BEGIN ((?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?)-----/;
const PEM_END = /-----END (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----/;
const ANSI = /\x1b(?:\[[0-9;:?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)|[@-Z\\-_])/g;

export function createRedactor(options = {}) {
  const allow = new Set(options.allow ?? []);
  const only = options.only ? new Set(options.only) : null;
  const seen = new Map();
  const numbers = {};
  const counts = {};
  let inKey = false;
  const home = options.home && options.home !== '/' && options.home.length > 3 ? options.home : null;

  const mask = (kind, value) => {
    counts[kind] = (counts[kind] ?? 0) + 1;
    if (kind === 'home') return '~';
    // The same value keeps the same number, so a log stays readable.
    const id = `${kind}\0${value}`;
    if (!seen.has(id)) seen.set(id, (numbers[kind] = (numbers[kind] ?? 0) + 1));
    return `[REDACTED:${kind}#${seen.get(id)}]`;
  };

  function spans(text) {
    const out = [];
    const add = (start, value, kind) => {
      if (!value || allow.has(value) || (only && !only.has(kind))) return;
      out.push({ start, end: start + value.length, kind });
    };
    for (const { name, re, test } of SHAPES) for (const m of text.matchAll(re)) if (!test || test(m[0])) add(m.index, m[0], name);
    for (const m of text.matchAll(URL_PASS)) if (!PLACEHOLDER.test(m[1])) add(m.index, m[1], 'password');
    for (const m of text.matchAll(AUTH_HEADER)) if (/\d/.test(m[2]) || entropy(m[2]) > 3.5) add(m.index + m[0].length - m[2].length, m[2], 'auth');
    for (const re of [ENV_LINE, ASSIGN, CAMEL]) for (const m of text.matchAll(re)) assigned(m[1], m[3], m.index + m[1].length + m[2].length, add);
    for (const m of text.matchAll(FLAG)) assigned('password', m[2], m.index + m[0].length - m[2].length, add);
    for (const m of text.matchAll(EMAIL)) if (m[1] !== 'git' && !FILE_TLD.test(m[2])) add(m.index, m[0], 'email');
    for (const re of PHONES) for (const m of text.matchAll(re)) {
      const digits = m[0].replace(/\D/g, '').length;
      if (digits >= 9 && digits <= 15) add(m.index, m[0], 'phone');
    }
    for (const re of HOMES) for (const m of text.matchAll(re)) add(m.index, m[0], 'home');
    if (home) {
      for (let i = text.indexOf(home); i >= 0; i = text.indexOf(home, i + home.length)) {
        if (!/[\w.-]/.test(text[i + home.length] ?? '') && !/[\w.:-]/.test(text[i - 1] ?? '')) add(i, home, 'home');
      }
    }
    for (const m of text.matchAll(ENTROPY_TOKEN)) {
      // Checksums such as sha512-... are public.
      if (/sha(1|256|384|512)[-:=]$/i.test(text.slice(Math.max(0, m.index - 8), m.index)) || /^sha(1|256|384|512)-/i.test(m[0])) continue;
      if (looksRandom(m[0])) add(m.index, m[0], 'high-entropy');
    }
    return merge(out);
  }

  function assigned(name, raw, at, add) {
    const quoted = /^["']/.test(raw);
    const value = quoted ? raw.slice(1, -1) : raw;
    if (value.length < 4 || PLACEHOLDER.test(value) || CODE_REF.test(value)) return;
    const passwordLike = /pass|pwd|secret/i.test(name);
    if (/^authorization$/i.test(name) && /^(bearer|basic|token|digest)$/i.test(value)) return;
    if (/^\d+$/.test(value) && !passwordLike) return; // token counts and ids
    if (/^[/~.]/.test(value) && /\//.test(value)) return; // a path to a key file
    if (/\s/.test(value) && !/pass/i.test(name)) return; // prose
    if (!passwordLike && !(/\d/.test(value) || (value.length >= 16 && entropy(value) > 3.2))) return;
    add(at + (quoted ? 1 : 0), value, passwordLike ? 'password' : 'secret');
  }

  function line(input) {
    const has = input.includes('\x1b');
    const codes = [];
    let text = input;
    if (has) {
      let removed = 0;
      text = input.replace(ANSI, (code, at) => { codes.push({ at: at - removed, code }); removed += code.length; return ''; });
    }
    if (inKey) {
      const end = PEM_END.exec(text);
      if (!end) return null;
      inKey = false;
      return text.slice(end.index + end[0].length) ? line(text.slice(end.index + end[0].length)) : null;
    }
    const begin = !only || only.has('private-key') ? PEM_BEGIN.exec(text) : null;
    if (begin) {
      const after = text.slice(begin.index + begin[0].length);
      const end = PEM_END.exec(after);
      const label = mask('private-key', `${begin.index}${after}${counts['private-key'] ?? 0}`);
      if (end) return (line(text.slice(0, begin.index)) ?? '') + label + (line(after.slice(end.index + end[0].length)) ?? '');
      inKey = true;
      return (line(text.slice(0, begin.index)) ?? '') + label;
    }
    const found = spans(text);
    if (!found.length) return input;
    let out = '';
    let pos = 0;
    let c = 0;
    const copy = (to) => {
      while (c < codes.length && codes[c].at <= to) { out += text.slice(pos, codes[c].at) + codes[c].code; pos = codes[c].at; c++; }
      out += text.slice(pos, to);
      pos = to;
    };
    for (const s of found) {
      copy(s.start);
      out += mask(s.kind, text.slice(s.start, s.end));
      pos = s.end;
      while (c < codes.length && codes[c].at <= s.end) out += codes[c++].code;
    }
    copy(text.length);
    return out;
  }

  return {
    /** One line without its line break. null means "drop this line" (inside a private key). */
    line,
    text(input) {
      const parts = String(input).split(/(\r?\n)/);
      let out = '';
      for (let i = 0; i < parts.length; i += 2) {
        const r = line(parts[i]);
        if (r !== null) out += r + (parts[i + 1] ?? '');
      }
      return out;
    },
    counts,
  };
}

// Overlaps: earlier rules in the list win, longer spans swallow shorter ones.
function merge(list) {
  const kept = [];
  for (const s of list) {
    const clash = kept.filter((k) => s.start < k.end && k.start < s.end);
    if (!clash.length) { kept.push(s); continue; }
    const start = Math.min(s.start, ...clash.map((k) => k.start));
    const end = Math.max(s.end, ...clash.map((k) => k.end));
    for (const k of clash) kept.splice(kept.indexOf(k), 1);
    kept.push({ start, end, kind: clash[0].kind });
  }
  return kept.sort((a, b) => a.start - b.start);
}

export const redact = (text, options) => createRedactor(options).text(text);
