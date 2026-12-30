// A forgiving parser for POSIX/bash command lines.
// It never runs anything: text in, syntax tree out.
//
// Word pieces:
//   {k:'lit', v, q}                 literal text (q = came from quotes or a backslash)
//   {k:'var', name, op, arg, q}     $x, ${x}, ${x:-word}
//   {k:'cmd', body, q}              $(...) or `...`
//   {k:'proc', body}                <(...) or >(...)
//   {k:'arith', q}                  $((...))
//   {k:'array', words}              x=(a b c)

export class ShellSyntaxError extends Error {}

const MAX_DEPTH = 60;
const META = new Set([' ', '\t', '\n', ';', '&', '|', '<', '>', '(', ')']);
const RESERVED_END = new Set(['then', 'elif', 'else', 'fi', 'do', 'done', 'esac', '}']);

const ANSI_C = { n: '\n', t: '\t', r: '\r', a: '\x07', b: '\b', e: '\x1b', E: '\x1b', f: '\f', v: '\v', '\\': '\\', "'": "'", '"': '"', '?': '?' };

export function parseShell(src) {
  const p = new Parser(String(src).replace(/\r\n/g, '\n'), 0);
  const list = p.list(null);
  p.blank();
  if (p.i < p.s.length) throw new ShellSyntaxError(`unexpected "${p.s[p.i]}" at ${p.i}`);
  return list;
}

class Parser {
  constructor(s, depth) {
    this.s = s;
    this.i = 0;
    this.depth = depth;
    this.pending = []; // here-docs whose body starts after the next newline
  }

  fail(msg) { throw new ShellSyntaxError(`${msg} at ${this.i}`); }

  enter() { if (++this.depth > MAX_DEPTH) this.fail('nesting too deep'); }
  leave() { this.depth--; }

  // Spaces, line continuations and comments.
  blank() {
    const { s } = this;
    for (;;) {
      const c = s[this.i];
      if (c === ' ' || c === '\t') this.i++;
      else if (c === '\\' && s[this.i + 1] === '\n') this.i += 2;
      else if (c === '#') while (this.i < s.length && s[this.i] !== '\n') this.i++;
      else return;
    }
  }

  newlines() {
    for (;;) {
      this.blank();
      if (this.s[this.i] !== '\n') return;
      this.newline();
    }
  }

  newline() {
    this.i++;
    for (const h of this.pending.splice(0)) this.readHeredoc(h);
  }

  readHeredoc(h) {
    const lines = [];
    while (this.i < this.s.length) {
      let end = this.s.indexOf('\n', this.i);
      if (end < 0) end = this.s.length;
      let line = this.s.slice(this.i, end);
      this.i = Math.min(end + 1, this.s.length);
      if (h.strip) line = line.replace(/^\t+/, '');
      if (line === h.delim) break;
      lines.push(line);
    }
    h.redir.body = lines.join('\n');
    if (h.quoted) h.redir.pieces = [{ k: 'lit', v: h.redir.body, q: true }];
    else {
      const sub = new Parser(h.redir.body, this.depth);
      h.redir.pieces = sub.doubleQuoted(true);
    }
  }

  // A bare word at the cursor, only if it is a whole token.
  peekBare() {
    const m = /^(\[\[|[A-Za-z]+|[{}!])(?=$|[\s;&|<>()])/.exec(this.s.slice(this.i, this.i + 12));
    return m ? m[1] : null;
  }

  list(close) {
    this.enter();
    const items = [];
    for (;;) {
      this.newlines();
      const c = this.s[this.i];
      if (c === undefined) {
        if (close) this.fail(`missing ${close}`);
        break;
      }
      if (c === ')') { if (close === ')') break; this.fail('unexpected )'); }
      if (c === ';' && close === ';;' && /^;;?&?/.test(this.s.slice(this.i))) break;
      const bare = this.peekBare();
      if (bare && RESERVED_END.has(bare)) {
        if (close && close !== ')') break;
        this.fail(`unexpected ${bare}`);
      }
      const node = this.pipeline();
      this.blank();
      let sep = '';
      const two = this.s.slice(this.i, this.i + 2);
      if (two === '&&' || two === '||') { sep = two; this.i += 2; }
      else if (two === ';;' || two === ';&') { if (close !== ';;') this.fail('unexpected ;;'); }
      else if (this.s[this.i] === ';' || this.s[this.i] === '&') sep = this.s[this.i++];
      items.push({ node, sep });
    }
    this.leave();
    return { type: 'list', items };
  }

  pipeline() {
    const stages = [];
    let negated = false;
    for (;;) {
      this.blank();
      const bare = stages.length ? null : this.peekBare();
      if (bare === '!') { negated = true; this.i++; continue; }
      stages.push(this.command());
      this.blank();
      if (this.s[this.i] === '|' && this.s[this.i + 1] !== '|') {
        this.i += this.s[this.i + 1] === '&' ? 2 : 1;
        this.newlines();
      } else break;
    }
    return { type: 'pipe', stages, negated };
  }

  command() {
    this.blank();
    const { s } = this;
    if (s[this.i] === '(') {
      if (s[this.i + 1] === '(') {
        const end = this.arithEnd(this.i + 2);
        if (end > 0) { this.i = end; return { type: 'arith', redirs: this.redirs() }; }
      }
      this.i++;
      const body = this.list(')');
      this.i++;
      return { type: 'subshell', body, redirs: this.redirs() };
    }
    const bare = this.peekBare();
    switch (bare) {
      case '{': {
        this.i++;
        const body = this.list('}');
        this.expect('}');
        return { type: 'group', body, redirs: this.redirs() };
      }
      case 'if': {
        this.i += 2;
        const parts = [this.list('then')];
        this.expect('then');
        for (;;) {
          parts.push(this.list('fi'));
          const w = this.peekBare();
          this.i += w ? w.length : 0;
          if (w === 'fi') break;
          if (w === 'elif') { parts.push(this.list('then')); this.expect('then'); }
          else if (w !== 'else') this.fail('broken if');
        }
        return { type: 'if', parts, redirs: this.redirs() };
      }
      case 'while':
      case 'until': {
        this.i += 5;
        const cond = this.list('do');
        this.expect('do');
        const body = this.list('done');
        this.expect('done');
        return { type: 'while', cond, body, redirs: this.redirs() };
      }
      case 'for':
      case 'select': return this.forLoop(bare);
      case 'case': return this.caseOf();
      case 'function': {
        this.i += 8;
        this.blank();
        const name = this.plainName();
        this.blank();
        if (s[this.i] === '(') { this.i++; this.blank(); if (s[this.i++] !== ')') this.fail('broken function'); }
        this.newlines();
        return { type: 'func', name, body: this.command() };
      }
      case '[[': {
        this.i += 2;
        const words = [];
        for (;;) {
          this.newlines();
          if (this.i >= s.length) this.fail('missing ]]');
          if (s.startsWith(']]', this.i)) { this.i += 2; break; }
          if ('&|<>();'.includes(s[this.i]) && !/^[<>]\(/.test(s.slice(this.i, this.i + 2))) { this.i++; continue; }
          words.push(this.word());
        }
        return { type: 'cond', words, redirs: this.redirs() };
      }
      default: return this.simple();
    }
  }

  expect(word) {
    this.newlines();
    if (this.peekBare() !== word) this.fail(`missing ${word}`);
    this.i += word.length;
  }

  plainName() {
    const m = /^[^\s;&|<>()]+/.exec(this.s.slice(this.i));
    if (!m) this.fail('missing name');
    this.i += m[0].length;
    return m[0];
  }

  forLoop(kind) {
    this.i += kind.length;
    this.blank();
    let words = null;
    let name = '';
    if (this.s.startsWith('((', this.i)) {
      const end = this.arithEnd(this.i + 2);
      if (end < 0) this.fail('broken for');
      this.i = end;
    } else {
      name = this.plainName();
      this.newlines();
      if (this.peekBare() === 'in') {
        this.i += 2;
        words = [];
        for (;;) {
          this.blank();
          const c = this.s[this.i];
          if (c === undefined || c === ';' || c === '\n') break;
          words.push(this.word());
        }
      }
    }
    this.blank();
    if (this.s[this.i] === ';') this.i++;
    this.newlines();
    const brace = this.peekBare() === '{';
    this.expect(brace ? '{' : 'do');
    const body = this.list(brace ? '}' : 'done');
    this.expect(brace ? '}' : 'done');
    return { type: 'for', name, words, body, redirs: this.redirs() };
  }

  caseOf() {
    this.i += 4;
    this.blank();
    const subject = this.word();
    this.expect('in');
    const clauses = [];
    for (;;) {
      this.newlines();
      if (this.peekBare() === 'esac') { this.i += 4; break; }
      if (this.i >= this.s.length) this.fail('missing esac');
      if (this.s[this.i] === '(') this.i++;
      for (;;) {
        this.blank();
        this.word();
        this.blank();
        if (this.s[this.i] === '|') { this.i++; continue; }
        if (this.s[this.i] === ')') { this.i++; break; }
        this.fail('broken case pattern');
      }
      clauses.push(this.list(';;'));
      this.newlines();
      const m = /^;(;&?|&)/.exec(this.s.slice(this.i, this.i + 3));
      if (m) this.i += m[0].length;
    }
    return { type: 'case', subject, clauses, redirs: this.redirs() };
  }

  simple() {
    const { s } = this;
    const start = this.i;
    const node = { type: 'simple', assigns: [], words: [], redirs: [], text: '' };
    let end = start;
    for (;;) {
      this.blank();
      const c = s[this.i];
      if (c === undefined || c === '\n' || c === ';' || c === '|' || c === ')') break;
      const r = this.redir();
      if (r) { node.redirs.push(r); end = this.i; continue; }
      if (c === '&') break;
      if (c === '(') {
        // name() { ... }
        const w = node.words.length === 1 && !node.assigns.length && bareText(node.words[0]);
        const m = w && /^\(\s*\)/.exec(s.slice(this.i));
        if (!m) this.fail('unexpected (');
        this.i += m[0].length;
        this.newlines();
        return { type: 'func', name: w, body: this.command() };
      }
      const word = this.word(!node.words.length);
      const a = !node.words.length && asAssign(word);
      if (a) node.assigns.push(a);
      else node.words.push(word);
      end = this.i;
    }
    if (end === start) this.fail('empty command');
    node.text = s.slice(start, end);
    return node;
  }

  redirs() {
    const out = [];
    for (;;) {
      this.blank();
      const r = this.redir();
      if (!r) return out;
      out.push(r);
    }
  }

  redir() {
    const m = /^(\d+|\{\w+\})?(&>>|&>|<<<|<<-|<<|<>|<&|>&|>>|>\||<|>)/.exec(this.s.slice(this.i, this.i + 24));
    if (!m) return null;
    const op = m[2];
    // <( and >( are process substitutions, which belong to a word.
    if ((op === '<' || op === '>') && this.s[this.i + m[0].length] === '(') return null;
    this.i += m[0].length;
    this.blank();
    const r = { op, fd: m[1] ?? null, word: this.word() };
    if (op === '<<' || op === '<<-') {
      const delim = r.word.map((p) => p.v ?? '').join('');
      this.pending.push({ redir: r, delim, strip: op === '<<-', quoted: r.word.some((p) => p.q) });
      r.pieces = [];
    }
    return r;
  }

  word(allowArray = false) {
    const { s } = this;
    const out = [];
    const start = this.i;
    const lit = (v, q) => {
      const last = out[out.length - 1];
      if (last && last.k === 'lit' && last.q === q) last.v += v;
      else out.push({ k: 'lit', v, q });
    };
    while (this.i < s.length) {
      const c = s[this.i];
      if ((c === '<' || c === '>') && s[this.i + 1] === '(') {
        this.i += 2;
        const body = this.list(')');
        this.i++;
        out.push({ k: 'proc', body });
        continue;
      }
      if (c === '(' && this.i > start) {
        const prev = s[this.i - 1];
        if (allowArray && prev === '=' && out.length === 1 && /^[A-Za-z_]\w*\+?=$/.test(out[0].v ?? '')) {
          out.push(this.array());
          continue;
        }
        if ('?*+@!'.includes(prev)) { lit(this.extglob(), false); continue; }
      }
      if (META.has(c)) break;
      if (c === '\\') {
        if (s[this.i + 1] === '\n') { this.i += 2; continue; }
        lit(s[this.i + 1] ?? '\\', true);
        this.i += 2;
      } else if (c === "'") {
        const end = s.indexOf("'", this.i + 1);
        if (end < 0) this.fail("unclosed '");
        lit(s.slice(this.i + 1, end), true);
        this.i = end + 1;
      } else if (c === '"') {
        this.i++;
        const inner = this.doubleQuoted(false);
        if (!inner.length) lit('', true);
        out.push(...inner);
      } else if (c === '$' && s[this.i + 1] === "'") {
        this.i += 2;
        lit(this.ansiC(), true);
      } else if (c === '$' && s[this.i + 1] === '"') {
        this.i++;
      } else if (c === '$') {
        const p = this.dollar(false);
        if (p) out.push(p); else { lit('$', false); this.i++; }
      } else if (c === '`') {
        out.push(this.backtick(false));
      } else {
        lit(c, false);
        this.i++;
      }
    }
    if (this.i === start) this.fail('expected a word');
    return out;
  }

  array() {
    this.i++;
    const words = [];
    for (;;) {
      this.newlines();
      if (this.i >= this.s.length) this.fail('missing )');
      if (this.s[this.i] === ')') { this.i++; break; }
      words.push(this.word());
    }
    return { k: 'array', words };
  }

  extglob() {
    let depth = 0;
    const from = this.i;
    for (; this.i < this.s.length; this.i++) {
      if (this.s[this.i] === '(') depth++;
      else if (this.s[this.i] === ')' && --depth === 0) { this.i++; return this.s.slice(from, this.i); }
    }
    return this.fail('missing )');
  }

  ansiC() {
    const { s } = this;
    let v = '';
    while (this.i < s.length) {
      const c = s[this.i];
      if (c === "'") { this.i++; return v; }
      if (c !== '\\') { v += c; this.i++; continue; }
      const m = /^\\(x[0-9a-fA-F]{1,2}|u[0-9a-fA-F]{1,4}|U[0-9a-fA-F]{1,8}|[0-7]{1,3}|c.|.)/s.exec(s.slice(this.i, this.i + 10));
      if (!m) this.fail("unclosed $'");
      const e = m[1];
      if (/^[xuU]./.test(e)) { const n = parseInt(e.slice(1), 16); v += n <= 0x10ffff ? String.fromCodePoint(n) : ''; }
      else if (/^[0-7]/.test(e)) v += String.fromCharCode(parseInt(e, 8) & 255);
      else v += ANSI_C[e] ?? e;
      this.i += m[0].length;
    }
    return this.fail("unclosed $'");
  }

  // Cursor is after the opening quote. With heredoc=true, reads to the end.
  doubleQuoted(heredoc) {
    const { s } = this;
    const out = [];
    let buf = '';
    const flush = () => { if (buf) { out.push({ k: 'lit', v: buf, q: true }); buf = ''; } };
    while (this.i < s.length) {
      const c = s[this.i];
      if (c === '"' && !heredoc) { this.i++; flush(); return out; }
      if (c === '\\') {
        const n = s[this.i + 1];
        if (n === '\n') { /* continuation */ }
        else if (n !== undefined && '$`"\\'.includes(n)) buf += n;
        else buf += c + (n ?? '');
        this.i += 2;
      } else if (c === '$') {
        const p = this.dollar(true);
        if (p) { flush(); out.push(p); } else { buf += '$'; this.i++; }
      } else if (c === '`') {
        flush();
        out.push(this.backtick(true));
      } else { buf += c; this.i++; }
    }
    if (!heredoc) this.fail('unclosed "');
    flush();
    return out;
  }

  // Cursor is on "$". Returns null when it is a plain dollar sign.
  dollar(q) {
    const { s } = this;
    const n = s[this.i + 1];
    if (n === '(') {
      if (s[this.i + 2] === '(') {
        const end = this.arithEnd(this.i + 3);
        if (end > 0) { this.i = end; return { k: 'arith', q }; }
      }
      this.i += 2;
      const body = this.list(')');
      this.i++;
      return { k: 'cmd', body, q };
    }
    if (n === '{') return this.braceVar(q);
    const m = /^\$([A-Za-z_]\w*|[0-9@*#?$!-])/.exec(s.slice(this.i, this.i + 200));
    if (!m) return null;
    this.i += m[0].length;
    return { k: 'var', name: m[1], op: '', arg: null, q };
  }

  braceVar(q) {
    const { s } = this;
    this.i += 2;
    const head = /^([#!]?)([A-Za-z_]\w*|[0-9]+|[@*#?$!-])(\[[^\]]*\])?/.exec(s.slice(this.i, this.i + 200));
    if (!head) this.fail('bad ${');
    this.i += head[0].length;
    const op = /^(:?[-=?+]|##?|%%?|\/\/?|:|\^\^?|,,?|@)/.exec(s.slice(this.i, this.i + 2))?.[0] ?? '';
    this.i += op.length;
    // The rest up to the matching brace; quotes and nested expansions are honoured.
    const out = [];
    let buf = '';
    const flush = () => { if (buf) { out.push({ k: 'lit', v: buf, q }); buf = ''; } };
    this.enter();
    for (;;) {
      const c = s[this.i];
      if (c === undefined) this.fail('missing }');
      if (c === '}') { this.i++; break; }
      if (c === '\\') { buf += s[this.i + 1] ?? ''; this.i += 2; }
      else if (c === "'" && !q) {
        const end = s.indexOf("'", this.i + 1);
        if (end < 0) this.fail("unclosed '");
        buf += s.slice(this.i + 1, end);
        this.i = end + 1;
      } else if (c === '"') { this.i++; flush(); out.push(...this.doubleQuoted(false)); }
      else if (c === '$') {
        const p = this.dollar(q);
        if (p) { flush(); out.push(p); } else { buf += '$'; this.i++; }
      } else if (c === '`') { flush(); out.push(this.backtick(q)); }
      else { buf += c; this.i++; }
    }
    this.leave();
    flush();
    return { k: 'var', name: head[2], op: head[1] ? 'x' : op, sub: head[3] ?? '', arg: out, q };
  }

  backtick(q) {
    const { s } = this;
    let inner = '';
    this.i++;
    for (;;) {
      const c = s[this.i];
      if (c === undefined) this.fail('unclosed `');
      if (c === '`') { this.i++; break; }
      if (c === '\\' && '$`\\'.includes(s[this.i + 1] ?? '')) { inner += s[this.i + 1]; this.i += 2; }
      else { inner += c; this.i++; }
    }
    const sub = new Parser(inner, this.depth);
    const body = sub.list(null);
    return { k: 'cmd', body, q };
  }

  // Index just after the matching "))", or -1 when this is not arithmetic.
  arithEnd(from) {
    let depth = 0;
    for (let j = from; j < this.s.length; j++) {
      const c = this.s[j];
      if (c === '(') depth++;
      else if (c === ')') {
        if (depth) depth--;
        else return this.s[j + 1] === ')' ? j + 2 : -1;
      }
    }
    return -1;
  }
}

function bareText(word) {
  return word.length === 1 && word[0].k === 'lit' && !word[0].q ? word[0].v : null;
}

export function asAssign(word) {
  const first = word[0];
  if (!first || first.k !== 'lit' || first.q) return null;
  const m = /^([A-Za-z_]\w*)(\[[^\]]*\])?(\+?)=/.exec(first.v);
  if (!m) return null;
  const rest = first.v.slice(m[0].length);
  const value = [...(rest ? [{ ...first, v: rest }] : []), ...word.slice(1)];
  return { name: m[1], append: !!m[3], indexed: !!m[2], value };
}
