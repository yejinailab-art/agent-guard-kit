import test from 'node:test';
import assert from 'node:assert/strict';
import { redact, createRedactor, entropy } from '../src/redact.mjs';

// All values are made up. Built from pieces so that scanners stay calm.
const fake = (prefix, n, fill = 'FAKE0fake1') => prefix + fill.repeat(Math.ceil(n / fill.length)).slice(0, n);

const HIDE = [
  ['anthropic', fake('sk-ant-api03-', 40), 'anthropic-key'],
  ['openai', fake('sk-proj-', 48), 'openai-key'],
  ['github', fake('ghp_', 36), 'github-token'],
  ['github fine-grained', fake('github_pat_', 60), 'github-token'],
  ['gitlab', fake('glpat-', 20), 'gitlab-token'],
  ['aws id', fake('AKIA', 16, 'FAKEFAKE'), 'aws-key-id'],
  ['google', fake('AIza', 35), 'google-key'],
  ['slack', fake('xoxb-', 40, '0000000000-'), 'slack-token'],
  ['stripe', fake('sk_live_', 24), 'stripe-key'],
  ['npm', fake('npm_', 36), 'npm-token'],
  ['hugging face', fake('hf_', 34), 'huggingface-token'],
  ['jwt', `${fake('eyJ', 20)}.${fake('eyJ', 30)}.${fake('', 30)}`, 'jwt'],
  ['e-mail', 'jane.doe+news@mail.example.com', 'email'],
  ['korean mobile', '010-0000-0000', 'phone'],
  ['korean mobile, no dashes', '01000000000', 'phone'],
  ['korean, +82', '+82 10-0000-0000', 'phone'],
  ['seoul number', '02-000-0000', 'phone'],
  ['us number', '(415) 555-0132', 'phone'],
  ['uk number', '+44 20 7946 0958', 'phone'],
  ['random token', 'Zx9Kq2Lm8Vb4Nc7Wt1Rp6Ys3Hd5Gf0Ja', 'high-entropy'],
];
for (const [name, value, kind] of HIDE) {
  test(`masks: ${name}`, () => assert.equal(redact(`before ${value} after`), `before [REDACTED:${kind}#1] after`));
}

const HIDE_VALUE = [
  ['DB_PASSWORD=hunter2hunter2', 'hunter2hunter2'],
  ["export API_KEY='abc123def456'", 'abc123def456'],
  ['{"clientSecret": "s3cr3t-value"}', 's3cr3t-value'],
  ['Authorization: Bearer abc123def456ghi789', 'abc123def456ghi789'],
  ['postgres://admin:s3cr3tPass@db.local/app', 's3cr3tPass'],
  ['mysql --password hunter2x', 'hunter2x'],
  ['PASSWORD=ab]cd,ef)gh&12', 'cd,ef)gh&12'],
  ['secret_key: deadbeef00', 'deadbeef00'],
];
for (const [line, value] of HIDE_VALUE) {
  test(`masks the value in: ${line}`, () => {
    const out = redact(line);
    assert.ok(!out.includes(value), out);
    assert.match(out, /\[REDACTED:/);
  });
}

const KEEP = [
  'commit 9f8e7d6c5b4a39281706f5e4d3c2b1a09f8e7d6c',
  'id 550e8400-e29b-41d4-a716-446655440000',
  '2026-12-29T14:15:22.123Z INFO took 1767000000123 ns',
  '192.168.0.12:8080 version 1.2.3-4567',
  'integrity sha512-WmVRf0N2kBqkZbYw8x3cDn4p5QeRtYuIoPaSdFgHjKlZxCvBnM1234567890abcdefGHIJKLMNOPqrstuv==',
  'git@github.com:me/app.git',
  'logo@2x.png react@18.2.0 @types/node',
  'const token = process.env.TOKEN;',
  'password: string; if (password === other) return;',
  'Password is required. Token expired. secret: true',
  'tokens: 15500, max_tokens=4096',
  'API_KEY=<your-api-key> TOKEN=$TOKEN PASSWORD=changeme',
  'src/components/settings/ProfileSettingsPanelContainer.tsx',
  'useWorkspaceSettingsContextProviderFactory123',
  'class="sk-loading-spinner-animation-large-2"',
  'https://example.com/home/page',
  'ssh_key_path=~/.ssh/config',
];
for (const line of KEEP) test(`keeps: ${line}`, () => assert.equal(redact(line), line));

test('home folders become ~', () => {
  assert.equal(redact('/Users/jane/app/a.js /home/jane'), '~/app/a.js ~');
  assert.equal(redact('C:\\Users\\jane\\app'), '~\\app');
  assert.equal(redact('at /srv/me/app.js', { home: '/srv/me' }), 'at ~/app.js');
});

test('a private key block is dropped as a whole, also when it never ends', () => {
  const key = ['-----BEGIN OPENSSH PRIVATE KEY-----', 'FAKEFAKEFAKE', 'FAKEFAKEFAKE', '-----END OPENSSH PRIVATE KEY-----'].join('\n');
  assert.equal(redact(`a\n${key}\nb\n`), 'a\n[REDACTED:private-key#1]\nb\n');
  assert.equal(redact('a\n-----BEGIN PRIVATE KEY-----\nFAKE\nFAKE'), 'a\n[REDACTED:private-key#1]\n');
});

test('the same value keeps its number, colours survive', () => {
  assert.equal(redact('a@example.com b@example.com a@example.com'), '[REDACTED:email#1] [REDACTED:email#2] [REDACTED:email#1]');
  const token = fake('ghp_', 36);
  assert.equal(redact(`\x1b[32m${token}\x1b[0m ok`), '\x1b[32m[REDACTED:github-token#1]\x1b[0m ok');
  assert.equal(redact(`\x1b[1mTOKEN\x1b[0m=\x1b[33mabc123def456\x1b[0m`), '\x1b[1mTOKEN\x1b[0m=\x1b[33m[REDACTED:secret#1]\x1b[0m');
});

test('allow list, single kinds, line breaks and running twice', () => {
  assert.equal(redact('help@example.com', { allow: ['help@example.com'] }), 'help@example.com');
  assert.equal(redact('a@example.com 010-0000-0000', { only: ['email'] }), '[REDACTED:email#1] 010-0000-0000');
  assert.equal(redact('a\r\nb@example.com\r\n'), 'a\r\n[REDACTED:email#1]\r\n');
  const once = redact('PASSWORD=hunter2hunter2 a@example.com /home/jane/x');
  assert.equal(redact(once), once);
});

test('entropy and hostile lines', () => {
  assert.equal(entropy('aaaa'), 0);
  assert.equal(entropy('abcd'), 2);
  const t0 = performance.now();
  for (const s of ['a', '1-', 'a_', 'api_', 'sk-', '012-', 'aB3/', '"', '://']) redact(s.repeat(100_000 / s.length));
  assert.ok(performance.now() - t0 < 3000);
  const r = createRedactor();
  r.line('a@example.com');
  assert.deepEqual(r.counts, { email: 1 });
});
