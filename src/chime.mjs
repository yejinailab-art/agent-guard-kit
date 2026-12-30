// Plays a chime for "done", "needs" (needs you) and "error".
import { spawn } from 'node:child_process';
import { existsSync, mkdirSync, writeFileSync, accessSync, constants } from 'node:fs';
import { delimiter, join } from 'node:path';
import { guardHome } from './config.mjs';
import { SOUNDS, wav } from './synth.mjs';

export const KINDS = Object.keys(SOUNDS);

/** Claude Code event to sound name, or null for silence. */
export function kindFor(input) {
  switch (input?.hook_event_name) {
    case 'Stop': return 'done';
    case 'StopFailure': return 'error';
    case 'Notification': return 'needs';
    default: return null;
  }
}

/** Quiet hours may cross midnight. from is included, to is not. */
export function isQuiet(quietHours, now = new Date()) {
  if (!quietHours) return false;
  const min = (s) => Number(s.slice(0, 2)) * 60 + Number(s.slice(3));
  const [from, to, t] = [min(quietHours.from), min(quietHours.to), now.getHours() * 60 + now.getMinutes()];
  return from <= to ? t >= from && t < to : t >= from || t < to;
}

const PLAYERS = {
  darwin: [['afplay', (f) => [f]]],
  win32: [['powershell.exe', (f) => ['-NoProfile', '-NonInteractive', '-Command', `(New-Object Media.SoundPlayer '${f.replace(/'/g, "''")}').PlaySync()`]]],
  linux: [['pw-play', (f) => [f]], ['paplay', (f) => [f]], ['aplay', (f) => ['-q', f]], ['ffplay', (f) => ['-nodisp', '-autoexit', '-loglevel', 'error', f]]],
};

export function findPlayer(env = process.env, platform = process.platform) {
  for (const [name, args] of PLAYERS[platform] ?? PLAYERS.linux) {
    for (const dir of (env.PATH ?? '').split(delimiter)) {
      if (!dir) continue;
      const file = join(dir, name);
      try { accessSync(file, constants.X_OK); return { file, name, args }; } catch { /* next */ }
    }
  }
  return null;
}

export function soundFile(kind, volume, env = process.env) {
  const dir = join(guardHome(env), 'sounds');
  const file = join(dir, `${kind}-v1-${Math.round(volume * 100)}.wav`);
  if (!existsSync(file)) {
    mkdirSync(dir, { recursive: true, mode: 0o700 });
    writeFileSync(file, wav(kind, volume));
  }
  return file;
}

/** Returns what happened: "off", "quiet", "played" or "bell". */
export async function chime(kind, config, { env = process.env, now = new Date(), platform = process.platform, wait = 250 } = {}) {
  const c = config.chime;
  if (!c.enabled || !c.events[kind]) return 'off';
  if (isQuiet(c.quietHours, now)) return 'quiet';
  const fallback = c.bell ? 'bell' : 'off';
  if (c.volume === 0) return 'off';
  const player = findPlayer(env, platform);
  if (!player) return fallback;
  let file;
  try { file = soundFile(kind, c.volume, env); } catch { return fallback; }
  // Start the player on its own, then watch briefly for an early failure.
  return new Promise((resolve) => {
    let child;
    try { child = spawn(player.file, player.args(file), { detached: true, stdio: 'ignore', windowsHide: true, env }); } catch { resolve(fallback); return; }
    const timer = setTimeout(() => { child.unref(); resolve('played'); }, wait);
    child.on('error', () => { clearTimeout(timer); resolve(fallback); });
    child.on('exit', (code) => { clearTimeout(timer); resolve(code === 0 ? 'played' : fallback); });
  });
}
