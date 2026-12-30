// Three short sounds, computed from sine partials. No samples are used.
export const RATE = 44100;

// Each note: start time, frequency, length, loudness, partials [ratio, level, decay].
const WOOD = [[1, 1, 7], [2.76, 0.34, 16], [5.4, 0.12, 30]];
const GLASS = [[1, 1, 4.5], [2, 0.28, 7], [3.01, 0.16, 10], [4.2, 0.06, 15]];
const HOLLOW = [[1, 1, 5], [1.004, 0.7, 5], [3, 0.2, 9]];
export const SOUNDS = {
  done: { length: 0.95, notes: [[0, 523.25, 0.5, 0.75, WOOD], [0.1, 783.99, 0.6, 0.8, WOOD], [0.21, 1046.5, 0.74, 0.7, GLASS]] },
  needs: { length: 1.0, notes: [[0, 659.26, 0.34, 0.8, GLASS], [0.17, 659.26, 0.34, 0.6, GLASS], [0.36, 987.77, 0.64, 0.85, GLASS]] },
  error: { length: 0.9, notes: [[0, 311.13, 0.42, 0.9, HOLLOW], [0.2, 233.08, 0.7, 1, HOLLOW]] },
};

export function samples(name) {
  const spec = SOUNDS[name];
  if (!spec) throw new Error(`unknown sound: ${name}`);
  const out = new Float64Array(Math.round(spec.length * RATE));
  for (const [at, freq, len, level, partials] of spec.notes) {
    const from = Math.round(at * RATE);
    const n = Math.min(Math.round(len * RATE), out.length - from);
    for (let i = 0; i < n; i++) {
      const t = i / RATE;
      const attack = Math.min(1, t / 0.004);
      const release = Math.min(1, (n - 1 - i) / (0.03 * RATE));
      let v = 0;
      for (const [ratio, amp, decay] of partials) v += amp * Math.exp(-decay * t) * Math.sin(2 * Math.PI * freq * ratio * t);
      out[from + i] += v * level * attack * release;
    }
  }
  // Normalise so that the three sounds are equally strong and never clip.
  let peak = 0;
  for (const v of out) peak = Math.max(peak, Math.abs(v));
  return out.map((v) => (v / peak) * 0.89);
}

/** Mono 16-bit PCM WAV. */
export function wav(name, volume = 1) {
  const data = samples(name);
  const buf = Buffer.alloc(44 + data.length * 2);
  buf.write('RIFF', 0, 'latin1');
  buf.writeUInt32LE(36 + data.length * 2, 4);
  buf.write('WAVEfmt ', 8, 'latin1');
  buf.writeUInt32LE(16, 16);
  buf.writeUInt16LE(1, 20); // PCM
  buf.writeUInt16LE(1, 22); // mono
  buf.writeUInt32LE(RATE, 24);
  buf.writeUInt32LE(RATE * 2, 28);
  buf.writeUInt16LE(2, 32);
  buf.writeUInt16LE(16, 34);
  buf.write('data', 36, 'latin1');
  buf.writeUInt32LE(data.length * 2, 40);
  data.forEach((v, i) => buf.writeInt16LE(Math.round(v * Math.max(0, Math.min(1, volume)) * 32767), 44 + i * 2));
  return buf;
}
