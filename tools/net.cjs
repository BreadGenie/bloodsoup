// Runs tools/net.c, the bad network, and works out what a call was like from the frames that came.
const { spawn, execFileSync } = require('node:child_process');
const { mkdirSync, statSync } = require('node:fs');
const path = require('node:path');

const root = path.resolve(__dirname, '..');
const age = file => statSync(file, { throwIfNoEntry: false })?.mtimeMs ?? 0;

exports.network = async () => {
  const source = path.join(__dirname, 'net.c'), binary = path.join(root, 'build/net');
  if (age(binary) < age(source)) {
    mkdirSync(path.dirname(binary), { recursive: true });
    execFileSync(process.env.CC ?? 'cc', ['-O2', '-o', binary, source], { stdio: 'inherit' });
  }
  const child = spawn(binary, { stdio: ['pipe', 'pipe', 'inherit'] });
  const waiting = [];
  let rest = '';
  child.stdout.on('data', d => {
    const lines = (rest + d).split('\n');
    rest = lines.pop();
    for (const line of lines) line.startsWith('error') ? console.error(line) : waiting.shift()?.(line.split(' ').slice(1).map(Number));
  });
  const ask = line => new Promise(r => { waiting.push(r); child.stdin.write(line + '\n'); });
  return {
    link: async (ip, port) => { const [id, at] = await ask(`add ${ip} ${port}`); return { id, port: at }; },
    set: (link, way, conditions) => child.stdin.write(`set ${link.id} ${way} ${conditions.join(' ')}\n`),
    stats: async link => {
      const n = (await ask(`stats ${link.id}`)).slice(1);
      const way = i => ({ packets: n[i], bytes: n[i + 1], lost: n[i + 2], dropped: n[i + 3] });
      return { up: way(0), down: way(4) };
    },
    close: () => child.stdin.end(),
  };
};

/** A picture this many seconds after the one before it counts as a freeze. */
const FREEZE = 0.4;

/**
 * What a viewer saw. `shown` is [seconds, width] of every picture and `until` when we stopped
 * looking. `began` and `ended` are when the network got bad and good again, or undefined.
 */
exports.judge = (shown, until, began, ended) => {
  const out = { first: shown[0]?.[0] ?? null, freezes: 0, frozen: 0, longest: 0, stuck: false, recover: null, full: null };
  const rate = (a, b) => shown.filter(x => x[0] >= a && x[0] < b).length / (b - a);
  const from = began ?? shown[0]?.[0] ?? 0;
  for (let i = 0; i <= shown.length; i++) {
    const a = shown[i - 1]?.[0] ?? shown[0]?.[0] ?? 0, b = shown[i]?.[0] ?? until;
    if (b - a < FREEZE || b < from) continue;
    out.freezes++;
    out.frozen += b - a;
    out.longest = Math.max(out.longest, b - a);
  }
  out.stuck = until - (shown.at(-1)?.[0] ?? 0) > 1;
  out.fps = rate(from, ended ?? until);
  if (ended === undefined) return out;
  const usual = began > 3 ? rate(began - 2, began) : 25;
  out.before = usual;
  const width = began > 3 ? Math.max(...shown.filter(x => x[0] < began).map(x => x[1])) : Math.max(...shown.map(x => x[1]));
  // Recovered means a second at nearly the usual rate, from its first picture on.
  out.recover = shown.find(x => x[0] >= ended && x[0] + 1 <= until && rate(x[0], x[0] + 1) >= 0.75 * usual)?.[0] - ended;
  out.full = shown.find(x => x[0] >= ended && x[1] >= width)?.[0] - ended;
  for (const k of ['recover', 'full']) if (Number.isNaN(out[k])) out[k] = null;
  return out;
};
