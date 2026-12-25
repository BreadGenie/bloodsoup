// Same harness, same traffic, only the worker binary differs.
// Usage: node run.cjs <mediasoup dir> <load> <scenario> <rounds> <name=worker>...
// Packets come one at a time, about as browsers pace them. `<scenario>:burst` sends each frame at
// once, which is the best case for a worker that batches.
// `<scenario>/<n>` has n subscribers instead. `<scenario>/max` looks for the most a worker can serve,
// <rounds> times: fewer than 1 packet in 1000 lost, and 99% of them there within 50 ms.
// CORE=n keeps every worker on that core and all else here off it. Needed where cores differ in speed.
// LINK=<worker's address>,<load's address> sends the traffic over a network. <load> may be a command, to
// start it on the other machine: LINK=10.0.0.1,10.0.0.2 node run.cjs <dir> 'ssh other ./load' room 5 ...
const { spawn, execFileSync } = require('node:child_process');
const { readFileSync, readdirSync } = require('node:fs');
const os = require('node:os');
const readline = require('node:readline');
const [, , dir, load, scenario, rounds, ...workers] = process.argv;
const mediasoup = require(dir);
// [publishers, subscribers, frames/s, packets/frame, payload bytes]
const SCENARIOS = {
  call: [4, 4, 30, 4, 1150],
  room: [10, 10, 30, 4, 1150],
  broadcast: [1, 60, 30, 9, 1150],
  audio: [10, 10, 50, 1, 200],
  'big-room': [20, 30, 30, 4, 1150],
  'big-broadcast': [1, 300, 30, 9, 1150],
};
const [shape, arrival] = scenario.split(':');
const [name, many] = shape.split('/');
const [P, usual, FPS, PER, SIZE] = SCENARIOS[name];
const SECONDS = 6;
const [HERE, THERE] = (process.env.LINK ?? '127.0.0.1,127.0.0.1').split(',');
const suite = 'AEAD_AES_128_GCM';
const hex = b64 => Buffer.from(b64, 'base64').toString('hex');
// Nanoseconds each thread has run, from the scheduler. The ticks in stat are 10 ms, too coarse for a
// worker that is mostly idle.
const cpu = pid => readdirSync(`/proc/${pid}/task`)
  .reduce((ns, t) => ns + Number(readFileSync(`/proc/${pid}/task/${t}/schedstat`, 'utf8').split(' ')[0]), 0);
const pin = (pid, cores) => execFileSync('taskset', ['-acp', String(cores), String(pid)], { stdio: ['ignore', 'ignore', 'inherit'] });
const CORE = process.env.CORE;
if (CORE !== undefined) {
  const others = os.cpus().map((_, i) => i).filter(i => i !== Number(CORE));
  if (others.length !== os.cpus().length - 1) throw new Error(`no core ${CORE}`);
  // What this process starts inherits it.
  pin(process.pid, others);
}
const rss = pid => Number(/VmRSS:\s+(\d+)/.exec(readFileSync(`/proc/${pid}/status`, 'utf8'))[1]);
const anon = pid => Number(/RssAnon:\s+(\d+)/.exec(readFileSync(`/proc/${pid}/status`, 'utf8'))[1]);

async function once(workerBin, S) {
  const t0 = process.hrtime.bigint();
  const worker = await mediasoup.createWorker({ workerBin, logLevel: 'none' });
  const boot = Number(process.hrtime.bigint() - t0) / 1e6;
  if (CORE !== undefined) pin(worker.pid, CORE);
  const idle = rss(worker.pid);
  const router = await worker.createRouter({ mediaCodecs: [{ kind: 'video', mimeType: 'video/VP8', clockRate: 90000 }] });
  const [command, ...args] = load.split(' ');
  const gen = spawn(command, [...args, P, S, THERE, HERE], { stdio: ['pipe', 'pipe', 'inherit'] });
  const lines = readline.createInterface({ input: gen.stdout })[Symbol.asyncIterator]();
  const next = async () => (await lines.next()).value;
  const ports = (await next()).split(' ').slice(1).map(Number);
  const listenInfo = { protocol: 'udp', ip: HERE };
  const open = async port => {
    const t = await router.createPlainTransport({ listenInfo, enableSrtp: true, srtpCryptoSuite: suite });
    const key = require('node:crypto').randomBytes(28).toString('base64');
    await t.connect({ ip: THERE, port, srtpParameters: { cryptoSuite: suite, keyBase64: key } });
    return [t, key];
  };
  const producers = [];
  for (let i = 0; i < P; i++) {
    const [t, key] = await open(ports[i]);
    const ssrc = 5000 + i;
    producers.push(await t.produce({ kind: 'video', rtpParameters: { codecs: [{ mimeType: 'video/VP8', payloadType: 101, clockRate: 90000 }], encodings: [{ ssrc }], rtcp: { cname: `p${i}` } } }));
    gen.stdin.write(`pub ${i} ${t.tuple.localPort} ${hex(key)} ${ssrc} 101\n`);
  }
  for (let j = 0; j < S; j++) {
    const [t] = await open(ports[P + j]);
    for (const p of producers) await t.consume({ producerId: p.id, rtpCapabilities: router.rtpCapabilities });
    gen.stdin.write(`sub ${j} ${hex(t.srtpParameters.keyBase64)}\n`);
  }
  gen.stdin.write(`run ${FPS} ${PER} ${SIZE} ${SECONDS} ${arrival === 'burst' ? 1 : 0}\n`);
  await next();
  const a = cpu(worker.pid);
  await next();
  const b = cpu(worker.pid);
  const busy = rss(worker.pid);
  const heap = anon(worker.pid);
  const r = JSON.parse(await next());
  // An overloaded worker keeps sending after close(), and the next round may reuse these ports.
  const gone = new Promise(resolve => worker.on('subprocessclose', resolve));
  worker.close();
  await gone;
  return {
    ns: (b - a) / r.got, core: (b - a) / (SECONDS * 1e7), kpps: r.got / SECONDS / 1000,
    loss: 100 * (1 - r.got / (r.sent * S)), bad: r.bad, overrun: r.overrun, good: r.good, p50: r.p50, p99: r.p99, idle, busy, heap, boot,
  };
}

async function most(workerBin) {
  let best = { S: 0 }, failed;
  const holds = async S => {
    // Twice, because a busy moment of the machine is not the worker's limit.
    for (let i = 0; i < 2; i++) {
      const x = { S, ...await once(workerBin, S) };
      const ok = x.loss < 0.1 && x.p99 < 50_000;
      console.log(`  ${S}: core ${x.core.toFixed(0)}%, ${x.kpps.toFixed(0)}k packets/s, lost ${x.loss.toFixed(2)}%, 99% within ${(x.p99 / 1000).toFixed(1)} ms, load overran ${x.overrun}${ok ? '' : ', too many'}`);
      if (ok) { best = x; return true; }
      failed = x;
    }
    return false;
  };
  let S = usual;
  while (await holds(S)) S *= 2;
  for (let low = best.S, high = S; high - low > Math.max(1, low / 20);) {
    const mid = (low + high) >> 1;
    if (await holds(mid)) low = mid; else high = mid;
  }
  return { subscribers: best.S, kpps: best.kpps, core: best.core, busy: best.busy, p99: best.p99, 'core past it': failed.core, 'load overran': failed.overrun };
}

(async () => {
  if (many === 'max') {
    const all = Object.fromEntries(workers.map(w => [w.split('=')[0], []]));
    for (let i = 0; i < Number(rounds); i++) {
      for (const w of workers) { const [name, bin] = w.split('='); console.log(name); all[name].push(await most(bin)); }
    }
    console.log(`${scenario}: ${P} publishers, ${FPS} fps, ${PER} packets/frame`);
    for (const [name, xs] of Object.entries(all)) {
      console.log(name);
      console.table(xs.map(x => Object.fromEntries(Object.entries(x).map(([k, v]) => [k, Math.round(v)]))));
    }
    process.exit(0);
  }
  const S = Number(many ?? usual);
  const all = Object.fromEntries(workers.map(w => [w.split('=')[0], []]));
  for (let i = 0; i < Number(rounds); i++) {
    for (const w of workers) { const [name, bin] = w.split('='); all[name].push(await once(bin, S)); }
  }
  const median = (xs, k) => xs.map(x => x[k]).sort((a, b) => a - b)[xs.length >> 1];
  console.log(`${scenario}: ${P} publishers x ${S} subscribers, ${FPS} fps, ${PER} packets/frame, median of ${rounds}`);
  const rows = {};
  for (const [name, xs] of Object.entries(all)) {
    rows[name] = Object.fromEntries(['ns', 'core', 'kpps', 'loss', 'bad', 'good', 'p50', 'p99', 'idle', 'busy', 'heap', 'boot'].map(k => [k, Number(median(xs, k).toFixed(k === 'loss' ? 2 : k === 'core' ? 1 : 0))]));
  }
  console.table(rows);
  console.log('raw ns/packet', JSON.stringify(Object.fromEntries(Object.entries(all).map(([n, xs]) => [n, xs.map(x => Math.round(x.ns))]))));
  process.exit(0);
})().catch(e => { console.error(e); process.exit(1); });
