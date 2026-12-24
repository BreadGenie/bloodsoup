// Same harness, same traffic, only the worker binary differs.
// Usage: node run.cjs <mediasoup dir> <load> <scenario> <rounds> <name=worker>...
// Packets come one at a time, about as browsers pace them. `<scenario>:burst` sends each frame at
// once, which is the best case for a worker that batches.
const { spawn } = require('node:child_process');
const { readFileSync } = require('node:fs');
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
const [name, arrival] = scenario.split(':');
const [P, S, FPS, PER, SIZE] = SCENARIOS[name];
const SECONDS = 6;
const suite = 'AEAD_AES_128_GCM';
const hex = b64 => Buffer.from(b64, 'base64').toString('hex');
const cpu = pid => {
  // Fields 14 and 15 of stat, counted after the parenthesised name; 10 ms ticks.
  const f = readFileSync(`/proc/${pid}/stat`, 'utf8').split(') ')[1].split(' ');
  return [Number(f[11]) * 10, Number(f[12]) * 10];
};
const rss = pid => Number(/VmRSS:\s+(\d+)/.exec(readFileSync(`/proc/${pid}/status`, 'utf8'))[1]);
const anon = pid => Number(/RssAnon:\s+(\d+)/.exec(readFileSync(`/proc/${pid}/status`, 'utf8'))[1]);

async function once(workerBin) {
  const t0 = process.hrtime.bigint();
  const worker = await mediasoup.createWorker({ workerBin, logLevel: 'none' });
  const boot = Number(process.hrtime.bigint() - t0) / 1e6;
  const idle = rss(worker.pid);
  const router = await worker.createRouter({ mediaCodecs: [{ kind: 'video', mimeType: 'video/VP8', clockRate: 90000 }] });
  const gen = spawn(load, [P, S], { stdio: ['pipe', 'pipe', 'inherit'] });
  const lines = readline.createInterface({ input: gen.stdout })[Symbol.asyncIterator]();
  const next = async () => (await lines.next()).value;
  const ports = (await next()).split(' ').slice(1).map(Number);
  const listenInfo = { protocol: 'udp', ip: '127.0.0.1' };
  const open = async port => {
    const t = await router.createPlainTransport({ listenInfo, enableSrtp: true, srtpCryptoSuite: suite });
    const key = require('node:crypto').randomBytes(28).toString('base64');
    await t.connect({ ip: '127.0.0.1', port, srtpParameters: { cryptoSuite: suite, keyBase64: key } });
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
  const user = b[0] - a[0], sys = b[1] - a[1];
  return {
    ns: ((user + sys) * 1e6) / r.got, user: (user * 1e6) / r.got, sys: (sys * 1e6) / r.got, kpps: r.got / SECONDS / 1000,
    loss: 100 * (1 - r.got / (r.sent * S)), bad: r.bad, good: r.good, p50: r.p50, p99: r.p99, idle, busy, heap, boot,
  };
}

(async () => {
  const all = Object.fromEntries(workers.map(w => [w.split('=')[0], []]));
  for (let i = 0; i < Number(rounds); i++) {
    for (const w of workers) { const [name, bin] = w.split('='); all[name].push(await once(bin)); }
  }
  const median = (xs, k) => xs.map(x => x[k]).sort((a, b) => a - b)[xs.length >> 1];
  console.log(`${scenario}: ${P} publishers x ${S} subscribers, ${FPS} fps, ${PER} packets/frame, median of ${rounds}`);
  const rows = {};
  for (const [name, xs] of Object.entries(all)) {
    rows[name] = Object.fromEntries(['ns', 'user', 'sys', 'kpps', 'loss', 'bad', 'good', 'p50', 'p99', 'idle', 'busy', 'heap', 'boot'].map(k => [k, Number(median(xs, k).toFixed(k === 'loss' ? 2 : 0))]));
  }
  console.table(rows);
  console.log('raw ns/packet', JSON.stringify(Object.fromEntries(Object.entries(all).map(([n, xs]) => [n, xs.map(x => Math.round(x.ns))]))));
  process.exit(0);
})().catch(e => { console.error(e); process.exit(1); });
