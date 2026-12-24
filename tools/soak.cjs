// Opens and closes everything a worker has, thousands of times, and watches what it keeps.
//
// Usage: node tools/soak.cjs <mediasoup dir> <worker> [minutes]
//   SEED=<n>   repeats a run's order
//   QUIET=<s>  seconds between two lulls (default 20)
//
// First a worker with few descriptors has to refuse what it cannot open and go on, and one with two
// thousand idle transports has to sleep. Then several rooms change at random while media and messages
// flow. In every lull all of it is closed, and the worker must be back where it was: no more memory
// or descriptors than in earlier lulls, and no CPU at all.
const dgram = require('node:dgram');
const fs = require('node:fs');
const net = require('node:net');
const os = require('node:os');
const path = require('node:path');
const { connect } = require('./peer.cjs');
const W = require('./wire.cjs');

const [, , dir, workerBin, minutes = '10'] = process.argv;
const mediasoup = require(path.resolve(dir));
const SEED = Number(process.env.SEED ?? 1);
const QUIET_MS = Number(process.env.QUIET ?? 20) * 1000;
const LANES = 4;
/** What the heap may keep from one lull to a later one. */
const SLACK_KB = 3 << 10;
const info = { protocol: 'udp', ip: '127.0.0.1' };
const tcp = { ...info, protocol: 'tcp' };
const CODECS = [['opus', 'simple'], ['vp8', 'simple'], ['vp8', 'simulcast'], ['vp9', 'svc'], ['vp9', 'simulcast'], ['h264', 'simple'], ['h264', 'simulcast'], ['av1', 'svc']];

const fail = why => { console.error(`FAILED (seed ${SEED}): ${why}`); process.exit(1); };
const live = list => { for (let i = list.length - 1; i >= 0; i--) if (list[i].closed) list.splice(i, 1); return list; };
const total = {};
const made = kind => { total[kind] = (total[kind] ?? 0) + 1; };

/** A few routers and everything on them, changed by one random step after the other. */
class Lane {
  constructor(worker, seed) {
    Object.assign(this, { worker, r: new W.Random(seed), routers: [], servers: [], transports: [], producers: [], consumers: [], sources: [], sinks: [], observers: [], extras: [] });
  }

  async open() {
    this.socket = dgram.createSocket('udp4');
    await new Promise(ok => this.socket.bind(0, '127.0.0.1', ok));
    this.socket.on('error', () => {});
  }

  /** Something still open, or undefined. */
  any(list, fits = () => true) { const all = live(list).filter(fits); return all.length ? this.r.pick(all) : undefined; }

  /** Ties what the test holds to a transport's life. */
  extra(transport, close) { this.extras.push({ transport, close }); }
  tidy(all) { this.extras = this.extras.filter(x => { if (!all && !x.transport.closed) return true; x.close(); return false; }); }

  async addRouter() {
    const router = await this.worker.createRouter({ mediaCodecs: W.MEDIA });
    router.appData.producers = [];
    this.routers.push(router);
    made('router');
  }

  async addServer() {
    const server = await this.worker.createWebRtcServer({ listenInfos: [info, tcp] });
    const dump = await server.dump();
    Object.assign(server.appData, { udp: dump.udpSockets[0].port, tcp: dump.tcpServers[0].port });
    this.servers.push(server);
    made('server');
  }

  async addTransport(router) {
    const r = this.r, enableSctp = r.chance(0.4), kind = r.pick(['webrtc', 'webrtc', 'plain', 'plain', 'pipe', 'direct']);
    let t;
    if (kind === 'webrtc') {
      const server = r.chance(0.6) && this.any(this.servers);
      t = await router.createWebRtcTransport({ ...(server ? { webRtcServer: server } : { listenInfos: r.pick([[info], [info, tcp]]) }), enableSctp, enableTcp: true, iceConsentTimeout: r.pick([0, 1, 30]) });
      this.greet(t);
    } else if (kind === 'plain') {
      const srtp = r.chance(0.3);
      t = await router.createPlainTransport({ listenInfo: info, comedia: true, rtcpMux: r.chance(0.7), enableSctp, enableSrtp: srtp });
      if (srtp) await t.connect({ srtpParameters: { cryptoSuite: 'AES_CM_128_HMAC_SHA1_80', keyBase64: r.bytes(30).toString('base64') } });
      else if (enableSctp) this.associate(t);
    } else if (kind === 'pipe') {
      t = await router.createPipeTransport({ listenInfo: info, enableSctp, enableRtx: r.chance(0.5), enableSrtp: r.chance(0.3) });
      if (!t.srtpParameters) await t.connect({ ip: '127.0.0.1', port: this.socket.address().port });
    } else t = await router.createDirectTransport();
    Object.assign(t.appData, { kind, router, sctp: enableSctp || kind === 'direct', stream: 0 });
    this.transports.push(t);
    made(kind);
  }

  /** Connectivity checks over UDP and TCP, which leave paths, connections and a session that waits. */
  greet(t) {
    const r = this.r, ask = () => W.stunRequest({ ufrag: t.iceParameters.usernameFragment, pwd: t.iceParameters.password, id: r.bytes(12), nominate: r.chance(0.5) });
    for (const c of t.iceCandidates) {
      if (r.chance(0.3)) continue;
      if (c.protocol === 'udp') { this.socket.send(ask(), c.port, '127.0.0.1'); continue; }
      const link = net.connect(c.port, '127.0.0.1');
      link.on('error', () => {});
      link.resume();
      const b = ask();
      link.write(Buffer.concat([W.u16(b.length), b]));
      this.extra(t, () => link.destroy());
      made('tcp');
    }
    if (r.chance(0.5)) t.connect({ dtlsParameters: { role: 'server', fingerprints: [{ algorithm: 'sha-256', value: Array(32).fill('AB').join(':') }] } }).catch(() => {});
  }

  /** SCTP without DTLS around it. */
  associate(t) {
    const socket = dgram.createSocket('udp4');
    socket.on('error', () => {});
    socket.bind(0, '127.0.0.1');
    const x = W.sctpEnd(this.r, b => socket.send(b, t.tuple.localPort, '127.0.0.1', () => {}));
    socket.on('message', d => W.answerSctp(x, d));
    x.send(W.sctp(0, [W.sctpInit(1, x.mine, x.tsn)]));
    t.appData.association = x;
    this.extra(t, () => socket.close());
    made('association');
  }

  /** A browser that connects for real. */
  async addPeer(router) {
    const t = await router.createWebRtcTransport({ listenInfos: [info], enableSctp: true });
    const peer = await connect(this.r, t);
    if (!peer) fail('a peer could not connect');
    const x = W.sctpEnd(this.r, b => peer.sendData(b));
    peer.data = d => W.answerSctp(x, d);
    x.send(W.sctp(0, [W.sctpInit(1, x.mine, x.tsn)]));
    Object.assign(t.appData, { kind: 'webrtc', router, sctp: true, stream: 0, peer, association: x });
    this.transports.push(t);
    this.extra(t, () => peer.close());
    made('peer');
  }

  async addProducer(t) {
    const r = this.r, [codec, mode] = r.pick(CODECS);
    const f = W.feed(r, codec, mode, r.pick(['ssrc', 'mid', 'rid']), r.chance(0.5));
    const p = await t.produce(f.options);
    Object.assign(p.appData, { feed: f, transport: t, router: t.appData.router });
    this.producers.push(p);
    made('producer');
  }

  async addConsumer(t) {
    const router = t.appData.router, p = this.any(this.producers, x => x.appData.router === router);
    if (!p) return;
    const c = await t.consume({ producerId: p.id, rtpCapabilities: router.rtpCapabilities, paused: this.r.chance(0.2) });
    c.appData.transport = t;
    if (t.appData.kind === 'direct') c.on('rtp', b => { c.appData.seq = b.readUInt16BE(2); });
    this.consumers.push(c);
    made('consumer');
  }

  /** Reports the last packets a consumer got as lost, and often closes it before they are sent again. */
  async complain(c) {
    const { transport: t, seq } = c.appData;
    if (seq === undefined) return;
    t.sendRtcp(W.RTCP.nack(c.rtpParameters.encodings[0].ssrc, Array.from({ length: 15 }, (_, i) => [seq - 17 * i - 16, 0xffff])));
    made('complaint');
    if (this.r.chance(0.3)) return;
    await this.close(c);
    // Which takes its place in the worker.
    await this.addConsumer(t);
  }

  async addSource(t) {
    const p = await t.produceData(t.appData.kind === 'direct' ? { label: 'x' } : { sctpStreamParameters: { streamId: t.appData.stream++, ordered: true }, label: 'x' });
    Object.assign(p.appData, { transport: t, router: t.appData.router });
    this.sources.push(p);
    made('data producer');
  }

  async addSink(t) {
    const p = this.any(this.sources, x => x.appData.router === t.appData.router);
    if (!p) return;
    this.sinks.push(await t.consumeData({ dataProducerId: p.id }));
    made('data consumer');
  }

  async addObserver(router) {
    const o = this.r.chance(0.5) ? await router.createAudioLevelObserver({ interval: 200, threshold: -90 }) : await router.createActiveSpeakerObserver({ interval: 100 });
    o.appData.router = router;
    this.observers.push(o);
    made('observer');
  }

  /** Sends some frames of a producer the way its transport wants them. */
  play(p) {
    const { feed, transport: t } = p.appData;
    if (t.appData.kind === 'pipe' || t.srtpParameters) return;
    if (t.appData.kind === 'webrtc' && !t.appData.peer) return;
    for (let i = 0; i < 3; i++) for (const s of feed.streams) {
      for (const b of W.frame(this.r, feed, s, s.n % 30 === 0)) {
        if (t.appData.kind === 'direct') p.send(b);
        else if (t.appData.peer) t.appData.peer.send(t.appData.peer.out.seal(b, s.seq));
        else (t.appData.association ? { send: t.appData.association.send } : { send: x => this.socket.send(x, t.tuple.localPort, '127.0.0.1') }).send(b);
      }
      // A loss now and then, for NACKs and their timers.
      if (this.r.chance(0.05)) s.seq += 1 + this.r.below(5);
    }
  }

  say(p) {
    const t = p.appData.transport, body = this.r.bytes(this.r.pick([1, 100, 1000]));
    if (t.appData.kind === 'direct') { p.send(body); return; }
    const x = t.appData.association, stream = p.sctpStreamParameters.streamId;
    if (!x?.up) return;
    const seq = x.seqs.get(stream) ?? 0;
    x.seqs.set(stream, seq + 1);
    x.send(W.sctp(x.tag, [W.sctpData(this.r, { tsn: x.tsn++ >>> 0, stream, seq, ppid: 53, body })]));
  }

  /** Closes something and waits until the library has heard what else that closed. */
  async close(x) {
    if (!x) return;
    x.close();
    await this.worker.getResourceUsage();
    // The library puts notifications off for a turn.
    await W.sleep(0);
  }

  async step() {
    const r = this.r;
    const router = this.any(this.routers), t = this.any(this.transports);
    if (!router) return this.addRouter();
    if (!live(this.servers).length) return this.addServer();
    if (!t) return this.addTransport(router);
    const p = this.any(this.producers), c = this.any(this.consumers), full = live(this.transports).length > 25;
    const what = r.below(100);
    if (what < 14) { if (full) await this.close(t); else await this.addTransport(router); }
    else if (what < 15) { if (r.chance(0.3)) await this.addPeer(router); }
    else if (what < 20) await this.close(t);
    else if (what < 30) await this.addProducer(t);
    else if (what < 45) await this.addConsumer(t);
    else if (what < 49) { if (t.appData.sctp) await this.addSource(t); }
    else if (what < 53) { if (t.appData.sctp) await this.addSink(t); }
    else if (what < 55) { if (this.observers.length < 6) await this.addObserver(router); else await this.close(this.any(this.observers)); }
    else if (what < 58) { const o = this.any(this.observers), a = o && this.any(this.producers, x => x.kind === 'audio' && x.appData.router === o.appData.router); if (a) await o.addProducer({ producerId: a.id }); }
    else if (what < 75) { if (p) this.play(p); }
    else if (what < 80) { const s = this.any(this.sources); if (s) this.say(s); }
    else if (what < 83) await this.close(p);
    else if (what < 85) await this.close(c);
    else if (what < 86) { const x = this.any(this.consumers, x => x.appData.seq !== undefined); if (x) await this.complain(x); }
    else if (what < 87) await this.close(this.any(this.sources));
    else if (what < 88) await this.close(this.any(this.sinks));
    else if (what < 90) { if (p) await (p.paused ? p.resume() : p.pause()); }
    else if (what < 92) { if (c) await (c.paused ? c.resume() : c.pause()); }
    else if (what < 94) { if (c) await c.enableTraceEvent(r.pick([[], ['rtp', 'nack']])); if (p) await p.enableTraceEvent(r.pick([[], ['rtp', 'keyframe']])); }
    else if (what < 96) { await t.getStats(); await t.dump(); if (c) await c.getStats(); if (p) await p.dump(); }
    else if (what < 98) { if (t.restartIce) { await t.restartIce(); this.greet(t); } }
    else if (what < 99) { if (this.routers.length < 3) await this.addRouter(); else if (r.chance(0.2)) await this.close(router); }
    else if (r.chance(0.2)) await this.close(this.any(this.servers));
    else if (this.servers.length < 2) await this.addServer();
    if (what % 10 === 0) this.tidy();
  }

  /** Closes everything, from the top, from the bottom or in between. */
  clear() {
    const order = this.r.pick([['routers', 'servers'], ['servers', 'transports', 'routers'], ['consumers', 'producers', 'sinks', 'sources', 'observers', 'transports', 'routers', 'servers']]);
    for (const kind of order) for (const x of live(this[kind])) x.close();
    this.tidy(true);
  }
}

const shimmed = (name, before) => {
  const file = path.join(os.tmpdir(), `${name}-${process.pid}.sh`);
  fs.writeFileSync(file, `#!/bin/sh\n${before}exec ${path.resolve(workerBin)} "$@"\n`, { mode: 0o755 });
  process.on('exit', () => fs.rmSync(file, { force: true }));
  return file;
};

/** What a worker with nothing to do costs per second. */
async function idle(pid, ms = 1000) {
  const cpu = W.cpuMs(pid), wakeups = W.wakeups(pid);
  await W.sleep(ms);
  return { cpu: (W.cpuMs(pid) - cpu) * 1000 / ms, wakeups: Math.round((W.wakeups(pid) - wakeups) * 1000 / ms) };
}

async function soak() {
  const worker = await mediasoup.createWorker({ workerBin: path.resolve(workerBin), logLevel: 'error' });
  const pid = worker.pid;
  worker.on('died', e => fail(`the worker died: ${e.message}`));
  const lanes = Array.from({ length: LANES }, (_, i) => new Lane(worker, SEED * 100 + i));
  for (const l of lanes) await l.open();
  await W.sleep(300);
  console.log(`start: heap ${W.heapKb(pid)} KB, rss ${W.rssKb(pid)} KB, ${W.fdCount(pid)} fds`);
  const end = Date.now() + Number(minutes) * 60_000, lulls = [];
  let steps = 0;
  while (Date.now() < end) {
    const until = Math.min(end, Date.now() + QUIET_MS), cpu = W.cpuMs(pid);
    let peak = 0, fds = 0;
    const watch = setInterval(() => { peak = Math.max(peak, W.heapKb(pid)); fds = Math.max(fds, W.fdCount(pid)); }, 250);
    await Promise.all(lanes.map(async l => { while (Date.now() < until) { await l.step(); steps++; if (steps % 16 === 0) await new Promise(setImmediate); } }));
    clearInterval(watch);
    const busy = W.cpuMs(pid) - cpu;
    for (const l of lanes) l.clear();
    const dump = await worker.dump();
    if (dump.routerIds.length || dump.webRtcServerIds.length) fail('something is still open after a lull');
    await W.sleep(500);
    const rest = await idle(pid);
    const now = { heap: W.heapKb(pid), fds: W.fdCount(pid), ...rest };
    lulls.push(now);
    console.log(`lull ${lulls.length}: ${steps} steps, busy: heap ${peak} KB, ${fds} fds, cpu ${Math.round(busy / QUIET_MS * 100)}%; closed: heap ${now.heap} KB, rss ${W.rssKb(pid)} KB, ${now.fds} fds, cpu ${now.cpu.toFixed(2)} ms/s, ${now.wakeups} wakeups/s`);
    if (now.fds > lulls[0].fds) fail(`${now.fds - lulls[0].fds} descriptors were never closed`);
    if (now.cpu > 5 || now.wakeups > 5) fail('a worker with nothing open is busy');
  }
  // The first few lulls still fill caches that stay.
  const settled = lulls[Math.min(3, lulls.length - 1)].heap, last = lulls.at(-1).heap;
  console.log(Object.entries(total).map(([k, v]) => `${v} ${k}s`).join(', '));
  if (last > settled + SLACK_KB) fail(`memory grew by ${last - settled} KB`);
  lanes.forEach(l => l.socket.close());
  worker.close();
}

/** A worker that may open only 64 descriptors. */
async function starve() {
  const worker = await mediasoup.createWorker({ workerBin: shimmed('starve', 'ulimit -n 64\n'), logLevel: 'none' });
  const pid = worker.pid;
  worker.on('died', e => fail(`out of descriptors, the worker died: ${e.message}`));
  const router = await worker.createRouter({ mediaCodecs: W.MEDIA });
  const server = await worker.createWebRtcServer({ listenInfos: [info, tcp] });
  const port = (await server.dump()).tcpServers[0].port;
  const open = () => router.createPlainTransport({ listenInfo: info, rtcpMux: false });
  const kept = [];
  let refused;
  while (!refused && kept.length < 100) await open().then(t => kept.push(t), e => { refused = e; });
  if (!refused) fail('the limit on descriptors did not take');
  console.log(`out of descriptors after ${kept.length} transports: ${refused.message}`);
  await router.createWebRtcTransport({ listenInfos: [info, tcp] }).then(() => fail('a transport without descriptors'), () => {});
  // Callers that cannot be let in must not keep it awake.
  let turned = 0;
  const callers = Array.from({ length: 200 }, () => { const c = net.connect(port, '127.0.0.1'); c.on('error', () => {}); c.on('close', () => { turned++; }); c.resume(); return c; });
  await W.sleep(1000);
  const rest = await idle(pid, 2000);
  console.log(`200 callers, ${turned} turned away; then cpu ${rest.cpu.toFixed(2)} ms/s, ${rest.wakeups} wakeups/s, ${W.fdCount(pid)} fds`);
  if (rest.cpu > 5 || rest.wakeups > 5) fail('a worker without descriptors is busy');
  callers.forEach(c => c.destroy());
  for (const t of kept.splice(0, 10)) t.close();
  await W.sleep(200);
  await open().catch(e => fail(`no recovery: ${e.message}`));
  worker.close();
}

/** A worker with two thousand transports nobody uses, and as many consumers without media. */
async function crowd() {
  const worker = await mediasoup.createWorker({ workerBin: path.resolve(workerBin), logLevel: 'error' });
  const pid = worker.pid;
  const router = await worker.createRouter({ mediaCodecs: W.MEDIA });
  const webRtcServer = await worker.createWebRtcServer({ listenInfos: [info, tcp] });
  const feed = W.feed(new W.Random(SEED), 'vp8', 'simulcast', 'ssrc');
  const producer = await (await router.createPlainTransport({ listenInfo: info })).produce(feed.options);
  const rest = async what => {
    await W.sleep(1000);
    const { cpu, wakeups } = await idle(pid, 3000);
    console.log(`${what}: rss ${W.rssKb(pid)} KB, cpu ${cpu.toFixed(2)} ms/s, ${wakeups} wakeups/s`);
    if (cpu > 5 || wakeups > 5) fail('an idle worker is busy');
  };
  const all = [];
  for (let i = 0; i < 1000; i++) {
    all.push(await router.createWebRtcTransport({ webRtcServer, enableSctp: i % 2 === 0 }));
    all.push(await router.createPlainTransport({ listenInfo: info, comedia: true, enableSctp: i % 2 === 0 }));
  }
  for (let i = 0; i < 100; i++) all.push(await router.createPipeTransport({ listenInfo: info }), await router.createDirectTransport());
  await rest(`${all.length} idle transports`);
  for (const t of all) if (t.tuple || t.iceState) await t.consume({ producerId: producer.id, rtpCapabilities: router.rtpCapabilities });
  await rest('and a consumer on each');
  worker.close();
}

(async () => {
  await starve();
  await crowd();
  await soak();
  console.log(`ok (seed ${SEED})`);
  process.exit(0);
})().catch(e => fail(e.stack));
