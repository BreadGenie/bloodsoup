// Attacks one live worker from every side while a normal call runs through it.
//
// Usage: node tools/hostile.cjs <mediasoup dir> <worker> [seconds]
//   SEED=<n>       repeats a run's packets (timing still differs)
//   ONLY=a,b       just these attacks: media, rtcp, sctp, ice, dtls, junk, tcp, channel, api
//   RATE=<n>       packets per turn (default 150)
//   SHOW=1         prints how much of each stream reached its consumers
//
// Fails if the worker dies, stops answering, or lets the call pause for longer than GAP ms. When
// the worker dies, the last packets it was sent are in build/hostile-crash.json.
const childProcess = require('node:child_process');
const crypto = require('node:crypto');
const dgram = require('node:dgram');
const fs = require('node:fs');
const net = require('node:net');
const os = require('node:os');
const path = require('node:path');
const threads = require('node:worker_threads');
const { connect } = require('./peer.cjs');
const W = require('./wire.cjs');

const [, , dir, workerBin, seconds = '60'] = process.argv;
const SEED = Number(process.env.SEED ?? 1);
const ONLY = process.env.ONLY?.split(',');
const RATE = Number(process.env.RATE ?? 150);
const GAP = Number(process.env.GAP ?? 2000);
const ROUND_MS = 8000;
const root = path.join(__dirname, '..', 'build');
const r = new W.Random(SEED);
const info = { protocol: 'udp', ip: '127.0.0.1' };

// The library's messages are recorded on their way to the worker, to be sent again with mistakes.
let channel;
const corpus = [];
let recording = false;
const spawn = childProcess.spawn;
childProcess.spawn = (...args) => {
  const child = spawn(...args);
  // The library's worker, and not something the library starts for itself.
  if (!child.stdio[4]) return child;
  channel = child.stdio[3];
  const write = channel.write.bind(channel);
  channel.write = (data, ...more) => {
    if (recording && corpus.length < 4000) corpus.push(Buffer.from(data));
    return write(data, ...more);
  };
  channel.raw = write;
  return child;
};
const mediasoup = threads.isMainThread && require(path.resolve(dir));

// What was sent last, for finding out what killed the worker.
const ring = [];
let sent = 0;
const count = {};
const note = (what, data, port) => { sent++; count[what] = (count[what] ?? 0) + 1; ring[sent % 4096] = [what, data, port]; };

const udp = async () => {
  const s = dgram.createSocket('udp4');
  await new Promise(ok => s.bind(0, '127.0.0.1', ok));
  s.on('error', () => {});
  try { s.setRecvBufferSize(4 << 20); } catch {}
  return s;
};
const shoot = (socket, port, data, what) => {
  if (!port) return;
  note(what, Buffer.from(data), port);
  try { socket.send(data, port, '127.0.0.1'); } catch {}
};

const { MEDIA } = W;

const caps = (router, extra) => ({ rtpCapabilities: { ...router.rtpCapabilities, ...extra } });

/** Everything one round attacks. */
async function build(worker) {
  const router = await worker.createRouter({ mediaCodecs: MEDIA });
  const room = { router, feeds: [], sinks: [], ports: [], ice: [], tcp: [], sctp: [], producers: [], consumers: [], data: [], transports: [], sockets: [], peers: [], links: [], heard: 0 };
  const socket = async () => { const s = await udp(); room.sockets.push(s); return s; };
  const plain = async options => {
    const t = await router.createPlainTransport({ listenInfo: info, comedia: true, ...options });
    room.transports.push(t);
    room.ports.push(t.tuple.localPort);
    if (t.rtcpTuple) room.ports.push(t.rtcpTuple.localPort);
    return t;
  };

  // Producers, on plain transports without SRTP unless said otherwise.
  const kinds = [['opus', 'simple', 'ssrc'], ['vp8', 'simulcast', 'ssrc'], ['vp9', 'svc', 'ssrc'], ['h264', 'simulcast', 'mid'], ['av1', 'svc', 'mid'], ['vp8', 'simple', 'mid'], ['vp9', 'simulcast', 'ssrc'], ['h264', 'simple', 'ssrc'], ['vp8', 'simulcast', 'rid'], ['opus', 'simple', 'mid']];
  for (const [i, [codec, mode, by]] of kinds.entries()) {
    const srtp = i === 7, mux = i !== 5;
    const t = await plain({ rtcpMux: mux, enableSrtp: srtp, srtpCryptoSuite: 'AEAD_AES_256_GCM' });
    const f = W.feed(r, codec, mode, by, i % 3 === 1);
    f.dd = i % 2 === 0;
    f.offset = r.below(64);
    f.port = t.tuple.localPort;
    f.rtcpPort = mux ? f.port : t.rtcpTuple.localPort;
    f.socket = await socket();
    f.rtcpSocket = mux ? f.socket : await socket();
    f.transport = t;
    if (srtp) {
      const key = crypto.createHash('sha512').update(`key${SEED}`).digest().subarray(0, 44);
      await t.connect({ srtpParameters: { cryptoSuite: 'AEAD_AES_256_GCM', keyBase64: key.toString('base64') } });
      f.srtp = new W.Srtp(key);
    }
    if (r.chance(0.3)) await t.setMaxIncomingBitrate(500_000);
    f.producer = await t.produce(f.options);
    if (r.chance(0.5)) await f.producer.enableTraceEvent(['rtp', 'keyframe', 'nack', 'pli', 'fir', 'sr']);
    room.producers.push(f.producer);
    room.feeds.push(f);
  }

  // Consumers: with estimates and RTX, with neither, over a pipe, straight to the application, and
  // on transports that never connect.
  const sink = async (name, t, rtpCapabilities, more = {}, peer) => {
    const s = { name, transport: t, socket: peer?.socket, port: peer?.port ?? t.tuple?.localPort, srtp: peer?.out, outs: [] };
    const hear = d => { room.heard++; if (d.length > 12 && (d[1] < 192 || d[1] > 223)) { const o = s.outs.find(x => x.ssrc === d.readUInt32BE(8)); if (o) o.seq = d.readUInt16BE(2); } };
    if (peer) peer.media = hear;
    else if (t.tuple) {
      s.socket = await socket();
      await t.connect({ ip: '127.0.0.1', port: s.socket.address().port });
      s.socket.on('message', hear);
    }
    for (const f of room.feeds) {
      const c = await t.consume({ producerId: f.producer.id, rtpCapabilities, ...more });
      room.consumers.push(c);
      for (const e of c.rtpParameters.encodings) s.outs.push({ ssrc: e.ssrc, rtx: e.rtx?.ssrc, seq: 0 });
      if (r.chance(0.3)) await c.enableTraceEvent(['rtp', 'keyframe', 'nack', 'pli', 'fir']);
    }
    room.sinks.push(s);
  };
  const all = caps(router).rtpCapabilities;
  const remb = { ...all, headerExtensions: all.headerExtensions.filter(x => !x.uri.includes('transport-wide-cc')) };
  await sink('twcc', await plain({ comedia: false }), all);
  await sink('remb', await plain({ comedia: false }), remb, { ignoreDtx: true });
  // Without an estimate nothing holds layers back.
  const free = { ...remb, headerExtensions: remb.headerExtensions.filter(x => !x.uri.includes('abs-send-time')) };
  await sink('bare', await plain({ comedia: false }), free, { enableRtx: false });
  await sink('mids', await plain({ comedia: false }), free, { preferredLayers: { spatialLayer: 0, temporalLayer: 0 } });
  const pipe = await router.createPipeTransport({ listenInfo: info, enableRtx: true, enableSctp: true });
  room.transports.push(pipe);
  await sink('pipe', pipe);
  const direct = await router.createDirectTransport();
  room.transports.push(direct);
  await sink('direct', direct, all);
  room.direct = direct;
  // Two browsers gone bad: their keys are good, and nothing else needs to be.
  for (const [codec, mode, by] of [['vp8', 'simulcast', 'rid'], ['av1', 'svc', 'ssrc']]) {
    const t = await router.createWebRtcTransport({ listenInfos: [info], enableSctp: true });
    room.transports.push(t);
    const peer = await connect(r, t);
    if (!peer) throw new Error('a peer could not connect');
    room.peers.push(peer);
    room.sockets.push(peer.socket);
    const f = W.feed(r, codec, mode, by);
    Object.assign(f, { transport: t, port: peer.port, rtcpPort: peer.port, socket: peer.socket, rtcpSocket: peer.socket, srtp: peer.out, producer: await t.produce(f.options) });
    room.producers.push(f.producer);
    room.feeds.push(f);
  }
  for (const peer of room.peers) await sink('peer', peer.transport, all, {}, peer);
  const spoken = W.feed(r, 'opus', 'simple', 'ssrc');
  spoken.producer = await direct.produce(spoken.options);
  room.feeds.push(Object.assign(spoken, { direct: true }));
  const level = await router.createAudioLevelObserver({ interval: 200, threshold: -90, maxEntries: 3 });
  const speaker = await router.createActiveSpeakerObserver({ interval: 100 });
  for (const f of room.feeds) if (f.audio) { await level.addProducer({ producerId: f.producer.id }); await speaker.addProducer({ producerId: f.producer.id }); }

  // WebRTC, on a shared server and alone.
  const server = await worker.createWebRtcServer({ listenInfos: [info, { ...info, protocol: 'tcp' }] });
  room.server = server;
  const dump = await server.dump();
  const shared = { udp: dump.udpSockets[0].port, tcp: dump.tcpServers[0].port };
  room.ports.push(shared.udp);
  room.tcp.push(shared.tcp);
  for (let i = 0; i < 6; i++) {
    const t = await router.createWebRtcTransport({ ...(i < 4 ? { webRtcServer: server } : { listenInfos: [info, { ...info, protocol: 'tcp' }] }), enableUdp: true, enableTcp: true, enableSctp: i % 2 === 0, iceConsentTimeout: r.pick([0, 1, 30]) });
    room.transports.push(t);
    const at = p => t.iceCandidates.find(c => c.protocol === p)?.port;
    const x = { transport: t, port: at('udp'), tcp: at('tcp'), ufrag: t.iceParameters.usernameFragment, pwd: t.iceParameters.password, socket: await socket() };
    room.ice.push(x);
    if (i >= 4) { room.ports.push(x.port); room.tcp.push(x.tcp); }
    if (i % 3 !== 2) await t.connect({ dtlsParameters: { role: r.pick(['auto', 'client', 'server']), fingerprints: [{ algorithm: 'sha-256', value: Array(32).fill('AB').join(':') }] } });
    if (i < 2) for (const f of room.feeds.slice(0, 5)) room.consumers.push(await t.consume({ producerId: f.producer.id, rtpCapabilities: all }));
  }

  // SCTP without DTLS around it: plain and pipe transports.
  const dataSource = await direct.produceData({ label: 'source' });
  room.dataSource = dataSource;
  for (let i = 0; i < 6; i++) {
    const peer = room.peers[i - 4];
    const t = peer ? peer.transport : i < 2 ? await plain({ enableSctp: true, comedia: i === 0 }) : i === 2 ? pipe : await router.createPipeTransport({ listenInfo: info, enableSctp: true });
    const x = W.sctpEnd(r, b => (peer ? peer.sendData(b) : x.socket.send(b, x.port, '127.0.0.1')));
    Object.assign(x, { transport: t, peer });
    if (peer) peer.data = d => W.answerSctp(x, d);
    else {
      x.port = t.tuple.localPort;
      x.socket = i === 2 ? room.sinks.find(s => s.name === 'pipe').socket : await socket();
      x.socket.on('message', d => W.answerSctp(x, d));
    }
    if (i === 3) room.transports.push(t);
    if (i === 1 || i === 3) await t.connect({ ip: '127.0.0.1', port: x.socket.address().port });
    for (const streamId of [0, 1, 7]) {
      const p = await t.produceData({ sctpStreamParameters: { streamId, ordered: streamId !== 1, ...(streamId === 1 ? { maxRetransmits: 2 } : {}) }, label: 'in' });
      room.data.push(p);
      room.data.push(await direct.consumeData({ dataProducerId: p.id }));
      if (room.sctp.length) room.data.push(await room.sctp[0].transport.consumeData({ dataProducerId: p.id }));
    }
    room.data.push(await t.consumeData({ dataProducerId: dataSource.id }));
    room.sctp.push(x);
  }

  // Whoever speaks first owns a comedia transport, so that has to be us and not our own junk.
  for (const f of room.feeds.filter(x => !x.direct)) {
    for (const s of f.streams) for (const p of W.frame(r, f, s, true)) shoot(f.socket, f.port, f.srtp ? f.srtp.seal(p, p.readUInt16BE(2)) : p, 'media');
    if (f.rtcpPort !== f.port) shoot(f.rtcpSocket, f.rtcpPort, W.RTCP.sr(r, f.streams[0].ssrc), 'rtcp-in');
  }
  for (const x of room.sctp) x.send(W.sctp(0, [W.sctpInit(1, x.mine, x.tsn)]));
  await W.sleep(200);
  return room;
}

const EDGES = [1, 2, 16, 17, 255, 256, 257, 1000, 32766, 32767, 32768, 32769, 65535, 65536];

const attacks = {
  media(room) {
    const f = r.pick(room.feeds), s = r.pick(f.streams);
    const fire = (data, what) => {
      if (f.direct) { note(what, data); try { f.producer.send(data); } catch {} return; }
      if (f.srtp && data.length >= 12) { try { data = f.srtp.seal(data, s.seq + ((data.readUInt16BE(2) - s.seq) << 16 >> 16)); } catch { return; } }
      shoot(r.chance(0.97) ? f.socket : r.pick(room.sockets), f.port, data, what);
    };
    const what = r.below(20);
    if (what < 9) { for (const p of W.frame(r, f, s, s.n % 40 === 0 || r.chance(0.05))) fire(p, 'media'); return; }
    if (what === 9) {
      // Numbers that jump, wrap and run backwards.
      if (r.chance(0.5)) s.seq += r.pick([1, 1, 1, -1]) * (f.srtp ? r.below(20000) : r.pick(EDGES));
      if (s.seq < 0) s.seq += 65536;
      if (r.chance(0.3)) s.ts = r.pick([0, 0xffffffff, 0x80000000, s.ts + r.u32() >>> 0]);
      if (r.chance(0.3)) s.pid = r.below(32768);
      if (r.chance(0.3)) s.frame = r.below(65536);
      if (r.chance(0.3)) f.twcc = r.below(65536);
      if (r.chance(0.2)) f.offset = r.below(64);
      if (r.chance(0.1)) for (let i = 0; i < 300; i++) { s.seq += r.pick([255, 256, 257, f.srtp ? 9999 : 32767]); if (s.last) fire(W.rtp({ ...s.last, seq: s.seq }), 'jump'); }
      // A second of nothing but leaps, for sums that are squared or kept per lost packet.
      if (r.chance(0.01) && s.last) {
        const steps = r.pick([[32767], [32767, 250], [250]]);
        for (let i = 0; i < 40000; i++) fire(W.rtp({ ...s.last, seq: s.seq += r.pick(steps), payload: Buffer.alloc(3) }), 'leap');
      }
      return;
    }
    if (!s.last) return;
    const p = s.last;
    if (what === 10) for (const q of W.frame(r, f, s, r.chance(0.3))) fire(W.mutate(r, q), 'mutant');
    else if (what === 11) fire(W.rtp({ ...p, seq: s.seq - r.pick(EDGES) + 65536 }), 'late');
    else if (what === 12) fire(W.rtp({ ...p, seq: ++s.seq, pad: 1 + r.below(200), padLen: r.pick([undefined, 0, 255, 128]), payload: r.pick([p.payload, Buffer.alloc(0)]) }), 'padding');
    else if (what === 13) fire(W.rtp({ ...p, seq: ++s.seq, csrcs: 1 + r.below(15), extLen: r.pick([undefined, 0, 1, 300, 65535]) }), 'csrcs');
    else if (what === 14) {
      const exts = Array.from({ length: r.below(14) }, () => [1 + r.below(14), r.bytes(1 + r.below(r.chance(0.1) ? 255 : 16))]);
      fire(W.rtp({ ...p, seq: ++s.seq, exts, two: r.chance(0.5) }), 'exts');
    } else if (what === 15) fire(W.rtp({ ...p, pt: f.pt + 1, ssrc: r.chance(0.8) ? s.rtx : r.u32(), seq: ++s.rtxSeq, payload: Buffer.concat([W.u16((s.seq - r.below(300)) & 0xffff), p.payload]).subarray(0, r.chance(0.1) ? r.below(4) : undefined) }), 'rtx');
    else if (what === 16) fire(W.rtp({ ...p, seq: ++s.seq, payload: r.bytes(r.below(r.pick([4, 40, 1400]))), exts: r.chance(0.5) ? [] : p.exts }), 'noise');
    else if (what === 17) fire(W.rtp({ ...p, seq: r.below(65536), ssrc: r.u32(), pt: r.below(128), exts: r.chance(0.5) ? p.exts : [[1, Buffer.from(f.mid)], [r.pick([2, 3]), Buffer.from(r.pick(f.streams).rid)]] }), 'stranger');
    else if (what === 18) for (let i = 0; i < 20; i++) fire(W.rtp({ ...p, seq: s.seq + r.below(60) }), 'shuffle');
    else fire(W.rtp({ ...p, seq: ++s.seq, exts: [[8, r.chance(0.5) ? r.bytes(1 + r.below(60)) : W.mutate(r, W.descriptor(r, { first: 1, last: 1, frame: s.frame, spatial: 1 + r.below(8), temporal: 1 + r.below(8), structure: 1, offset: r.below(64), wild: true })).subarray(0, 250)]].filter(e => e[1].length), two: true }), 'descriptor');
  },

  rtcp(room) {
    if (r.chance(0.4)) {
      // To producers' transports, about streams they know.
      const f = r.pick(room.feeds.filter(x => !x.direct)), s = r.pick(f.streams);
      let b = Buffer.concat(r.pick([
        () => [W.RTCP.sr(r, s.ssrc), W.RTCP.sdes(s.ssrc)],
        () => [W.RTCP.sr(r, s.ssrc, Array.from({ length: r.below(32) }, () => r.u32())), W.RTCP.xr(r, r.u32())],
        () => [W.RTCP.rr(r), W.RTCP.xr(r, 0), W.RTCP.bye(s.ssrc)],
        () => [r.bytes(8 + r.below(200))],
        () => [W.rtcp(200 + r.below(8), r.below(32), r.bytes(4 * r.below(60)), r.pick([undefined, 0, 1, 65535]))],
      ])());
      if (r.chance(0.3)) b = W.mutate(r, b);
      if (f.srtp && b.length >= 8) b = f.srtp.sealRtcp(b);
      shoot(f.rtcpSocket, f.rtcpPort, b, 'rtcp-in');
      return;
    }
    const s = r.pick(room.sinks), o = r.pick(s.outs);
    const list = [];
    for (let n = r.below(3); n >= 0; n--) list.push(r.pick([
      () => W.RTCP.nack(o.ssrc, Array.from({ length: r.pick([1, 5, 300]) }, () => [o.seq - r.below(r.pick([20, 500, 65536])), r.pick([0, 0xffff, r.below(65536)])])),
      () => W.RTCP.nack(r.chance(0.5) ? o.rtx ?? 0 : r.u32(), [[o.seq, 0xffff]]),
      () => W.RTCP.pli(o.ssrc),
      () => W.RTCP.fir(o.ssrc, r.pick([1, 3, 100])),
      () => W.RTCP.rr(r, Array.from({ length: r.below(31) }, () => r.pick(s.outs).ssrc)),
      () => W.RTCP.remb(r.pick([0, 1, 30_000, 1e6, 1e9, 1.8e19]), [o.ssrc]),
      () => W.RTCP.twcc(r, r.below(65536), 1 + r.below(r.pick([20, 200, 60000])), r.below(256)),
      () => { s.base = (s.base ?? 0) + 20; return W.RTCP.twcc(r, s.base, 20, s.base / 20); },
      () => W.RTCP.xr(r, r.u32()),
      () => r.bytes(r.below(60)),
    ])());
    let b = Buffer.concat(list).subarray(0, 1500);
    if (r.chance(0.2)) b = W.mutate(r, b);
    if (s.srtp && b.length >= 8) b = s.srtp.sealRtcp(b);
    if (s.socket) shoot(s.socket, s.port, b, 'rtcp-out');
    else if (s.transport.sendRtcp && b.length) { note('rtcp-direct', b); s.transport.sendRtcp(b); }
  },

  sctp(room) {
    const x = r.pick(room.sctp);
    const fire = (b, what) => {
      if (!x.peer) return shoot(r.chance(0.98) ? x.socket : r.pick(room.sockets), x.port, b, what);
      note(what, b);
      x.send(b);
    };
    if (!x.up || r.chance(0.01)) {
      if (!x.up) { x.mine = 1 + r.below(0xfffffffe); x.seqs.clear(); }
      fire(W.sctp(0, [W.sctpInit(1, x.mine, x.tsn, r.chance(0.2) ? [r.bytes(4 * r.below(20))] : [], r.pick([65535, 65535, 1, 0]))]), 'sctp-init');
      if (r.chance(0.8)) return;
    }
    const data = (n = 1) => Array.from({ length: n }, () => {
      const stream = r.pick([0, 0, 1, 7, 7, r.below(65536)]), seq = x.seqs.get(stream) ?? 0;
      const flags = r.pick([3, 3, 3, 3, 2, 1, 0, 7, 11, r.below(256)]);
      if (flags & 1) x.seqs.set(stream, (seq + 1) & 0xffff);
      return W.sctpData(r, { tsn: x.tsn++ >>> 0, stream, seq, ppid: r.pick([51, 53, 56, 57, r.u32()]), flags, body: r.bytes(r.pick([0, 1, 100, 1000])) });
    });
    const what = r.below(14);
    if (what < 5) return fire(W.sctp(x.tag, data(1 + r.below(3))), 'sctp-data');
    if (what === 5) { x.tsn += r.pick([1, 2, 100, 65535]); return fire(W.sctp(x.tag, data()), 'sctp-hole'); }
    if (what === 6) return fire(W.sctp(x.tag, [W.sctpData(r, { tsn: (x.tsn - r.below(200)) >>> 0, stream: r.below(9), seq: r.below(65536), body: r.bytes(20), flags: r.below(8) })]), 'sctp-old');
    if (what === 7) return fire(W.sctp(x.tag, [W.chunk(3, 0, Buffer.concat([W.u32((x.seen ?? r.u32()) + r.pick([0, 0, 1, 1000, -1000]) >>> 0), W.u32(r.pick([0, 1, 1e6, 0xffffffff])), W.u16(r.pick([0, 2, 60000])), W.u16(r.pick([0, 1])), r.bytes(8)]))]), 'sctp-sack');
    if (what === 8) return fire(W.sctp(x.tag, [W.chunk(192, 0, Buffer.concat([W.u32((x.tsn + r.pick([0, 0, 5, 70000])) >>> 0), ...Array.from({ length: r.below(5) }, () => Buffer.concat([W.u16(r.pick([0, 1, 7, 65535])), W.u16(r.below(65536))]))]))]), 'sctp-forward');
    if (what === 9) return fire(W.sctp(x.tag, [W.chunk(130, 0, Buffer.concat([W.u16(r.pick([13, 13, 14, 15, 16, 17, 18])), W.u16(r.pick([16, 18, 20, 8, 12])), W.u32((x.reset = (x.reset ?? x.tsn) + 1) >>> 0), W.u32(r.u32()), W.u32((x.tsn - 1) >>> 0), W.u16(r.below(9)), W.u16(r.below(9))]))]), 'sctp-reset');
    if (what === 10) return fire(W.sctp(x.tag, [W.chunk(4, 0, r.bytes(r.below(1200))), W.chunk(r.below(256), r.below(256), r.bytes(r.below(100)))]), 'sctp-odd');
    if (what === 11 && r.chance(0.05)) return fire(W.sctp(x.tag, [r.pick([() => W.chunk(6, 0, Buffer.alloc(0)), () => W.chunk(7, 0, W.u32(x.seen ?? 0)), () => W.chunk(8, 0, Buffer.alloc(0))])()]), 'sctp-end');
    if (what === 12) { const b = W.mutate(r, W.sctp(x.tag, data(2))); return fire(b.length > 12 ? Buffer.concat([W.sctp(x.tag, [b.subarray(12)])]) : b, 'sctp-mutant'); }
    fire(W.sctp(x.tag, Array.from({ length: 1 + r.below(60) }, () => W.chunk(r.pick([0, 3, 4, 5, 7, 9, 10, 64, 130, 192, 194, 129]), r.below(8), r.bytes(r.below(24)), r.chance(0.1) ? r.below(65536) : undefined))), 'sctp-chunks');
    if (r.chance(0.2)) { const b = r.bytes(1 + r.below(r.pick([10, 1000, 60000]))); note('sctp-send', b.subarray(0, 32)); try { room.dataSource.send(b); } catch {} }
  },

  ice(room) {
    const x = r.pick(room.ice);
    const from = r.chance(0.8) ? x.socket : r.pick(room.sockets);
    const ask = extra => W.stunRequest({ ufrag: x.ufrag, pwd: x.pwd, id: r.bytes(12), nominate: r.chance(0.5), ...extra });
    const what = r.below(12);
    if (what < 3) shoot(from, x.port, ask(), 'stun');
    else if (what === 3) shoot(from, x.port, W.mutate(r, ask()), 'stun-mutant');
    else if (what === 4) shoot(from, x.port, ask({ pwd: 'wrong' }), 'stun-forged');
    else if (what === 5) shoot(from, x.port, ask({ extra: Array.from({ length: r.below(20) }, () => Buffer.concat([W.u16(r.below(65536)), W.u16(8), r.bytes(8)])) }), 'stun-attributes');
    else if (what === 6) shoot(from, x.port, ask({ ufrag: r.bytes(r.below(500)).toString('hex') }), 'stun-stranger');
    else if (what < 9) shoot(from, x.port, W.clientHello(r, { seq: r.below(3) }), 'dtls-hello');
    else if (what === 9) shoot(from, x.port, W.mutate(r, W.clientHello(r)), 'dtls-mutant');
    else if (what === 10) shoot(from, x.port, W.record(20 + r.below(5), r.below(9), r.bytes(1 + r.below(1300)), r.below(2)), 'dtls-record');
    else shoot(from, x.port, W.rtp({ pt: 100, seq: 1, ts: 1, ssrc: r.u32(), payload: r.bytes(100) }), 'ice-rtp');
  },

  /** What a peer may do to a session it has. */
  dtls(room) {
    const p = r.pick(room.peers);
    const what = r.below(40);
    if (what < 10) shoot(p.socket, p.port, W.record(r.pick([20, 21, 22, 23]), r.below(1 << 16), r.bytes(1 + r.below(1300)), 1), 'dtls-forged');
    else if (what < 20) shoot(p.socket, p.port, W.clientHello(r, { seq: r.below(3) }), 'dtls-again');
    else if (what < 30) { p.check(); note('stun', Buffer.alloc(0)); }
    // Records of any size, and what is no SCTP at all.
    else { const b = r.bytes(1 + r.below(r.pick([4, 100, 1100, 9000]))); note('dtls-data', b); p.sendData(b); }
  },

  junk(room) {
    const port = r.pick(room.ports), from = r.pick(room.sockets);
    const b = r.bytes(r.pick([0, 1, 7, 8, 11, 12, 13, 20, 100, 1500, 9000]));
    if (b.length && r.chance(0.7)) b[0] = r.pick([0, 1, 20, 22, 0x80, 0x90, 0xa0, 0xbf]);
    if (b.length > 1 && r.chance(0.3)) b[1] = 192 + r.below(32);
    shoot(from, port, b, 'junk');
  },

  tcp(room) {
    const frame = b => Buffer.concat([W.u16(b.length), b]);
    if (room.links.length < 60 && r.chance(0.02)) {
      const x = r.pick(room.ice.filter(i => i.tcp));
      const c = net.connect(x.tcp, '127.0.0.1');
      const link = { c, x, mood: r.pick(['mute', 'slow', 'deaf', 'liar', 'normal', 'normal', 'cut']), queue: Buffer.alloc(0) };
      c.on('error', () => {});
      c.on('close', () => { room.links = room.links.filter(p => p !== link); });
      if (link.mood === 'deaf') c.pause(); else c.resume();
      room.links.push(link);
      note('tcp-connect', Buffer.alloc(0));
    }
    if (!room.links.length) return;
    const p = r.pick(room.links);
    if (p.c.destroyed || !p.c.writable || p.c.writableLength > 1 << 20) return;
    const ask = () => frame(W.stunRequest({ ufrag: p.x.ufrag, pwd: p.x.pwd, id: r.bytes(12) }));
    let b;
    if (p.mood === 'mute') return;
    if (p.mood === 'slow') { if (!p.queue.length) p.queue = ask(); b = p.queue.subarray(0, 1); p.queue = p.queue.subarray(1); }
    else if (p.mood === 'liar') b = p.lied ? r.bytes(r.below(3000)) : (p.lied = true, W.u16(65535));
    else if (p.mood === 'cut') { b = ask().subarray(0, 1 + r.below(100)); p.c.write(b); note('tcp-cut', b); if (r.chance(0.3)) p.c.resetAndDestroy(); else p.c.end(); return; }
    else b = Buffer.concat(Array.from({ length: 1 + r.below(30) }, () => r.pick([ask, () => frame(W.clientHello(r)), () => frame(Buffer.alloc(0)), () => frame(W.mutate(r, ask())), () => frame(r.bytes(r.below(2000)))])()));
    note(`tcp-${p.mood}`, b);
    p.c.write(b);
  },

  channel() {
    if (!corpus.length || !channel.writable || channel.writableLength > 1 << 20) return;
    const b = mutateMessage(r.pick(corpus));
    if (stopsWorker(b)) return;
    note('channel', b);
    channel.raw(Buffer.concat([lengthOf(b), b]));
  },

  api(room) {
    if (!r.chance(0.03)) return;
    const quiet = p => { note('api', Buffer.alloc(0)); p?.catch?.(() => {}); };
    const c = r.pick(room.consumers), p = r.pick(room.producers), t = r.pick(room.transports);
    if (c.closed || p.closed || t.closed) return;
    quiet(r.pick([
      () => c.pause(), () => c.resume(), () => c.resume(), () => c.requestKeyFrame(), () => c.getStats(), () => c.dump(), () => c.setPriority(1 + r.below(255)),
      () => c.setPreferredLayers({ spatialLayer: r.below(4), temporalLayer: r.below(4) }), () => p.pause(), () => p.resume(), () => p.resume(), () => p.getStats(), () => p.dump(),
      () => t.getStats(), () => t.dump(), () => t.setMaxOutgoingBitrate(r.pick([0, 100_000, 5_000_000])), () => t.setMinOutgoingBitrate(r.pick([0, 50_000])), () => t.setMaxIncomingBitrate(r.pick([0, 100_000])),
      () => t.restartIce?.().then(i => { const x = room.ice.find(y => y.transport === t); x.ufrag = i.usernameFragment; x.pwd = i.password; }),
      () => t.enableTraceEvent(['probation', 'bwe']), () => room.router.dump(), () => room.server.dump(),
      () => r.pick(room.data).getStats(), () => r.pick(room.data).pause(), () => r.pick(room.data).resume(),
      async () => { if (room.churn++ > 200) return; c.close(); const again = await room.sinks[r.below(3)].transport.consume({ producerId: p.id, rtpCapabilities: room.router.rtpCapabilities }); room.consumers.push(again); },
    ])());
  },
};
const WEIGHTS = { media: 40, rtcp: 14, sctp: 12, ice: 10, dtls: 4, junk: 6, tcp: 6, channel: 6, api: 6 };

const lengthOf = b => { const n = Buffer.alloc(4); n.writeUInt32LE(b.length); return n; };

/** A recorded message with mistakes a careless or hostile application could make. */
function mutateMessage(message) {
  let b = Buffer.from(message.subarray(4));
  for (let n = 1 + r.below(4); n > 0 && b.length > 8; n--) {
    const at = r.below(b.length - 4);
    switch (r.below(8)) {
      case 0: b[at] ^= 1 << r.below(8); break;
      case 1: b[at] = r.u32(); break;
      case 2: b = Buffer.from(b.subarray(0, at + 4)); break;
      case 3: b.writeUInt32LE(r.pick([0, 1, 4, 0x7fffffff, 0x80000000, 0xffffffff, 0xfffffff0, b.length, b.length - at, 1 << 20]), at & ~3); break;
      case 4: b.writeUInt16LE(r.pick([0, 4, 0xffff, 0x7fff]), at & ~1); break;
      case 5: { const other = r.pick(corpus); const from = r.below(other.length); other.copy(b, at, from, from + r.below(32)); break; }
      case 6: { const small = b.readUInt32LE(at & ~3); b.writeUInt32LE((small + r.pick([-8, -4, 4, 8, 64])) >>> 0, at & ~3); break; }
      default: b = Buffer.concat([b, r.bytes(r.below(64))]);
    }
  }
  return b;
}

/** Whether a mangled message happens to be a proper order to stop, which the worker should obey. */
function stopsWorker(b) {
  const u32 = at => (at >= 0 && at + 4 <= b.length ? b.readUInt32LE(at) : 0), u16 = at => (at >= 0 && at + 2 <= b.length ? b.readUInt16LE(at) : 0);
  const field = (t, i) => { const v = t - (u32(t) | 0); if (v < 0 || u16(v) < 6 + 2 * i) return 0; const o = u16(v + 4 + 2 * i); return o && t + o; };
  const root = u32(0), kind = field(root, 0);
  if (!kind || b[kind] !== 3) return false;
  const body = field(root, 1), n = body && body + u32(body);
  const event = n && field(n, 1);
  return !event || !b[event];
}

/** What got through: whether the attacks reach as deep as they are meant to. */
async function show(room) {
  for (const f of room.feeds) {
    const line = [f.codec, ...f.producer.rtpParameters.encodings.map(e => e.rid ?? e.ssrc)];
    for (const s of await f.producer.getStats()) line.push(`in ${s.packetCount}/${s.packetsLost} lost ${s.packetsDiscarded} odd`);
    for (const c of room.consumers) if (c.producerId === f.producer.id && !c.closed) line.push(`${c.type} ${(await c.getStats())[0]?.packetCount}`);
    console.log(line.join(', '));
  }
}

/** Two people talking and showing a picture, over SRTP, in a router of their own. Their end of it
 *  runs in a thread, so that what we do here cannot look like a pause. */
async function startCall(worker) {
  const router = await worker.createRouter({ mediaCodecs: MEDIA });
  const state = new Float64Array(new SharedArrayBuffer(64));
  const thread = new threads.Worker(__filename, { workerData: state });
  const ports = await new Promise(ok => thread.once('message', ok));
  const suite = 'AEAD_AES_128_GCM';
  const sides = [];
  for (let i = 0; i < 2; i++) {
    const t = await router.createPlainTransport({ listenInfo: info, enableSrtp: true, srtpCryptoSuite: suite });
    const key = crypto.randomBytes(28);
    await t.connect({ ip: '127.0.0.1', port: ports[i], srtpParameters: { cryptoSuite: suite, keyBase64: key.toString('base64') } });
    const producers = [];
    for (const [kind, pt, ssrc] of [['audio', 100, 1000 + i], ['video', 101, 2000 + i]]) {
      const m = MEDIA[kind === 'audio' ? 0 : 1];
      producers.push(await t.produce({ kind, rtpParameters: { codecs: [{ mimeType: m.mimeType, clockRate: m.clockRate, channels: m.channels, payloadType: pt }], encodings: [{ ssrc }], rtcp: { cname: `side${i}` } } }));
    }
    sides.push({ t, producers, port: t.tuple.localPort, out: key, in: Buffer.from(t.srtpParameters.keyBase64, 'base64') });
  }
  for (const [i, side] of sides.entries()) for (const p of sides[1 - i].producers) await side.t.consume({ producerId: p.id, rtpCapabilities: router.rtpCapabilities });
  thread.postMessage(sides.map(s => ({ port: s.port, out: s.out, in: s.in })));
  return {
    get sent() { return state[0]; }, get got() { return state[1]; }, get bad() { return state[2]; },
    /** The longest pause so far, the present one included. */
    get worst() { return Math.max(state[3], state[4] && Date.now() - state[4]); },
  };
}

async function runCall(state) {
  const sockets = [await udp(), await udp()];
  threads.parentPort.postMessage(sockets.map(s => s.address().port));
  const sides = await new Promise(ok => threads.parentPort.once('message', ok));
  const r = new W.Random(7);
  for (const [i, side] of sides.entries()) {
    const seal = new W.Srtp(Buffer.from(side.out)), open = new W.Srtp(Buffer.from(side.in)), tops = new Map();
    sockets[i].on('message', d => {
      if (d[1] >= 192 && d[1] <= 223) return;
      const now = Date.now();
      if (state[4]) state[3] = Math.max(state[3], now - state[4]);
      state[4] = now;
      state[1]++;
      const ssrc = d.readUInt32BE(8), seq = d.readUInt16BE(2), top = tops.get(ssrc) ?? seq;
      const index = top + (((seq - top) & 0xffff) << 16 >> 16);
      tops.set(ssrc, Math.max(top, index));
      if (state[1] % 16 === 0) try { open.open(d, index); } catch { state[2]++; }
    });
    let n = 0;
    setInterval(() => {
      n++;
      const say = (pt, ssrc, seq, ts, payload, marker) => { state[0]++; sockets[i].send(seal.seal(W.rtp({ pt, seq, ts: ts >>> 0, ssrc, payload, marker }), seq), side.port, '127.0.0.1'); };
      say(100, 1000 + i, n, n * 960, r.bytes(80), false);
      for (let k = 0; k < 4; k++) say(101, 2000 + i, n * 4 + k, n * 1800, W.payload(r, 'vp8', 900, { key: n % 100 === 1, first: k === 0, last: k === 3, pid: n & 32767 }), k === 3);
    }, 20);
  }
}

if (threads.isMainThread) attack().catch(e => { console.error(e); process.exit(1); });
else runCall(threads.workerData);

async function attack() {
  fs.mkdirSync(root, { recursive: true });
  const errors = path.join(os.tmpdir(), `hostile-${process.pid}.log`);
  const shim = path.join(os.tmpdir(), `hostile-${process.pid}.sh`);
  fs.writeFileSync(shim, `#!/bin/sh\nexec ${path.resolve(workerBin)} "$@" 2>>${errors}\n`, { mode: 0o755 });
  const worker = await mediasoup.createWorker({ workerBin: shim, logLevel: 'none' });
  const pid = worker.pid;
  const finish = (code, why) => {
    const said = fs.existsSync(errors) ? fs.readFileSync(errors, 'utf8').trim().split('\n').slice(-20).join('\n') : '';
    fs.rmSync(shim, { force: true }); fs.rmSync(errors, { force: true });
    if (said) console.log(said);
    if (code) {
      const last = Array.from({ length: Math.min(sent, 4096) }, (_, i) => ring[(sent - i) % 4096]).filter(Boolean).map(([what, data, port]) => [what, port, data.toString('hex')]);
      fs.writeFileSync(path.join(root, 'hostile-crash.json'), JSON.stringify(last, null, 0));
      console.log('last sent:', last.slice(0, 6).map(x => `${x[0]} ${x[2].slice(0, 80)}`).join('\n           '));
    }
    console.log(code ? `FAILED (seed ${SEED}): ${why}` : `ok (seed ${SEED}): ${why}`);
    process.exit(code);
  };
  worker.on('died', e => finish(1, `the worker died: ${e.message}`));
  const call = await startCall(worker);
  await W.sleep(500);
  const names = Object.keys(WEIGHTS).filter(n => !ONLY || ONLY.includes(n));
  const bag = names.flatMap(n => Array(WEIGHTS[n]).fill(n));
  const end = Date.now() + Number(seconds) * 1000;
  let slowest = 0;
  for (let round = 1; Date.now() < end; round++) {
    recording = true;
    const room = await build(worker);
    recording = false;
    room.churn = 0;
    const cpu = W.cpuMs(pid), began = Date.now(), before = sent;
    let asked = false, waited = 0, turn = Date.now();
    while (Date.now() < Math.min(end, began + ROUND_MS)) {
      for (let i = 0; i < RATE; i++) attacks[r.pick(bag)](room);
      if (!asked) { asked = true; waited = 0; worker.dump().then(() => { slowest = Math.max(slowest, waited); asked = false; }, () => {}); }
      if (waited > 10_000) finish(1, 'the worker does not answer');
      await new Promise(setImmediate);
      // A turn of ours can take seconds on a busy machine, and nothing is heard meanwhile.
      const now = Date.now();
      waited += Math.min(now - turn, 100);
      turn = now;
    }
    if (process.env.SHOW) await show(room);
    room.links.forEach(p => p.c.destroy());
    room.peers.forEach(p => p.close());
    room.server.close();
    room.router.close();
    // Mangled requests may have made things nobody will close, under names nobody knows.
    room.sockets.forEach(s => { try { s.close(); } catch {} });
    console.log(`round ${round}: ${sent - before} attacks, ${room.heard} packets out, sctp up ${room.sctp.map(x => x.ups).join('/')} times, cpu ${Math.round((W.cpuMs(pid) - cpu) / (Date.now() - began) * 100)}%, rss ${W.rssKb(pid) >> 10} MB, fds ${W.fdCount(pid)}, call ${call.got}/${call.sent} worst pause ${call.worst} ms, slowest answer ${slowest} ms`);
    if (call.worst > GAP) finish(1, 'the call stopped');
    if (call.bad) finish(1, `${call.bad} packets of the call were damaged`);
  }
  await W.sleep(300);
  const got = call.got;
  await W.sleep(500);
  if (call.got === got) finish(1, 'the call stopped');
  await worker.dump();
  console.log(Object.entries(count).map(([k, v]) => `${k} ${v}`).join(', '));
  finish(0, `${sent} attacks in ${seconds} s`);
}
