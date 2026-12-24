// What compare.cjs does to each worker. Each scenario gets a `Run` (see compare.cjs), whose objects
// record every call and event by themselves, so most lines here are only calls. A call that fails
// is recorded too and returns undefined.
const childProcess = require('node:child_process');
const crypto = require('node:crypto');
const fs = require('node:fs');
const net = require('node:net');
const os = require('node:os');
const path = require('node:path');
const W = require('./wire.cjs');
const { connect } = require('./peer.cjs');

const UDP = { protocol: 'udp', ip: '127.0.0.1' };
const TCP = { protocol: 'tcp', ip: '127.0.0.1' };
const LAYERED = ['transport-wide-cc', 'abs-send-time'];
const S = module.exports = {};

/** A router's capabilities, changed by `edit`. */
const caps = (router, edit = c => c) => edit(structuredClone(router.rtpCapabilities));
/** Without what a receiver needs to help with estimates, so that nothing holds layers back. */
const plainCaps = router => caps(router, c => {
  for (const x of c.codecs) x.rtcpFeedback = x.rtcpFeedback?.filter(f => !['transport-cc', 'goog-remb'].includes(f.type));
  c.headerExtensions = c.headerExtensions.filter(h => !LAYERED.some(n => h.uri.includes(n)));
  return c;
});
const only = (router, ...mimes) => caps(router, c => { c.codecs = c.codecs.filter(x => mimes.some(m => x.mimeType.toLowerCase().endsWith(m))); return c; });

const opus = (more = {}, codec = {}) => ({
  kind: 'audio', ...more,
  rtpParameters: { mid: 'AUDIO', codecs: [{ mimeType: 'audio/opus', payloadType: 111, clockRate: 48000, channels: 2, parameters: { useinbandfec: 1, usedtx: 1, foo: 'bar', ratio: 1.5 }, rtcpFeedback: [], ...codec }], headerExtensions: [], encodings: [{ ssrc: 11111111, dtx: true }], rtcp: { cname: 'FOOBAR' }, ...more.rtpParameters },
});
const vp8 = (more = {}) => ({
  kind: 'video', ...more,
  rtpParameters: {
    codecs: [
      { mimeType: 'video/VP8', payloadType: 112, clockRate: 90000, rtcpFeedback: [{ type: 'nack' }, { type: 'nack', parameter: 'pli' }, { type: 'ccm', parameter: 'fir' }, { type: 'goog-remb' }, { type: 'transport-cc' }] },
      { mimeType: 'video/rtx', payloadType: 113, clockRate: 90000, parameters: { apt: 112 } },
    ],
    encodings: [{ ssrc: 22222222, rtx: { ssrc: 22222223 } }], ...more.rtpParameters,
  },
});
const pcap = (pt, seq, ts, ssrc, payload = Buffer.alloc(40, seq), more = {}) => W.rtp({ pt, seq, ts, ssrc, payload, ...more });

// ---- Worker, Router and servers.

S['worker settings'] = async x => {
  for (const settings of [
    {}, { logLevel: 'debug', logTags: ['info', 'ice'] }, { logLevel: 'chicken' }, { logTags: ['info', 'chicken'] }, { rtcMinPort: 3000, rtcMaxPort: 2999 }, { rtcMinPort: 0, rtcMaxPort: 0 }, { rtcMinPort: 1000 },
    { rtcMinPort: 70000 }, { rtcMaxPort: 100 }, { rtcMinPort: 3000, rtcMaxPort: 3000 }, { dtlsCertificateFile: '/nope/cert.pem' }, { dtlsPrivateKeyFile: '/nope/key.pem' }, { dtlsCertificateFile: '/nope/cert.pem', dtlsPrivateKeyFile: '/nope/key.pem' },
    { appData: { a: 1 } }, { appData: 'text' }, { workerBin: '/nope/worker' },
  ]) {
    const w = await x.worker(settings);
    if (!w) continue;
    await w.dump();
    w.close();
    await x.sleep(50);
  }
};

S['worker methods'] = async x => {
  const w = await x.worker();
  await w.dump();
  await w.getResourceUsage();
  await w.updateSettings({ logLevel: 'debug', logTags: ['ice', 'dtls'] });
  await w.updateSettings({ logLevel: 'warn' });
  await w.updateSettings({ logTags: [] });
  await w.updateSettings({ logTags: ['chicken'] });
  await w.updateSettings();
  await w.updateSettings({ logLevel: 'chicken' });
  const router = await w.createRouter({ mediaCodecs: x.codecs, appData: { b: 2 } });
  await w.createRouter({ mediaCodecs: x.codecs, appData: 'no' });
  await w.createRouter();
  await w.dump();
  const t = await router.createPlainTransport({ listenInfo: UDP, enableSctp: true });
  const direct = await router.createDirectTransport();
  const p = await direct.produce(opus());
  const c = await direct.consume({ producerId: p.id, rtpCapabilities: router.rtpCapabilities });
  const dp = await direct.produceData();
  await t.consumeData({ dataProducerId: dp.id });
  await router.createAudioLevelObserver();
  await w.createWebRtcServer({ listenInfos: [UDP] });
  await w.dump();
  await router.dump();
  router.close();
  await w.dump();
  router.close();
  await router.dump();
  await router.createDirectTransport();
  await c.dump();
  w.close();
  await w.dump();
  await w.createRouter();
  await w.getResourceUsage();
  await x.sleep(300);
  x.look(w);
};

S['worker dies'] = async x => {
  const w = await x.worker();
  const router = await w.createRouter({ mediaCodecs: x.codecs });
  const server = await w.createWebRtcServer({ listenInfos: [UDP] });
  await router.createWebRtcTransport({ webRtcServer: server });
  process.kill(w.pid, 'SIGKILL');
  await x.sleep(400);
  x.look(w);
  await w.dump();
};

S['worker is told to stop'] = async x => {
  for (const signal of ['SIGTERM', 'SIGINT', 'SIGHUP', 'SIGPIPE', 'SIGUSR1']) {
    const w = await x.worker();
    await w.createRouter({ mediaCodecs: x.codecs });
    process.kill(w.pid, signal);
    await x.sleep(300);
    x.look(w);
  }
};

S['webrtc server'] = async x => {
  const w = await x.worker();
  const port = x.base + 1;
  for (const listenInfos of [
    [], [{ ...UDP, ip: 'chicken' }], [{ ...UDP, ip: '' }], [{ ...UDP, ip: '1.2.3.4' }], [{ ...UDP, protocol: 'foo' }], [{ ...UDP, port }, { ...UDP, port }], [{ ...UDP, port }, { ...TCP, port }],
    [{ ...UDP, port, announcedAddress: 'media.example.org' }, { ...TCP, port }], [{ ...UDP, port: 99999 }], [{ ...UDP, portRange: { min: port + 5, max: port + 1 } }], [{ ...UDP, portRange: { min: 0, max: 100 } }],
    [{ ...UDP, port, flags: { udpReusePort: true } }, { ...UDP, port, flags: { udpReusePort: true } }], [{ ...UDP, ip: '::1', flags: { ipv6Only: true } }], [{ ...UDP, sendBufferSize: 100_000, recvBufferSize: 200_000 }],
  ]) {
    const s = await w.createWebRtcServer({ listenInfos });
    if (!s) continue;
    await s.dump();
    s.close();
    await x.sleep(20);
  }
  await w.createWebRtcServer({ listenInfos: [UDP], appData: 'no' });
  const router = await w.createRouter({ mediaCodecs: x.codecs });
  const server = await w.createWebRtcServer({ listenInfos: [{ ...UDP, port, announcedAddress: '9.9.9.9' }, { ...TCP, port }, { ...UDP, ip: '::1', announcedAddress: 'media.example.org', exposeInternalIp: true }], appData: { c: 3 } });
  for (const o of [{}, { enableTcp: false }, { enableUdp: false }, { enableUdp: false, enableTcp: false }, { preferUdp: true }, { preferTcp: true }, { preferUdp: true, preferTcp: true }]) {
    const t = await router.createWebRtcTransport({ webRtcServer: server, ...o });
    if (t && o.preferTcp) await t.restartIce();
  }
  await server.dump();
  await w.dump();
  const other = await w.createRouter({ mediaCodecs: x.codecs });
  const t = await other.createWebRtcTransport({ webRtcServer: server });
  await t.dump();
  t.close();
  await server.dump();
  server.close();
  await x.sleep(50);
  await t.dump();
  await router.dump();
  await w.dump();
  await router.createWebRtcTransport({ webRtcServer: server });
  await server.dump();
  const last = await w.createWebRtcServer({ listenInfos: [UDP] });
  await router.createWebRtcTransport({ webRtcServer: last });
  w.close();
  await last.dump();
};

S['peers are told when a call ends'] = async x => {
  for (const [how, stop] of [
    ['transport.close', o => o.t.close()], ['router.close', o => o.router.close()], ['webRtcServer.close', o => o.server.close()], ['worker.close', o => o.w.close()], ['SIGTERM', o => process.kill(o.w.pid, 'SIGTERM')],
  ]) {
    const w = await x.worker();
    const router = await w.createRouter({ mediaCodecs: x.codecs });
    const server = await w.createWebRtcServer({ listenInfos: [UDP] });
    const t = await router.createWebRtcTransport({ webRtcServer: server });
    const peer = await connect(x.r, t);
    x.note(`the peer is connected before ${how}`, !!peer);
    if (!peer) return;
    await x.sleep(200);
    let alerts = 0;
    peer.socket.on('message', d => { if (d[0] === 21) alerts++; });
    stop({ w, router, server, t });
    await x.sleep(300);
    x.note(`the peer hears of ${how}`, alerts > 0);
    peer.close();
  }
};

S['port ranges'] = async x => {
  const router = await x.router();
  const range = { min: x.base + 10, max: x.base + 12 };
  const made = [];
  for (let i = 0; i < 4; i++) made.push(await router.createPlainTransport({ listenInfo: { ...UDP, portRange: range } }));
  x.note('all within the range', made.slice(0, 3).every(t => t && t.tuple.localPort >= range.min && t.tuple.localPort <= range.max));
  made[1].close();
  await x.sleep(50);
  const again = await router.createPlainTransport({ listenInfo: { ...UDP, portRange: range } });
  x.note('the freed port is used again', again.tuple.localPort === made[1].tuple.localPort);
  await router.createPlainTransport({ listenInfo: { ...UDP, portRange: { min: x.base + 20, max: x.base + 20 } }, rtcpMux: false });
  await router.createPlainTransport({ listenInfo: { ...UDP, portRange: { min: x.base + 30, max: x.base + 31 } }, rtcpMux: false });
  await router.createWebRtcTransport({ listenInfos: [{ ...UDP, portRange: range }] });
  await router.createWebRtcTransport({ listenInfos: [{ ...TCP, portRange: range }, { ...TCP, portRange: range }] });
  await router.createWebRtcTransport({ listenInfos: [{ ...UDP, port: x.base + 40 }, { ...UDP, port: x.base + 40 }] });
  await router.createWebRtcTransport({ listenInfos: [{ ...UDP, port: x.base + 41 }, { ...UDP, ip: 'chicken' }] });
  // The first socket of the refused transport must be free again.
  await router.createPlainTransport({ listenInfo: { ...UDP, port: x.base + 41 } });
  await router.dump();
  const w = await x.worker({ rtcMinPort: x.base + 50, rtcMaxPort: x.base + 51 });
  const small = await w.createRouter();
  for (let i = 0; i < 3; i++) await small.createPipeTransport({ listenInfo: UDP });
};

S['router'] = async x => {
  const router = await x.router();
  await router.createWebRtcTransport({});
  await router.createWebRtcTransport({ listenInfos: [UDP], listenIps: ['127.0.0.1'] });
  await router.createPlainTransport({});
  await router.createPipeTransport({});
  router.updateMediaCodecs(x.codecs.slice(0, 2));
  x.look(router);
  const direct = await router.createDirectTransport();
  const p = await direct.produce(opus());
  router.canConsume({ producerId: p.id, rtpCapabilities: router.rtpCapabilities });
  router.canConsume({ producerId: 'nope', rtpCapabilities: router.rtpCapabilities });
  await router.dump();
  p.close();
  await router.dump();
  router.close();
  await x.sleep(50);
  x.look(router);
};

// ---- Transports.

S['nothing to listen on'] = async x => {
  const router = await x.router();
  for (const o of [{ listenInfos: [] }, { listenIps: ['127.0.0.1'], enableUdp: false }]) (await router.createWebRtcTransport(o))?.close();
};

S['webrtc transport options'] = async x => {
  const router = await x.router();
  for (const o of [
    { listenInfos: [UDP] }, { listenInfos: [UDP, TCP] }, { listenInfos: [TCP, UDP], preferTcp: true }, { listenInfos: [UDP, TCP], preferUdp: true }, { listenInfos: [TCP] },
    { listenIps: ['127.0.0.1'] }, { listenIps: [{ ip: '127.0.0.1', announcedIp: '9.9.9.1' }, '::1'], enableTcp: true, preferTcp: true }, { listenIps: ['127.0.0.1'], enableUdp: false, enableTcp: true },
    { listenInfos: [{ ...UDP, announcedAddress: 'foo.example.org' }] }, { listenInfos: [{ ...UDP, announcedIp: '9.9.9.2', exposeInternalIp: true }, { ...UDP, exposeInternalIp: true }] },
    { listenInfos: [UDP], enableSctp: true }, { listenInfos: [UDP], enableSctp: true, maxSendMessageSize: 1000, maxReceiveMessageSize: 2000, sctpSendBufferSize: 3000, sctpPerStreamSendQueueLimit: 4000, sctpMaxReceiverWindowBufferSize: 70000, sctpDefaultStreamBufferedAmountLowThreshold: 5, sctpZeroChecksum: 'none' },
    { listenInfos: [UDP], enableSctp: true, sctpMaxReceiverWindowBufferSize: 100 }, { listenInfos: [UDP], enableSctp: true, maxSendMessageSize: 0, maxReceiveMessageSize: 0 },
    { listenInfos: [UDP], maxSendMessageSize: 1000, maxReceiveMessageSize: 2000 }, { listenInfos: [UDP], initialAvailableOutgoingBitrate: 1_000_000, maxIncomingBitrate: 2_000_000, maxOutgoingBitrate: 3_000_000, minOutgoingBitrate: 500_000 },
    { listenInfos: [UDP], maxOutgoingBitrate: 1000, minOutgoingBitrate: 2000 }, { listenInfos: [UDP], maxOutgoingBitrate: 0, minOutgoingBitrate: 0, maxIncomingBitrate: 0, initialAvailableOutgoingBitrate: 0 }, { listenInfos: [UDP], maxOutgoingBitrate: -1 },
    { listenInfos: [UDP], maxOutgoingBitrate: 10_000, maxIncomingBitrate: 10_000, minOutgoingBitrate: 10_000 },
    { listenInfos: [UDP], enableBwe: false }, { listenInfos: [UDP], iceConsentTimeout: 0 }, { listenInfos: [UDP], iceConsentTimeout: 255 }, { listenInfos: [UDP], appData: 'no' }, { listenInfos: [{ ...UDP, ip: '0.0.0.0' }] }, { listenInfos: [{ ...UDP, ip: '0.0.0.0', announcedAddress: '9.9.9.3', exposeInternalIp: true }] },
  ]) {
    const t = await router.createWebRtcTransport(o);
    if (!t) continue;
    await t.dump();
    await t.getStats();
    t.close();
  }
};

S['webrtc transport methods'] = async x => {
  const router = await x.router();
  const t = await router.createWebRtcTransport({ listenInfos: [UDP], enableSctp: true });
  await t.setMaxIncomingBitrate(1_000_000);
  await t.setMaxOutgoingBitrate(1_000_000);
  await t.setMinOutgoingBitrate(500_000);
  await t.getStats();
  await t.setMinOutgoingBitrate(2_000_000);
  await t.setMaxOutgoingBitrate(100_000);
  await t.setMaxIncomingBitrate(1000);
  await t.setMaxOutgoingBitrate(1000);
  await t.setMinOutgoingBitrate(1000);
  await t.getStats();
  for (const m of ['setMaxIncomingBitrate', 'setMaxOutgoingBitrate', 'setMinOutgoingBitrate']) for (const v of [0, -1, 1.5, 'x', undefined, 2 ** 40]) await t[m](v);
  await t.getStats();
  await t.setMinOutgoingBitrate(0);
  await t.setMaxOutgoingBitrate(0);
  await t.restartIce();
  x.look(t);
  await t.enableTraceEvent(['probation']);
  await t.dump();
  await t.enableTraceEvent();
  await t.enableTraceEvent(['probation', 'nope', 'bwe', 'bwe']);
  await t.dump();
  await t.enableTraceEvent('bwe');
  await t.connect({});
  await t.connect({ dtlsParameters: {} });
  await t.connect({ dtlsParameters: { fingerprints: [] } });
  await t.connect({ dtlsParameters: { role: 'chicken', fingerprints: [print()] } });
  await t.connect({ dtlsParameters: { role: 'client', fingerprints: [{ algorithm: 'sha-256000', value: 'AA' }] } });
  await t.dump();
  await t.connect({ dtlsParameters: { role: 'client', fingerprints: [print()] } });
  x.look(t);
  await t.connect({ dtlsParameters: { role: 'client', fingerprints: [print()] } });
  await t.dump();
  t.close();
  await t.dump();
  await t.getStats();
  await t.connect({ dtlsParameters: { fingerprints: [print()] } });
  await t.setMaxIncomingBitrate(1000);
  await t.restartIce();
  await t.produce(opus());
  x.look(t);
  for (const role of ['auto', 'server', undefined]) {
    const u = await router.createWebRtcTransport({ listenInfos: [UDP] });
    await u.connect({ dtlsParameters: { role, fingerprints: [print()] } });
    x.look(u);
  }
  for (const algorithm of ['sha-1', 'sha-224', 'sha-384', 'sha-512']) {
    const u = await router.createWebRtcTransport({ listenInfos: [UDP] });
    await u.connect({ dtlsParameters: { fingerprints: [print(algorithm)] } });
  }
};
const print = (algorithm = 'sha-256') => ({ algorithm, value: Array({ 'sha-1': 20, 'sha-224': 28, 'sha-256': 32, 'sha-384': 48, 'sha-512': 64 }[algorithm]).fill('AB').join(':') });

S['a broken fingerprint'] = async x => {
  const router = await x.router();
  const t = await router.createWebRtcTransport({ listenInfos: [UDP] });
  await t.connect({ dtlsParameters: { role: 'client', fingerprints: [{ algorithm: 'sha-256', value: 'AA:BB' }] } });
};

S['webrtc connection'] = async x => {
  const router = await x.router();
  const t = await router.createWebRtcTransport({ listenInfos: [UDP], enableSctp: true });
  const peer = await connect(x.r, t);
  x.note('the peer is connected', !!peer);
  if (!peer) return;
  x.ends.push(() => peer.close());
  peer.media = b => { if (b.length > 12 && !(b[1] >= 192 && b[1] <= 223)) x.arrived('peer', b.subarray(0, 12)); };
  await x.sleep(300);
  x.look(t);
  await t.dump();
  await t.getStats();
  const f = x.feed(x.r, 'vp8', 'simple', 'mid', true);
  const p = await t.produce(f.options);
  const sink = await x.sink(router, 'sink');
  await sink.consume({ producerId: p.id, rtpCapabilities: plainCaps(router) });
  for (let i = 0; i < 20; i++) {
    for (const b of W.frame(x.r, f, f.streams[0], i === 0)) peer.send(peer.out.seal(b, b.readUInt16BE(2)));
    await x.sleep(20);
  }
  await x.sleep(100);
  x.heard({ rtcp: false });
  await p.getStats();
  await t.getStats();
  await t.restartIce();
  await x.sleep(100);
  x.look(t);
  peer.check();
  await x.sleep(200);
  x.look(t);
  t.close();
  await x.sleep(100);
};

S['webrtc states'] = async x => {
  const router = await x.router();
  // ICE without DTLS, then nothing more: consent runs out.
  const t = await router.createWebRtcTransport({ listenInfos: [UDP], iceConsentTimeout: 1 });
  const s = await x.socket('stunner');
  const { usernameFragment: ufrag, password: pwd } = t.iceParameters;
  const port = t.iceCandidates[0].port;
  const ask = more => s.send(W.stunRequest({ ufrag, pwd, id: x.r.bytes(12), ...more }), port, '127.0.0.1');
  ask({ nominate: false });
  await x.sleep(200);
  x.look(t);
  ask({});
  await x.sleep(200);
  x.look(t);
  await t.getStats();
  // The least it can be is ten seconds.
  await x.sleep(10_600);
  x.look(t);
  await t.dump();
  // It may come back.
  ask({});
  await x.sleep(200);
  x.look(t);
  // Another address takes over when it nominates.
  const s2 = await x.socket('stunner2');
  s2.send(W.stunRequest({ ufrag, pwd, id: x.r.bytes(12), nominate: false }), port, '127.0.0.1');
  await x.sleep(100);
  s2.send(W.stunRequest({ ufrag, pwd, id: x.r.bytes(12), nominate: true }), port, '127.0.0.1');
  await x.sleep(200);
  x.look(t);
  await t.connect({ dtlsParameters: { role: 'server', fingerprints: [print()] } });
  await x.sleep(200);
  x.look(t);
  t.close();
  await x.sleep(50);
};

S['ice over tcp'] = async x => {
  const router = await x.router();
  const t = await router.createWebRtcTransport({ listenInfos: [TCP] });
  const { usernameFragment: ufrag, password: pwd } = t.iceParameters;
  const answers = [];
  const dial = async () => {
    const s = net.connect(t.iceCandidates[0].port, '127.0.0.1');
    s.on('error', () => {});
    s.on('close', () => answers.push('closed'));
    s.on('data', b => answers.push(`${b.length} bytes, framed ${b.length > 2 && b.readUInt16BE(0) === b.length - 2}, type ${b.readUInt16BE(2)}`));
    x.ends.push(() => s.destroy());
    await new Promise(ok => { s.once('connect', ok); s.once('error', ok); });
    return s;
  };
  const ask = more => { const b = W.stunRequest({ ufrag, pwd, id: x.r.bytes(12), ...more }); return Buffer.concat([W.u16(b.length), b]); };
  const s = await dial();
  // In two parts, as TCP may deliver it.
  const first = ask({});
  s.write(first.subarray(0, 7));
  await x.sleep(100);
  s.write(first.subarray(7));
  await x.sleep(200);
  x.note('answers', answers.splice(0));
  x.look(t);
  await t.getStats();
  // Another connection takes over, and the first one ends.
  const s2 = await dial();
  s2.write(ask({}));
  await x.sleep(200);
  s.end();
  await x.sleep(200);
  x.note('answers', answers.splice(0));
  x.look(t);
  s2.end();
  await x.sleep(200);
  x.look(t);
  t.close();
  await x.sleep(100);
  x.note('answers', answers.splice(0));
};

S['a certificate of its own'] = async x => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'compare-'));
  x.ends.push(() => fs.rmSync(dir, { recursive: true, force: true }));
  const [dtlsPrivateKeyFile, dtlsCertificateFile] = ['key.pem', 'cert.pem'].map(f => path.join(dir, f));
  for (const key of [['rsa:2048'], ['ec', '-pkeyopt', 'ec_paramgen_curve:P-256']]) {
    childProcess.execFileSync('openssl', ['req', '-x509', '-newkey', ...key, '-nodes', '-keyout', dtlsPrivateKeyFile, '-out', dtlsCertificateFile, '-days', '30', '-subj', '/CN=own'], { stdio: 'ignore' });
    const w = await x.worker({ dtlsPrivateKeyFile, dtlsCertificateFile });
    const router = await w.createRouter({ mediaCodecs: x.codecs });
    const t = await router.createWebRtcTransport({ listenInfos: [UDP] });
    const mine = new crypto.X509Certificate(fs.readFileSync(dtlsCertificateFile)).fingerprint256;
    x.note(`fingerprint of ${key[0]}`, x.real(t).dtlsParameters.fingerprints.find(f => f.algorithm === 'sha-256').value === mine);
    const peer = await connect(x.r, t);
    x.note('the peer is connected', !!peer);
    peer?.close();
  }
};

S['media over ipv6'] = async x => {
  const router = await x.router();
  const V6 = { protocol: 'udp', ip: '::1' };
  const from = await router.createPlainTransport({ listenInfo: V6, comedia: true }), to = await router.createPlainTransport({ listenInfo: V6, enableBwe: false, rtcpMux: false });
  const source = await x.socket('source', 'udp6'), sink = await x.socket('sink', 'udp6'), sinkRtcp = await x.socket('sink rtcp', 'udp6');
  await to.connect({ ip: '::1', port: sink.port, rtcpPort: sinkRtcp.port });
  const p = await from.produce(opus({ rtpParameters: { mid: undefined, encodings: [{ ssrc: 11111111 }] } }));
  await to.consume({ producerId: p.id, rtpCapabilities: router.rtpCapabilities });
  for (let i = 0; i < 10; i++) { source.send(pcap(111, 7 + i, i * 960, 11111111), from.tuple.localPort, '::1'); await x.sleep(20); }
  await x.sleep(200);
  x.heard({ rtcp: false });
  x.look(from);
  x.look(to);
  await from.getStats();
  await to.dump();
};

S['dtls with a wrong certificate'] = async x => {
  const router = await x.router();
  const t = await router.createWebRtcTransport({ listenInfos: [UDP], enableSctp: true });
  const fake = new Proxy(t, { get: (o, k) => (k === 'connect' ? () => t.connect({ dtlsParameters: { role: 'client', fingerprints: [print()] } }) : o[k]) });
  const peer = await connect(x.r, fake, 1500);
  x.note('the peer got keys', !!peer);
  await x.sleep(300);
  x.look(t);
  await t.getStats();
  await t.dump();
  peer?.close();
};

S['plain transport options'] = async x => {
  const router = await x.router();
  const port = x.base + 1;
  for (const o of [
    { listenInfo: UDP }, { listenIp: '127.0.0.1' }, { listenIp: { ip: '127.0.0.1', announcedIp: '9.9.9.1' } }, { listenInfo: { ...UDP, announcedAddress: 'foo.example.org' }, enableSctp: true, rtcpMux: false }, { listenInfo: TCP }, { listenInfo: { ...UDP, ip: '::1' }, rtcpMux: false },
    { listenInfo: { ...UDP, ip: '127.0.0.500' } }, { listenInfo: { ...UDP, ip: '8.8.8.8' } }, { listenInfo: { ...UDP, ip: '' } }, { listenInfo: { ...UDP, port } }, { listenInfo: { ...UDP, port }, rtcpMux: false }, { listenInfo: { ...UDP, port }, rtcpListenInfo: { ...UDP, port: port + 1 }, rtcpMux: false },
    { listenInfo: { ...UDP, port }, rtcpListenInfo: { ...UDP, port }, rtcpMux: false }, { listenInfo: UDP, rtcpListenInfo: { ...UDP, announcedAddress: '9.9.9.4' } }, { listenInfo: UDP, comedia: true }, { listenInfo: UDP, comedia: true, rtcpMux: false },
    ...['AEAD_AES_256_GCM', 'AEAD_AES_128_GCM', 'AES_CM_128_HMAC_SHA1_80', 'AES_CM_128_HMAC_SHA1_32', 'CHICKEN', undefined].map(srtpCryptoSuite => ({ listenInfo: UDP, enableSrtp: true, srtpCryptoSuite })),
    { listenInfo: UDP, enableSctp: true, sctpMaxReceiverWindowBufferSize: 1000 }, { listenInfo: UDP, initialAvailableOutgoingBitrate: 1_000_000, maxIncomingBitrate: 2_000_000, maxOutgoingBitrate: 3_000_000, minOutgoingBitrate: 500_000 },
    { listenInfo: { ...UDP, sendBufferSize: 100_000, recvBufferSize: 200_000 } }, { listenInfo: { ...UDP, sendBufferSize: 4_000_000_000 } }, { listenInfo: { ...UDP, flags: { ipv6Only: true } } }, { listenInfo: { ...UDP, ip: '::1', flags: { ipv6Only: true, udpReusePort: true } } }, { listenInfo: { ...UDP, ip: '0.0.0.0' } }, { listenInfo: { ...UDP, ip: '::' } },
  ]) {
    const t = await router.createPlainTransport(o);
    if (!t) continue;
    await t.dump();
    await t.getStats();
    t.close();
    await x.sleep(10);
  }
};

const key = (n, seed = 7) => Buffer.alloc(n, seed).toString('base64');

S['plain transport connect'] = async x => {
  const router = await x.router();
  const attempts = async (o, list) => {
    const t = await router.createPlainTransport({ listenInfo: UDP, ...o });
    for (const p of list) await t.connect(p);
    x.look(t);
    await t.dump();
    await t.getStats();
  };
  const to = { ip: '1.2.3.4', port: 1234 };
  await attempts({}, [{}, { ip: '1.2.3.4' }, { ip: 'chicken', port: 1 }, { ip: '::1', port: 1234 }, { ...to, port: 0 }, { ...to, rtcpPort: 1235 }, { ...to, srtpParameters: { cryptoSuite: 'AEAD_AES_256_GCM', keyBase64: key(44) } }, to, to]);
  await attempts({ rtcpMux: false }, [to, { ...to, rtcpPort: 1235 }, { ...to, rtcpPort: 1235 }]);
  await attempts({ comedia: true }, [to, { rtcpPort: 1 }, {}, {}]);
  await attempts({ comedia: true, rtcpMux: false }, [{}, {}]);
  const srtp = (cryptoSuite, n, seed) => ({ srtpParameters: { cryptoSuite, keyBase64: key(n, seed) } });
  await attempts({ enableSrtp: true }, [to, { ...to, ...srtp('CHICKEN', 30) }, { ...to, ...srtp('AES_CM_128_HMAC_SHA1_80', 29) }, { ...to, srtpParameters: { cryptoSuite: 'AES_CM_128_HMAC_SHA1_80', keyBase64: '???' } }, { ...to, ...srtp('AES_CM_128_HMAC_SHA1_80', 30) }, { ...to, ...srtp('AES_CM_128_HMAC_SHA1_80', 30) }]);
  await attempts({ enableSrtp: true }, [{ ...to, ...srtp('AEAD_AES_256_GCM', 44) }]);
  await attempts({ enableSrtp: true, srtpCryptoSuite: 'AEAD_AES_128_GCM' }, [{ ip: 'chicken', port: 1, ...srtp('AEAD_AES_256_GCM', 44) }, { ...to, ...srtp('AES_CM_128_HMAC_SHA1_32', 30) }]);
  await attempts({ enableSrtp: true, comedia: true }, [{}, srtp('AEAD_AES_128_GCM', 28), srtp('AEAD_AES_128_GCM', 28)]);
  await attempts({ enableSctp: true }, [to]);
};

S['comedia'] = async x => {
  const router = await x.router();
  for (const rtcpMux of [true, false]) {
    const t = await router.createPlainTransport({ listenInfo: UDP, comedia: true, rtcpMux });
    const p = await t.produce(opus());
    const s = await x.socket('peer'), s2 = await x.socket('other');
    const rtcpPort = rtcpMux ? t.tuple.localPort : t.rtcpTuple.localPort;
    s.send(W.RTCP.sr(x.r, 11111111), rtcpPort, '127.0.0.1');
    await x.sleep(100);
    x.look(t);
    s.send(pcap(111, 1, 1, 11111111), t.tuple.localPort, '127.0.0.1');
    s2.send(pcap(111, 2, 1, 11111111), t.tuple.localPort, '127.0.0.1');
    await x.sleep(100);
    x.look(t);
    await t.getStats();
    await p.getStats();
    await t.connect({ ip: '127.0.0.1', port: 5 });
    await t.dump();
  }
  // With SRTP nothing may be believed that does not authenticate.
  const t = await router.createPlainTransport({ listenInfo: UDP, comedia: true, enableSrtp: true, srtpCryptoSuite: 'AEAD_AES_128_GCM' });
  await t.produce(opus());
  const s = await x.socket('peer');
  const k = Buffer.alloc(28, 9);
  const send = b => s.send(b, t.tuple.localPort, '127.0.0.1');
  send(pcap(111, 1, 1, 11111111));
  await x.sleep(60);
  x.look(t);
  await t.connect({ srtpParameters: { cryptoSuite: 'AEAD_AES_128_GCM', keyBase64: k.toString('base64') } });
  send(pcap(111, 1, 1, 11111111));
  await x.sleep(60);
  x.look(t);
  const w = new W.Srtp(k);
  send(w.seal(pcap(111, 2, 1, 11111111), 2));
  await x.sleep(60);
  x.look(t);
  await t.getStats();
};

S['pipe transport'] = async x => {
  const router = await x.router();
  for (const o of [
    { listenInfo: UDP }, { listenInfo: TCP }, { listenIp: '127.0.0.1' }, { listenInfo: UDP, enableRtx: true, enableSrtp: true, enableSctp: true }, { listenInfo: { ...UDP, ip: 'chicken' } }, { listenInfo: { ...UDP, announcedAddress: '9.9.9.1' } }, { listenInfo: { ...UDP, port: x.base + 2 } }, { listenInfo: UDP, appData: 'no' },
  ]) {
    const t = await router.createPipeTransport(o);
    if (!t) continue;
    await t.dump();
    await t.getStats();
    await t.connect({});
    await t.connect({ ip: 'chicken', port: 3 });
    await t.connect({ ip: '127.0.0.1' });
    await t.connect({ ip: '127.0.0.1', port: 9999, srtpParameters: { cryptoSuite: 'AEAD_AES_128_GCM', keyBase64: key(28) } });
    await t.connect({ ip: '127.0.0.1', port: 9999, srtpParameters: { cryptoSuite: 'AEAD_AES_256_GCM', keyBase64: key(43) } });
    await t.connect({ ip: '127.0.0.1', port: 9999, srtpParameters: { cryptoSuite: 'AEAD_AES_256_GCM', keyBase64: key(44) } });
    await t.connect({ ip: '127.0.0.1', port: 9999 });
    await t.connect({ ip: '127.0.0.1', port: 9999 });
    x.look(t);
    await t.dump();
    await t.setMaxIncomingBitrate(100_000);
    await t.consume({ producerId: 'nope' });
    t.close();
    await x.sleep(10);
  }
};

S['direct transport'] = async x => {
  const router = await x.router();
  await router.createDirectTransport({ appData: 'no' });
  const t = await router.createDirectTransport({ maxSendMessageSize: 100, maxReceiveMessageSize: 200 });
  await t.dump();
  await t.getStats();
  await t.connect();
  await t.setMaxIncomingBitrate(1000);
  await t.setMaxOutgoingBitrate(1000);
  await t.setMinOutgoingBitrate(1000);
  t.sendRtcp(W.RTCP.rr(x.r));
  t.sendRtcp(Buffer.alloc(3));
  t.sendRtcp('text');
  await t.produceData({ sctpStreamParameters: { streamId: 1 } });
  await x.sleep(50);
  await t.getStats();
  t.close();
  t.sendRtcp(W.RTCP.rr(x.r));
  const plain = await router.createPlainTransport({ listenInfo: UDP });
  await plain.produceData({ sctpStreamParameters: { streamId: 1 } });
  await plain.produceData();
};

// ---- Producers and consumers without media.

S['producers of every kind'] = async x => {
  const router = await x.router();
  const t = await router.createPlainTransport({ listenInfo: UDP, comedia: true });
  const video = (codec, encodings, more = {}) => ({ kind: 'video', rtpParameters: { codecs: [codec, { mimeType: 'video/rtx', payloadType: codec.payloadType + 1, clockRate: 90000, parameters: { apt: codec.payloadType } }], encodings, ...more } });
  const av1 = { mimeType: 'video/AV1', payloadType: 45, clockRate: 90000, rtcpFeedback: [{ type: 'nack' }] };
  const vp9 = { mimeType: 'video/vp9', payloadType: 98, clockRate: 90000, parameters: { 'profile-id': 0 }, rtcpFeedback: [{ type: 'nack', parameter: 'pli' }] };
  const h264 = { mimeType: 'video/H264', payloadType: 100, clockRate: 90000, parameters: { 'packetization-mode': 1, 'profile-level-id': '4d0032', 'level-asymmetry-allowed': 1 } };
  let n = 1000;
  const kinds = [
    opus({ appData: { foo: 1 }, paused: true, keyFrameRequestDelay: 2000 }), vp8(), vp8({ rtpParameters: { mid: 'V1', encodings: [{ rid: 'a', maxBitrate: 100000 }, { rid: 'b', scalabilityMode: 'L1T3' }, { rid: 'c', scalabilityMode: 'L1T3', scaleResolutionDownBy: 2 }], msid: 'stream track' } }),
    vp8({ rtpParameters: { encodings: [{ ssrc: ++n, scalabilityMode: 'S1T3' }] } }), vp8({ rtpParameters: { encodings: [{ rid: 'solo' }] } }), vp8({ rtpParameters: { encodings: [{ rid: 'both', ssrc: ++n, rtx: { ssrc: ++n } }, { rid: 'both2', ssrc: ++n }] } }),
    vp8({ rtpParameters: { mid: 'M', encodings: undefined } }), vp8({ rtpParameters: { mid: 'M2', encodings: [] } }), vp8({ rtpParameters: { encodings: [{}] } }), vp8({ rtpParameters: { encodings: [{ ssrc: 0 }] } }),
    video(vp9, [{ ssrc: ++n, scalabilityMode: 'L3T3' }]), video(vp9, [{ ssrc: ++n, scalabilityMode: 'L3T3_KEY' }]), video(vp9, [{ ssrc: ++n, scalabilityMode: 'S3T3' }]), video(vp9, [{ ssrc: ++n }]), video(vp9, [{ ssrc: ++n, scalabilityMode: 'L2T2h' }]), video(vp9, [{ ssrc: ++n, scalabilityMode: 'L3T3_KEY_SHIFT' }]),
    video(vp9, [{ ssrc: ++n, scalabilityMode: 'chicken' }]), video(vp9, [{ ssrc: ++n, scalabilityMode: 'L0T3' }]), video(vp9, [{ ssrc: ++n, scalabilityMode: 'L12T9' }]), video(vp9, [{ ssrc: ++n, scalabilityMode: 'L1T1' }]), video(vp9, [{ ssrc: ++n, scalabilityMode: 'L3T1' }, { ssrc: ++n, scalabilityMode: 'L3T1' }]),
    video(vp9, [{ ssrc: ++n, scalabilityMode: 'L1T3' }, { ssrc: ++n, scalabilityMode: 'L1T3' }]), video(av1, [{ ssrc: ++n, scalabilityMode: 'L2T1' }]), video(av1, [{ ssrc: ++n }, { ssrc: ++n }]), video(h264, [{ ssrc: ++n, scalabilityMode: 'L1T2' }]), video(h264, [{ ssrc: ++n }, { ssrc: ++n }, { ssrc: ++n }, { ssrc: ++n }]),
    video({ ...h264, parameters: { 'packetization-mode': 1, 'profile-level-id': 'aabbcc' } }, [{ ssrc: ++n }]),
    // Differences that ought not to matter: case, codecs no encoding uses, and feedback unheard of.
    opus({ rtpParameters: { mid: 'A2', encodings: [{ ssrc: ++n }] } }, { mimeType: 'AUDIO/OPUS' }),
    { kind: 'audio', rtpParameters: { codecs: [{ mimeType: 'audio/multiopus', payloadType: 120, clockRate: 48000, channels: 6, parameters: { channel_mapping: '0,4,1,2,3,5', num_streams: 4, coupled_streams: 2 } }], encodings: [{ ssrc: ++n }] } },
    { kind: 'audio', rtpParameters: { codecs: [{ mimeType: 'audio/PCMU', payloadType: 0, clockRate: 8000 }], encodings: [{ ssrc: ++n }] } },
    { kind: 'audio', rtpParameters: { codecs: [{ mimeType: 'audio/PCMU', payloadType: 0, clockRate: 8000 }, { mimeType: 'audio/telephone-event', payloadType: 101, clockRate: 8000 }], encodings: [{ ssrc: ++n, codecPayloadType: 0 }] } },
    { kind: 'audio', rtpParameters: { codecs: [{ mimeType: 'audio/telephone-event', payloadType: 101, clockRate: 8000, channels: 1 }], encodings: [{ ssrc: ++n }] } },
    { kind: 'video', rtpParameters: { codecs: [vp8().rtpParameters.codecs[0], h264], encodings: [{ ssrc: ++n, codecPayloadType: 100 }, { ssrc: ++n, codecPayloadType: 112 }] } },
    { kind: 'video', rtpParameters: { codecs: [vp8().rtpParameters.codecs[0]], encodings: [{ ssrc: ++n, codecPayloadType: 99 }] } },
  ];
  // Each of these is wrong in its own way, some only next to another producer.
  const wrong = [
    { kind: 'chicken', rtpParameters: opus().rtpParameters }, { ...opus(), kind: 'video' }, opus({ appData: 'no' }), opus({ rtpParameters: { codecs: [] } }), opus({ rtpParameters: { mid: 'X1', encodings: [{ ssrc: 11111111 }] } }), opus({ rtpParameters: { mid: 'AUDIO', encodings: [{ ssrc: ++n }] } }),
    vp8({ rtpParameters: { encodings: [{ rid: 'solo' }] } }), vp8({ rtpParameters: { mid: 'M9', encodings: [{ rid: 'solo' }] } }), vp8({ rtpParameters: { encodings: [{ ssrc: ++n }, { ssrc: n }] } }), vp8({ rtpParameters: { encodings: [{ ssrc: ++n, rtx: { ssrc: n } }] } }), vp8({ rtpParameters: { encodings: [{ ssrc: ++n, rtx: { ssrc: 22222222 } }] } }),
    vp8({ rtpParameters: { mid: 'M10', encodings: [{ rid: 'z' }, { rid: 'z' }] } }), vp8({ rtpParameters: { encodings: [{ ssrc: ++n }, { rid: 'q' }] } }), video(vp9, [{ ssrc: ++n, codecPayloadType: 99 }]),
  ];
  for (const o of kinds) {
    const own = await router.createPlainTransport({ listenInfo: UDP, comedia: true });
    const p = await own.produce(o);
    if (p) { await p.dump(); await p.getStats(); }
    await own.dump();
    p?.close();
    await own.dump();
    own.close();
  }
  for (const o of [opus({ rtpParameters: { mid: 'AUDIO', encodings: [{ ssrc: 11111111 }] } }), vp8(), vp8({ rtpParameters: { encodings: [{ rid: 'solo' }] } })]) await t.produce(o);
  for (const o of wrong) { const p = await t.produce(o); if (p) { await p.dump(); p.close(); } }
  await t.dump();
  await router.dump();
};

S['producer ids and extensions'] = async x => {
  const router = await x.router();
  const a = await router.createPlainTransport({ listenInfo: UDP }), b = await router.createPlainTransport({ listenInfo: UDP });
  const p = await a.produce(opus({ id: 'mine' }));
  await a.produce(opus({ id: 'mine' }));
  await b.produce(opus({ id: 'mine' }));
  await b.dump();
  p.close();
  await b.produce(opus({ id: 'mine' }));
  const e = (uri, id, encrypt = false, parameters = {}) => ({ uri, id, encrypt, parameters });
  const uris = router.rtpCapabilities.headerExtensions.map(h => h.uri).filter((u, i, all) => all.indexOf(u) === i);
  await a.produce(vp8({ rtpParameters: { headerExtensions: uris.map((u, i) => e(u, 14 - i)) } }));
  await a.dump();
  await a.produce(vp8({ rtpParameters: { encodings: [{ ssrc: 5 }], headerExtensions: [e(uris[0], 200, true, { a: 1 }), e(uris[1], 255)] } }));
  await a.dump();
  for (const headerExtensions of [[e('urn:nope', 3)], [e(uris[0], 0)], [e(uris[0], 15)], [e(uris[0], 300)], [e(uris[0], 3), e(uris[1], 3)], [e(uris[0], 3), e(uris[0], 4)]]) {
    const q = await a.produce(vp8({ rtpParameters: { encodings: [{ ssrc: 6 }], headerExtensions } }));
    if (q) { await q.dump(); q.close(); }
    await a.dump();
  }
  for (const parameters of [{ list: [1, 2, 3], text: 'x', yes: true, no: false, none: null, half: 0.5, big: 2 ** 31, minus: -5, 'apt': 3 }]) {
    const q = await a.produce(vp8({ rtpParameters: { encodings: [{ ssrc: 7 }], codecs: [{ mimeType: 'video/VP8', payloadType: 96, clockRate: 90000, parameters }] } }));
    await q?.dump();
  }
};

S['producer methods'] = async x => {
  const router = await x.router();
  const t = await router.createPlainTransport({ listenInfo: UDP });
  const p = await t.produce(vp8());
  await p.pause();
  await p.dump();
  await p.pause();
  await p.resume();
  await p.resume();
  await p.enableTraceEvent(['rtp', 'pli']);
  await p.dump();
  await p.enableTraceEvent([]);
  await p.dump();
  await p.enableTraceEvent(['nope', 'fir', 'nack', 'keyframe', 'sr', 'rtp', 'pli']);
  await p.dump();
  await p.enableTraceEvent('rtp');
  await p.enableTraceEvent([1]);
  p.send(Buffer.alloc(10));
  p.close();
  p.close();
  await p.dump();
  await p.getStats();
  await p.pause();
  await p.resume();
  await p.enableTraceEvent();
  p.send(Buffer.alloc(10));
  x.look(p);
  const paused = await t.produce(vp8({ paused: true }));
  await paused.dump();
  await paused.resume();
};

S['consumers of every kind'] = async x => {
  const router = await x.router();
  const from = await router.createPlainTransport({ listenInfo: UDP }), t = await router.createPlainTransport({ listenInfo: UDP });
  const all = router.rtpCapabilities;
  const audio = await from.produce(opus()), video = await from.produce(vp8({ paused: true }));
  const simulcast = await from.produce(vp8({ rtpParameters: { mid: 'S', encodings: [{ ssrc: 31, scalabilityMode: 'L1T3', maxBitrate: 1 }, { ssrc: 32, scalabilityMode: 'L1T3' }, { ssrc: 33, scalabilityMode: 'L1T3' }] } }));
  const svc = await from.produce({ kind: 'video', rtpParameters: { mid: 'K', codecs: [{ mimeType: 'video/VP9', payloadType: 98, clockRate: 90000, rtcpFeedback: [{ type: 'nack' }] }], encodings: [{ ssrc: 41, scalabilityMode: 'L3T3_KEY' }] } });
  for (const p of [audio, video, simulcast, svc]) {
    for (const o of [
      {}, { paused: true, appData: { z: 1 } }, { enableRtx: false }, { enableRtx: true, mid: 'FOO' }, { ignoreDtx: true }, { pipe: true }, { pipe: true, enableRtx: true, paused: true }, { preferredLayers: { spatialLayer: 1, temporalLayer: 1 } }, { preferredLayers: { spatialLayer: 9, temporalLayer: 9 } },
      { preferredLayers: { spatialLayer: 0 } }, { preferredLayers: { spatialLayer: -1, temporalLayer: 1 } }, { preferredLayers: {} }, { mid: '' }, { mid: 5 }, { mid: 'a name of more than sixteen characters' }, { appData: 'no' }, { rtpCapabilities: { codecs: [] } }, { rtpCapabilities: {} }, { rtpCapabilities: plainCaps(router) },
    ]) {
      const c = await t.consume({ producerId: p.id, rtpCapabilities: all, ...o });
      if (!c) continue;
      await c.dump();
      await c.getStats();
    }
  }
  await t.consume({ producerId: 'nope', rtpCapabilities: all });
  await t.consume({ rtpCapabilities: all });
  await t.consume({ producerId: audio.id });
  await t.dump();
  await router.dump();
};

S['consumer methods'] = async x => {
  const router = await x.router();
  const t = await router.createPlainTransport({ listenInfo: UDP });
  const simple = await t.produce(vp8()), layered = await t.produce(vp8({ rtpParameters: { mid: 'S', encodings: [{ ssrc: 31, scalabilityMode: 'L1T3' }, { ssrc: 32, scalabilityMode: 'L1T3' }, { ssrc: 33, scalabilityMode: 'L1T3' }] } }));
  for (const p of [simple, layered]) for (const paused of [false, true]) {
    const c = await t.consume({ producerId: p.id, rtpCapabilities: router.rtpCapabilities, paused });
    for (const l of [{ spatialLayer: 1, temporalLayer: 1 }, { spatialLayer: 0 }, { spatialLayer: 7, temporalLayer: 9 }, { spatialLayer: 0, temporalLayer: 9 }, { spatialLayer: 2, temporalLayer: 0 }, {}, { spatialLayer: 'x' }, { spatialLayer: 1, temporalLayer: 'x' }, { spatialLayer: -1 }, undefined]) { await c.setPreferredLayers(l); x.look(c); }
    for (const n of [2, 255, 256, 0, -1, 1.5, 'x', undefined]) { await c.setPriority(n); x.look(c); }
    await c.unsetPriority();
    x.look(c);
    await c.requestKeyFrame();
    await c.pause();
    await c.pause();
    await c.dump();
    await c.requestKeyFrame();
    await c.resume();
    await c.resume();
    await c.enableTraceEvent(['rtp', 'nope', 'fir', 'pli', 'nack', 'keyframe']);
    await c.dump();
    await c.enableTraceEvent();
    await c.enableTraceEvent('x');
    c.close();
    await c.dump();
    await c.getStats();
    await c.pause();
    await c.setPreferredLayers({ spatialLayer: 0 });
    await c.setPriority(1);
    await c.requestKeyFrame();
    x.look(c);
  }
};

S['closing in every order'] = async x => {
  const router = await x.router();
  const build = async () => {
    const a = await router.createPlainTransport({ listenInfo: UDP, enableSctp: true }), b = await router.createPlainTransport({ listenInfo: UDP, enableSctp: true }), d = await router.createDirectTransport();
    const p = await a.produce(opus()), v = await a.produce(vp8());
    const c = await b.consume({ producerId: p.id, rtpCapabilities: router.rtpCapabilities }), c2 = await b.consume({ producerId: v.id, rtpCapabilities: router.rtpCapabilities }), c3 = await a.consume({ producerId: v.id, rtpCapabilities: router.rtpCapabilities });
    const q = await a.produceData({ sctpStreamParameters: { streamId: 1 } }), e = await b.consumeData({ dataProducerId: q.id }), e2 = await d.consumeData({ dataProducerId: q.id });
    const o = await router.createAudioLevelObserver(), o2 = await router.createActiveSpeakerObserver();
    await o.addProducer({ producerId: p.id });
    await o2.addProducer({ producerId: p.id });
    return { a, b, d, p, v, c, c2, c3, q, e, e2, o, o2 };
  };
  for (const order of ['p', 'a', 'b', 'c', 'q', 'e', 'o p', 'p o', 'a b', 'b a', 'c p a', 'v c2', 'd q', 'e2 e q a', 'c c2 c3 b a']) {
    x.note(`— closing ${order}`);
    const all = await build();
    for (const k of order.split(' ')) { all[k].close(); await x.sleep(20); }
    await router.dump();
    for (const k of ['a', 'b', 'd', 'o', 'o2']) all[k].close();
    await x.sleep(20);
    await router.dump();
  }
  // And without waiting for the answers.
  const all = await build();
  await Promise.all([all.p.pause(), all.c.dump(), all.p.close(), all.c.pause(), all.a.close(), all.c2.getStats(), all.q.dump()]);
  await x.sleep(50);
  const last = await build();
  const race = [last.b.consume({ producerId: last.p.id, rtpCapabilities: router.rtpCapabilities }), last.b.consumeData({ dataProducerId: last.q.id })];
  last.p.close();
  last.q.close();
  await Promise.all(race);
  await x.sleep(50);
  const more = last.a.produce(vp8({ rtpParameters: { encodings: [{ ssrc: 77 }] } }));
  router.close();
  await more;
  await x.sleep(100);
};

S['pausing in every order'] = async x => {
  const router = await x.router();
  const t = await router.createPlainTransport({ listenInfo: UDP });
  const p = await t.produce(vp8());
  const steps = { P: o => o.p.pause(), R: o => o.p.resume(), p: o => o.c.pause(), r: o => o.c.resume() };
  for (const start of [false, true]) for (const order of ['PprR', 'PpRr', 'pPrR', 'pPRr', 'PRpr', 'prPR']) {
    const c = await t.consume({ producerId: p.id, rtpCapabilities: router.rtpCapabilities, paused: start });
    for (const k of order) { await steps[k]({ p, c }); await x.sleep(5); x.look(c); }
    c.close();
  }
  await p.pause();
  const late = await t.consume({ producerId: p.id, rtpCapabilities: router.rtpCapabilities });
  await late.dump();
  await p.resume();
  await x.sleep(20);
  const all = [p.pause(), p.resume(), late.pause(), p.pause(), late.resume()];
  await Promise.all(all);
  await x.sleep(20);
  x.look(late);
};

S['pipe to router'] = async x => {
  const w = await x.worker();
  const a = await w.createRouter({ mediaCodecs: x.codecs }), b = await w.createRouter({ mediaCodecs: x.codecs }), far = await x.router();
  const t = await a.createPlainTransport({ listenInfo: UDP, enableSctp: true });
  const p = await t.produce(opus()), v = await t.produce(vp8({ paused: true, rtpParameters: { mid: 'S', encodings: [{ ssrc: 31, scalabilityMode: 'L1T3' }, { ssrc: 32, scalabilityMode: 'L1T3' }] } }));
  const q = await t.produceData({ sctpStreamParameters: { streamId: 3, maxRetransmits: 2, ordered: false }, label: 'l', protocol: 'p', paused: true });
  for (const o of [{}, { producerId: p.id }, { producerId: p.id, router: a }, { producerId: 'nope', router: b }, { producerId: p.id, dataProducerId: q.id, router: b }, { producerId: p.id, router: b, enableRtx: true, enableSrtp: true }]) await a.pipeToRouter(o);
  const r2 = await a.pipeToRouter({ producerId: v.id, router: far, listenInfo: UDP });
  // A router of the same worker already knows the id.
  await a.pipeToRouter({ dataProducerId: q.id, router: b });
  const r3 = await a.pipeToRouter({ dataProducerId: q.id, router: far, listenInfo: UDP });
  await a.pipeToRouter({ producerId: v.id, router: b, keepId: false });
  await a.pipeToRouter({ producerId: v.id, router: b, keepId: false });
  await a.pipeToRouter({ producerId: p.id, router: b });
  await x.sleep(200);
  for (const o of [r2.pipeConsumer, r2.pipeProducer, r3.pipeDataConsumer, r3.pipeDataProducer]) { await o.dump(); x.look(o); }
  await v.resume();
  await q.resume();
  await x.sleep(100);
  x.look(r2.pipeProducer);
  x.look(r3.pipeDataProducer);
  await b.dump();
  await far.dump();
  v.close();
  q.close();
  await x.sleep(100);
  await b.dump();
  await far.dump();
};

// ---- Observers.

const loud = (level, voice = true) => [[6, Buffer.from([(voice ? 0x80 : 0) | level])]];
const speech = (seq, ssrc, level, voice) => W.rtp({ pt: 100, seq, ts: seq * 960, ssrc, payload: Buffer.alloc(60, seq), exts: loud(level, voice) });
const speakers = async (x, router, n) => {
  const t = await router.createDirectTransport();
  const list = [];
  for (let i = 0; i < n; i++) {
    list.push(await t.produce({ kind: 'audio', rtpParameters: { codecs: [{ mimeType: 'audio/opus', payloadType: 100, clockRate: 48000, channels: 2 }], headerExtensions: [{ uri: 'urn:ietf:params:rtp-hdrext:ssrc-audio-level', id: 6 }], encodings: [{ ssrc: 100 + i }] } }));
  }
  const seqs = list.map(() => 1000);
  /** Everyone speaks for `ms` at the level of `levels`, or not at all. */
  const talk = async (ms, levels, voice) => {
    for (let at = 0; at < ms; at += 20) {
      for (const [i, l] of levels.entries()) if (l !== undefined) x.real(list[i]).send(speech(seqs[i]++, 100 + i, l, voice));
      await x.sleep(20);
    }
  };
  return { t, list, talk };
};

S['audio level observer'] = async x => {
  const router = await x.router();
  for (const o of [{ maxEntries: 0 }, { maxEntries: -1 }, { maxEntries: 'x' }, { threshold: 1 }, { threshold: -128 }, { interval: 'x' }, { interval: 0 }, { interval: 100000 }, { appData: 'no' }, { maxEntries: 3, threshold: -100, interval: 1000, appData: { q: 1 } }]) (await router.createAudioLevelObserver(o))?.close();
  const { list, talk } = await speakers(x, router, 3);
  const o = await router.createAudioLevelObserver({ maxEntries: 2, threshold: -70, interval: 600 });
  // Theirs calls an interval of fewer than ten packets silent, so there have to be many more.
  // Where a report falls among the packets is chance, so only the last of each stretch counts.
  x.skip = /emits (volumes|silence)/;
  let last = '', silences = 0;
  x.real(o).on('volumes', v => { last = v.map(({ producer, volume }) => `${x.nameOf(producer)} ${volume}`); });
  x.real(o).on('silence', () => { last = 'silence'; silences++; });
  const heard = async what => { await what; x.note('last report', last); x.note('silences', silences); last = ''; silences = 0; };
  await o.addProducer({ producerId: 'nope' });
  await o.addProducer({});
  for (const p of list) await o.addProducer({ producerId: p.id });
  await o.addProducer({ producerId: list[0].id });
  await router.dump();
  await heard(talk(1500, [30, 40, 50]));
  await heard(talk(1500, [30, 80, 90]));
  await heard(talk(1500, [127, 127, 127], false));
  await heard(x.sleep(1500));
  await o.pause();
  await heard(talk(1500, [30, 40, 50]));
  await o.resume();
  await heard(talk(1500, [30, 40, 50]));
  await o.pause();
  await heard(x.sleep(100));
  await o.resume();
  await list[0].pause();
  await heard(talk(1500, [30, 40, undefined]));
  await list[0].resume();
  await o.removeProducer({ producerId: list[0].id });
  await o.removeProducer({ producerId: list[0].id });
  await heard(talk(1500, [30, 40, undefined]));
  list[1].close();
  await heard(x.sleep(1500));
  const video = await (await router.createDirectTransport()).produce(vp8());
  await o.addProducer({ producerId: video.id });
  o.close();
  await o.addProducer({ producerId: list[2].id });
  await o.pause();
  x.look(o);
};

S['active speaker observer'] = async x => {
  const router = await x.router();
  for (const o of [{ interval: 'x' }, { interval: 0 }, { interval: 100000 }, { appData: 'no' }]) (await router.createActiveSpeakerObserver(o))?.close();
  const { list, talk } = await speakers(x, router, 3);
  const o = await router.createActiveSpeakerObserver({ interval: 100 });
  x.skip = /emits dominantspeaker/;
  let who = 'nobody new';
  x.real(o).on('dominantspeaker', ({ producer }) => { who = x.nameOf(producer); });
  /** Only `n` speaks, in syllables, over the hum of the other rooms. */
  const speak = async (ms, n, others = 100) => {
    let i = 0;
    for (let at = 0; at < ms; at += 200, i++) await talk(200, list.map((p, k) => p.closed ? undefined : k !== n ? Math.min(127, others + i % 3) : i % 5 === 4 ? 70 : 18 + i * 7 % 20));
    x.note(`after ${ms} ms of ${n}`, who);
    who = 'nobody new';
  };
  await o.addProducer({ producerId: list[0].id });
  await x.sleep(500);
  x.note('alone', who);
  await o.addProducer({ producerId: list[1].id });
  await o.addProducer({ producerId: list[2].id });
  await router.dump();
  await speak(3000, 1);
  await speak(3000, 0);
  await speak(200, 2);
  await speak(2000, 0);
  await speak(3000, 1, 127);
  await speak(2000, -1);
  list[1].close();
  await speak(3000, 2);
  await o.pause();
  await speak(1000, 0);
  await o.resume();
  await speak(3000, 0);
  await o.removeProducer({ producerId: list[0].id });
  await speak(1000, 0);
  o.close();
};

// ---- Media straight from and to the application.

S['audio both ways'] = async x => {
  x.reports = true;
  const router = await x.router();
  const t = await router.createDirectTransport();
  const p = await t.produce(opus({ rtpParameters: { headerExtensions: [{ uri: 'urn:ietf:params:rtp-hdrext:ssrc-audio-level', id: 9 }, { uri: 'urn:ietf:params:rtp-hdrext:sdes:mid', id: 3 }, { uri: 'http://www.webrtc.org/experiments/rtp-hdrext/abs-capture-time', id: 4 }, { uri: 'http://www.webrtc.org/experiments/rtp-hdrext/playout-delay', id: 5 }] } }));
  const c = await t.consume({ producerId: p.id, rtpCapabilities: router.rtpCapabilities });
  const other = await t.consume({ producerId: p.id, rtpCapabilities: router.rtpCapabilities, paused: true, ignoreDtx: true });
  const pipe = await t.consume({ producerId: p.id, rtpCapabilities: router.rtpCapabilities, pipe: true });
  const exts = [[9, Buffer.from([0x85])], [3, Buffer.from('AUDIO')], [4, Buffer.alloc(8, 3)], [5, Buffer.alloc(3, 4)], [7, Buffer.from([1])]];
  const s = real => x.real(p).send(real);
  for (let i = 0; i < 5; i++) s(pcap(111, 65533 + i, 1000 + 960 * i, 11111111, Buffer.alloc(20 + i, 0x78), { exts, marker: i === 0 }));
  await x.sleep(200);
  x.heard({ rtcp: false });
  await other.resume();
  // Lost, late, DTX, an unknown payload type, an unknown SSRC, two-byte extensions.
  for (const [seq, more, body] of [[6, {}], [9, {}], [8, {}, Buffer.from([0x78])], [10, {}, Buffer.alloc(3)], [14, { ssrc: 99 }], [15, { exts, two: true }], [16, { csrcs: 2 }], [17, { exts: [[9, Buffer.from([1])]], ssrc: 98 }]]) s(pcap(111, seq, 1000 + 960 * (seq + 2), 11111111, body ?? Buffer.alloc(30, seq), more));
  await x.sleep(200);
  x.heard({ rtcp: false });
  await p.pause();
  for (let i = 18; i < 22; i++) s(pcap(111, i, 1000 + 960 * i, 11111111));
  await x.sleep(50);
  await p.resume();
  for (let i = 22; i < 25; i++) s(pcap(111, i, 1000 + 960 * i, 11111111));
  await x.sleep(200);
  x.heard({ rtcp: false });
  await c.pause();
  for (let i = 25; i < 28; i++) s(pcap(111, i, 1000 + 960 * i, 11111111));
  await x.sleep(50);
  await c.resume();
  for (let i = 28; i < 31; i++) s(pcap(111, i, 1000 + 960 * i, 11111111));
  await x.sleep(200);
  x.heard({ rtcp: false });
  // Another SSRC under the same name.
  for (let i = 0; i < 3; i++) s(pcap(111, 100 + i, 9_000 + 960 * i, 22, undefined, { exts: [[3, Buffer.from('AUDIO')]] }));
  await x.sleep(200);
  x.heard({ rtcp: false });
  await x.sleep(2500);
  for (const o of [p, c, other, pipe]) { await o.getStats(); await o.dump(); x.look(o); }
  await t.getStats();
  s(Buffer.alloc(5));
  s(Buffer.alloc(0));
  s(Buffer.alloc(3000, 0x80));
  await x.sleep(500);
  x.heard();
  await p.getStats();
  await c.getStats();
  await t.getStats();
};

S['odd audio packets'] = async x => {
  const router = await x.router();
  const t = await router.createDirectTransport();
  // Twice, padded, only padding, empty, a leap ahead, an unknown payload type.
  for (const odd of [[[5, {}], [5, {}]], [[6, { pad: 20 }]], [[6, { pad: 8 }, Buffer.alloc(0)]], [[6, {}, Buffer.alloc(0)]], [[30000, {}], [30001, {}], [30002, {}]], [[7, { pt: 5 }]]]) {
    const p = await t.produce(opus({ rtpParameters: { mid: undefined, encodings: [{ ssrc: 5 }] } }));
    const c = await t.consume({ producerId: p.id, rtpCapabilities: router.rtpCapabilities });
    for (const [seq, more, body] of [[4, {}], [5, {}], ...odd, [odd[0][0] + 5, {}]]) x.real(p).send(pcap(111, seq, 960 * seq, 5, body, more));
    await x.sleep(50);
    x.heard();
    await p.getStats();
    await c.getStats();
    p.close();
  }
};

S['codecs of telephones'] = async x => {
  const router = await x.router();
  const t = await router.createDirectTransport();
  const p = await t.produce({ kind: 'audio', rtpParameters: { codecs: [{ mimeType: 'audio/PCMU', payloadType: 0, clockRate: 8000 }], encodings: [{ ssrc: 9 }] } });
  // Digits come between the speech, as RFC 4733 has it.
  const e = await t.produce({ kind: 'audio', rtpParameters: { codecs: [{ mimeType: 'audio/PCMU', payloadType: 0, clockRate: 8000 }, { mimeType: 'audio/telephone-event', payloadType: 101, clockRate: 8000 }], encodings: [{ ssrc: 10 }] } });
  const m = await t.produce({ kind: 'audio', rtpParameters: { codecs: [{ mimeType: 'audio/multiopus', payloadType: 120, clockRate: 48000, channels: 6, parameters: { channel_mapping: '0,4,1,2,3,5', num_streams: 4, coupled_streams: 2 } }], encodings: [{ ssrc: 12 }] } });
  const list = [p, e, m];
  const c = [];
  for (const o of list) c.push(o && await t.consume({ producerId: o.id, rtpCapabilities: router.rtpCapabilities }));
  for (let i = 0; i < 40; i++) {
    if (p) x.real(p).send(pcap(0, 7 + i, 160 * i, 9));
    if (e) x.real(e).send(i % 3 !== 2 ? pcap(0, 7 + i, 160 * i, 10) : pcap(101, 7 + i, 160 * i, 10, Buffer.alloc(4, i)));
    if (m) x.real(m).send(pcap(120, 7 + i, 960 * i, 12));
    await x.sleep(20);
  }
  x.heard();
  for (const o of [...list, ...c]) if (o) { await o.getStats(); await o.dump(); }
};

S['video straight through'] = async x => {
  const router = await x.router();
  const s = await x.source(router, 'vp8', 'simple', 'ssrc', { direct: true });
  const t = await router.createDirectTransport();
  const c = await t.consume({ producerId: s.producer.id, rtpCapabilities: router.rtpCapabilities });
  const p = await t.consume({ producerId: s.producer.id, rtpCapabilities: router.rtpCapabilities, pipe: true });
  await s.play(15);
  x.heard();
  await s.play(15, { key: true });
  x.heard();
  for (const o of [s.producer, c, p]) { await o.getStats(); await o.dump(); x.look(o); }
  // What a receiver may ask for.
  const ssrc = c.rtpParameters.encodings[0].ssrc;
  t.sendRtcp(W.RTCP.pli(ssrc));
  await x.sleep(50);
  t.sendRtcp(W.RTCP.fir(ssrc, 1));
  await x.sleep(50);
  t.sendRtcp(W.RTCP.nack(ssrc, [[1, 0]]));
  await x.sleep(1000);
  await c.getStats();
  await s.producer.getStats();
  x.heard();
};

// ---- Media over sockets.

S['video over plain transports'] = async x => {
  const router = await x.router();
  const s = await x.source(router, 'vp8');
  const sink = await x.sink(router, 'sink'), late = await x.sink(router, 'late');
  const c = await sink.consume({ producerId: s.producer.id, rtpCapabilities: plainCaps(router) });
  const noRtx = await sink.consume({ producerId: s.producer.id, rtpCapabilities: plainCaps(router), enableRtx: false });
  await s.play(10, { key: true });
  x.heard();
  const l = await late.consume({ producerId: s.producer.id, rtpCapabilities: plainCaps(router) });
  await s.play(10);
  await s.play(20, { key: true });
  x.heard();
  await s.producer.getStats();
  await c.getStats();
  await noRtx.getStats();
  await sink.getStats();
  await s.transport.getStats();
  await s.producer.pause();
  await s.play(5);
  await s.producer.resume();
  await s.play(5);
  await s.play(5, { key: true });
  x.heard();
  await l.pause();
  await s.play(5);
  await l.resume();
  await s.play(5);
  await s.play(5, { key: true });
  x.heard();
  await s.play(100);
  x.heard();
  await s.producer.getStats();
  await c.getStats();
  await l.dump();
};

S['late consumers start at once'] = async x => {
  // Many decoders cannot start before a key frame, but audio and unknown codecs can.
  const router = await x.router();
  for (const codec of ['opus', 'vp8', 'vp9', 'av1', 'h264']) {
    const s = await x.source(router, codec);
    await s.play(5, { key: true });
    const sink = await x.sink(router, `sink ${codec}`);
    const c = await sink.consume({ producerId: s.producer.id, rtpCapabilities: plainCaps(router) });
    await s.play(5);
    x.heard();
    await s.play(5, { key: true });
    x.heard();
    x.look(c);
    s.transport.close();
    sink.close();
  }
};

S['losses and repairs'] = async x => {
  const router = await x.router();
  const s = await x.source(router, 'h264');
  const sink = await x.sink(router, 'sink');
  const c = await sink.consume({ producerId: s.producer.id, rtpCapabilities: plainCaps(router) });
  const bare = await sink.consume({ producerId: s.producer.id, rtpCapabilities: plainCaps(router), enableRtx: false });
  await s.producer.enableTraceEvent(['nack', 'pli']);
  await c.enableTraceEvent(['nack', 'pli', 'fir']);
  await s.play(10, { key: true });
  let first;
  const held = [];
  const { ssrc } = c.rtpParameters.encodings[0];
  // Two packets lost on the way in; one is sent again as RTX, late, and the other never.
  let n = 0;
  await s.play(20, { edit: b => { if (n++ === 6 || n === 13) { held.push(b); return undefined; } return b; } });
  const f = s.f, st = f.streams[0];
  const again = b => W.rtp({ pt: f.pt + 1, seq: ++st.rtxSeq, ts: b.readUInt32BE(4), ssrc: st.rtx, payload: Buffer.concat([b.subarray(2, 4), b.subarray(b.length - 20)]) });
  s.send(again(held[0]));
  await x.sleep(1500);
  x.heard();
  await s.producer.getStats();
  // Its own loss on the way out.
  for (const k of x.sinks.values()) first ??= k.firsts.get(ssrc);
  sink.peer.send(W.RTCP.nack(ssrc, [[first + 3, 0b101]]));
  sink.peer.send(W.RTCP.nack(bare.rtpParameters.encodings[0].ssrc, [[(x.sinks.get('sink').firsts.get(bare.rtpParameters.encodings[0].ssrc) + 3) & 0xffff, 0]]));
  await x.sleep(100);
  sink.peer.send(W.RTCP.nack(ssrc, [[first + 3, 0]]));
  sink.peer.send(W.RTCP.nack(ssrc, [[first + 5000, 0]]));
  sink.peer.send(W.RTCP.pli(ssrc));
  sink.peer.send(W.RTCP.fir(ssrc, 1));
  await s.play(30);
  x.heard();
  await c.getStats();
  await bare.getStats();
  await s.producer.getStats();
  await sink.getStats();
  await s.transport.getStats();
  await s.play(60);
  x.heard();
  await s.producer.getStats();
};

S['scores of a lossy sender'] = async x => {
  const router = await x.router();
  const s = await x.source(router, 'vp8');
  const sink = await x.sink(router, 'sink');
  const c = await sink.consume({ producerId: s.producer.id, rtpCapabilities: plainCaps(router) });
  await s.play(100, { key: true, every: 20 });
  for (const share of [5, 2]) {
    let n = 0;
    await s.play(150, { edit: b => (++n % share ? b : undefined) });
    x.look(s.producer);
    x.look(c);
  }
  await s.play(300);
  x.look(s.producer);
  await x.sleep(4000);
  x.look(s.producer);
  x.look(c);
  await s.producer.getStats();
  await s.play(100, { key: true });
  x.look(s.producer);
  s.send(W.RTCP.bye(s.f.streams[0].ssrc));
  await x.sleep(100);
  x.look(s.producer);
  await s.producer.dump();
  await s.play(20);
  x.look(s.producer);
};

S['reports from a receiver'] = async x => {
  x.reports = true;
  const router = await x.router();
  const s = await x.source(router, 'vp8');
  const sink = await x.sink(router, 'sink');
  const c = await sink.consume({ producerId: s.producer.id, rtpCapabilities: plainCaps(router) });
  const { ssrc } = c.rtpParameters.encodings[0];
  const report = (fraction, lost, highest, jitter) => {
    const b = Buffer.alloc(24);
    b.writeUInt32BE(ssrc);
    b.writeUInt32BE((fraction << 24 | lost & 0xffffff) >>> 0, 4);
    b.writeUInt32BE(highest, 8);
    b.writeUInt32BE(jitter, 12);
    sink.peer.send(W.rtcp(201, 1, Buffer.concat([W.u32(1), b])));
  };
  await s.play(50, { key: true });
  const first = x.sinks.get('sink').firsts.get(ssrc) ?? x.sinks.get('sink').rtp[0].readUInt16BE(2);
  report(0, 0, first + 40, 100);
  await x.sleep(50);
  await c.getStats();
  let lost = 0, top = first + 40;
  for (const f of [64, 128, 200, 0, 0, 0, 0, 0, 0]) {
    await s.play(30);
    const last = x.sinks.get('sink').rtp.at(-1).readUInt16BE(2);
    lost += Math.round(f / 256 * ((last - top) & 0xffff));
    top = last;
    report(f, lost, last, 200);
    await x.sleep(50);
    x.look(c);
  }
  await c.getStats();
  report(0, -5, first, 0);
  await x.sleep(50);
  await c.getStats();
};

S['key frame requests'] = async x => {
  const router = await x.router();
  for (const keyFrameRequestDelay of [undefined, 1000]) {
    const s = await x.source(router, 'vp8', 'simple', 'ssrc', { change: o => ({ ...o, keyFrameRequestDelay }) });
    await s.producer.enableTraceEvent(['pli', 'fir']);
    await s.play(5, { key: true });
    const sink = await x.sink(router, 'sink');
    const c = await sink.consume({ producerId: s.producer.id, rtpCapabilities: plainCaps(router), paused: true });
    await s.play(5);
    await c.resume();
    await s.play(5);
    for (let i = 0; i < 5; i++) { await c.requestKeyFrame(); await s.play(2); }
    await s.play(5, { key: true });
    x.heard();
    await s.play(100);
    x.heard();
    for (let i = 0; i < 3; i++) { await c.requestKeyFrame(); await s.play(5, { key: true }); }
    await s.play(50);
    x.heard();
    await s.producer.getStats();
    s.transport.close();
    sink.close();
  }
  // A sender that knows only FIR, and one that knows neither.
  for (const keep of ['fir', 'none']) {
    const s = await x.source(router, 'vp8', 'simple', 'ssrc', { change: o => { o.rtpParameters.codecs[0].rtcpFeedback = o.rtpParameters.codecs[0].rtcpFeedback.filter(f => f.parameter === keep); return o; } });
    await s.producer.enableTraceEvent(['pli', 'fir']);
    await s.play(5, { key: true });
    const sink = await x.sink(router, 'sink');
    await sink.consume({ producerId: s.producer.id, rtpCapabilities: plainCaps(router) });
    await s.play(20);
    x.heard();
    await s.producer.getStats();
    s.transport.close();
    sink.close();
  }
};

const layered = async (x, codec, mode, by = 'ssrc', feedOptions = {}) => {
  const router = await x.router();
  const s = await x.source(router, codec, mode, by, feedOptions);
  const sink = await x.sink(router, 'sink');
  return { router, s, sink };
};

for (const [codec, by] of [['vp8', 'ssrc'], ['h264', 'rid'], ['av1', 'mid'], ['vp9', 'ssrc']]) S[`simulcast ${codec}`] = async x => {
  const { router, s, sink } = await layered(x, codec, 'simulcast', by === 'mid' ? 'ssrc' : by);
  if (!s.producer) return;
  const c = await sink.consume({ producerId: s.producer.id, rtpCapabilities: plainCaps(router), preferredLayers: { spatialLayer: 0, temporalLayer: 2 } });
  // 3.34 throws AV1 away until a structure has told its layers, and then counts it as lost.
  await s.play(3, { key: codec === 'av1' });
  await s.play(20, { key: true });
  x.look(c);
  await c.dump();
  await c.getStats();
  await s.producer.getStats();
  await s.producer.dump();
  x.heard();
  await c.setPreferredLayers({ spatialLayer: 2, temporalLayer: 2 });
  await s.play(10);
  await s.play(20, { key: true });
  x.look(c);
  x.heard();
  await c.setPreferredLayers({ spatialLayer: 2, temporalLayer: 0 });
  await s.play(20);
  x.look(c);
  x.heard();
  await c.setPreferredLayers({ spatialLayer: 1, temporalLayer: 1 });
  await s.play(5);
  await s.play(20, { key: true });
  x.look(c);
  await c.dump();
  x.heard();
  await c.pause();
  await s.play(5);
  x.look(c);
  await c.resume();
  await s.play(5);
  await s.play(10, { key: true });
  x.look(c);
  x.heard();
  await s.producer.pause();
  await s.play(5);
  await s.producer.resume();
  await s.play(5);
  await s.play(10, { key: true });
  x.look(c);
  x.heard();
};

S['simulcast layers come and go'] = async x => {
  const { router, s, sink } = await layered(x, 'vp8', 'simulcast');
  s.answers = true;
  const c = await sink.consume({ producerId: s.producer.id, rtpCapabilities: plainCaps(router) });
  // Only the lowest layer at first.
  await s.play(40, { key: true, only: [0] });
  x.look(c);
  x.look(s.producer);
  await s.play(40, { key: true, only: [0, 1] });
  x.look(c);
  await s.play(40, { key: true });
  x.look(c);
  await c.dump();
  // The highest stops.
  await s.play(200, { only: [0, 1] });
  await s.play(40, { key: true, only: [0, 1] });
  x.look(c);
  x.look(s.producer);
  await s.play(40, { key: true });
  await s.play(100);
  x.look(c);
  x.look(s.producer);
  x.heard({ rtcp: false });
  await c.getStats();
  await s.producer.getStats();
  // All stop, and start again.
  await x.sleep(4000);
  x.look(c);
  x.look(s.producer);
  await s.play(20, { key: true });
  x.look(c);
  x.look(s.producer);
};

for (const codec of ['vp9', 'av1']) S[`svc ${codec}`] = async x => {
  const { router, s, sink } = await layered(x, codec, 'svc');
  const c = await sink.consume({ producerId: s.producer.id, rtpCapabilities: plainCaps(router), preferredLayers: { spatialLayer: 0, temporalLayer: 2 } });
  await s.play(3, { key: codec === 'av1' });
  // On a transport without bandwidth estimation theirs sends no SVC until it is told what is preferred.
  await c.setPreferredLayers({ spatialLayer: 1, temporalLayer: 1 });
  await s.play(1);
  await c.setPreferredLayers({ spatialLayer: 0, temporalLayer: 2 });
  await s.play(1);
  x.deaf();
  await s.play(20, { key: true });
  x.look(c);
  await c.dump();
  await c.getStats();
  await s.producer.getStats();
  await s.producer.dump();
  x.heard();
  await c.setPreferredLayers({ spatialLayer: 2, temporalLayer: 2 });
  await s.play(10);
  await s.play(20, { key: true });
  x.look(c);
  x.heard();
  await c.setPreferredLayers({ spatialLayer: 2, temporalLayer: 0 });
  await s.play(20);
  x.look(c);
  x.heard();
  await c.setPreferredLayers({ spatialLayer: 1, temporalLayer: 1 });
  await s.play(20);
  x.look(c);
  await c.dump();
  x.heard();
  await c.pause();
  await s.play(5);
  x.look(c);
  await c.resume();
  await s.play(5);
  await s.play(10, { key: true });
  x.look(c);
  x.heard();
};

S['k-svc'] = async x => {
  const { router, s, sink } = await layered(x, 'vp9', 'svc', 'ssrc', { change: o => { o.rtpParameters.encodings[0].scalabilityMode = 'L3T3_KEY'; return o; } });
  // Layers only build on each other in key pictures.
  s.f.apart = true;
  const c = await sink.consume({ producerId: s.producer.id, rtpCapabilities: plainCaps(router) });
  await s.play(3);
  await c.setPreferredLayers({ spatialLayer: 1, temporalLayer: 1 });
  await s.play(1);
  await c.setPreferredLayers({ spatialLayer: 2, temporalLayer: 2 });
  await s.play(1);
  x.deaf();
  await s.play(20, { key: true });
  x.look(c);
  await c.dump();
  x.heard();
  await c.setPreferredLayers({ spatialLayer: 0, temporalLayer: 2 });
  await s.play(10);
  await s.play(20, { key: true });
  x.look(c);
  x.heard();
};

S['one stream with temporal layers'] = async x => {
  for (const [codec, mode] of [['vp8', 'L1T3'], ['h264', 'L1T3'], ['vp9', 'L1T3'], ['av1', 'L1T3']]) {
    const { router, s, sink } = await layered(x, codec, 'svc', 'ssrc', { change: o => { o.rtpParameters.encodings[0].scalabilityMode = mode; return o; } });
    s.f.spatial = 1;
    const c = await sink.consume({ producerId: s.producer.id, rtpCapabilities: plainCaps(router), preferredLayers: { spatialLayer: 0, temporalLayer: 1 } });
    x.look(c);
    await s.play(1, { key: codec === 'av1' });
    await c.setPreferredLayers({ spatialLayer: 0, temporalLayer: 0 });
    await s.play(1);
    await c.setPreferredLayers({ spatialLayer: 0, temporalLayer: 1 });
    await s.play(20, { key: true });
    x.look(c);
    await c.dump();
    await c.getStats();
    await s.producer.getStats();
    x.heard();
    await c.setPreferredLayers({ spatialLayer: 0, temporalLayer: 2 });
    await s.play(20);
    x.look(c);
    x.heard();
    s.transport.close();
    sink.close();
  }
};

S['consumers of a silent or paused producer'] = async x => {
  const { router, s, sink } = await layered(x, 'vp8', 'simulcast');
  s.answers = true;
  await s.producer.pause();
  const a = await sink.consume({ producerId: s.producer.id, rtpCapabilities: plainCaps(router) });
  await a.getStats();
  await s.play(10, { key: true });
  await a.getStats();
  await s.producer.getStats();
  await s.producer.dump();
  await s.producer.resume();
  await x.sleep(3500);
  await a.requestKeyFrame();
  await s.play(10, { key: true });
  await x.sleep(1000);
  await s.play(30, { key: true });
  await a.getStats();
  x.heard();
  const audio = await x.source(router, 'opus');
  await audio.producer.pause();
  const b = await sink.consume({ producerId: audio.producer.id, rtpCapabilities: plainCaps(router) });
  await audio.play(20);
  x.look(audio.producer);
  await audio.producer.resume();
  await audio.play(20);
  x.look(audio.producer);
  x.look(b);
  x.heard();
};

S['pipe consumers'] = async x => {
  const router = await x.router();
  const far = await x.router();
  for (const enableRtx of [false, true]) {
    const s = await x.source(router, 'vp8', 'simulcast');
    const a = await router.createPipeTransport({ listenInfo: UDP, enableRtx }), b = await far.createPipeTransport({ listenInfo: UDP, enableRtx });
    const tap = await x.socket('tap');
    await a.connect({ ip: '127.0.0.1', port: tap.port });
    const c = await a.consume({ producerId: s.producer.id });
    await s.play(3);
    await s.play(15, { key: true });
    x.look(c);
    x.heard();
    await c.getStats();
    await c.dump();
    await a.getStats();
    const [first, second] = c.rtpParameters.encodings;
    tap.send(W.RTCP.pli(second.ssrc), a.tuple.localPort, '127.0.0.1');
    tap.send(W.RTCP.nack(first.ssrc, [[(x.sinks.get('tap').firsts.get(first.ssrc) + 4) & 0xffff, 0]]), a.tuple.localPort, '127.0.0.1');
    // Media goes on, since a bitrate soon after it stops says more about the machine than about the worker.
    await s.play(6);
    await c.getStats();
    x.heard();
    await c.setPreferredLayers({ spatialLayer: 1 });
    await c.pause();
    await s.play(5);
    await c.resume();
    await s.play(5);
    await s.play(5, { key: true });
    x.heard();
    await b.produce({ id: c.id, kind: 'video', rtpParameters: c.rtpParameters });
    s.transport.close();
    await x.sleep(50);
  }
};

S['media through two routers'] = async x => {
  // Of one worker, so that it is certain which of the two transports is made first.
  const w = await x.worker();
  const router = await w.createRouter({ mediaCodecs: x.codecs }), far = await w.createRouter({ mediaCodecs: x.codecs });
  const s = await x.source(router, 'vp8', 'simulcast'), audio = await x.source(router, 'opus');
  const v = await router.pipeToRouter({ producerId: s.producer.id, router: far, keepId: false, listenInfo: UDP, enableRtx: true, enableSrtp: true });
  const a = await router.pipeToRouter({ producerId: audio.producer.id, router: far, keepId: false, listenInfo: UDP });
  s.answers = true;
  const sink = await x.sink(far, 'sink');
  const c = await sink.consume({ producerId: v.pipeProducer.id, rtpCapabilities: plainCaps(far) });
  const d = await sink.consume({ producerId: a.pipeProducer.id, rtpCapabilities: plainCaps(far) });
  await Promise.all([s.play(200, { key: true }), audio.play(200)]);
  x.look(c);
  x.look(d);
  x.look(v.pipeProducer);
  await v.pipeProducer.getStats();
  await v.pipeConsumer.getStats();
  await c.getStats();
  x.heard();
};

S['ssrc of a producer changes'] = async x => {
  for (const by of ['mid', 'rid']) {
    const router = await x.router();
    const s = await x.source(router, 'vp8', by === 'rid' ? 'simulcast' : 'simple', by, by === 'mid' ? { change: o => { o.rtpParameters.encodings = [{}]; return o; } } : {});
    const sink = await x.sink(router, 'sink');
    const c = await sink.consume({ producerId: s.producer.id, rtpCapabilities: plainCaps(router), preferredLayers: { spatialLayer: 0, temporalLayer: 2 } });
    await s.play(10, { key: true });
    x.heard();
    await s.producer.dump();
    await s.transport.dump();
    for (const st of s.f.streams) { st.ssrc += 1000; st.seq = 5; st.ts = 77; }
    await s.play(10, { key: true });
    x.look(s.producer);
    x.look(c);
    x.heard();
    await s.producer.getStats();
    await s.producer.dump();
    await s.transport.dump();
  }
};

S['names of streams'] = async x => {
  // Producers known by RID or MID with RTX, and SSRCs given but never used.
  const router = await x.router();
  const s = await x.source(router, 'vp8', 'simulcast', 'rid');
  const sink = await x.sink(router, 'sink');
  const c = await sink.consume({ producerId: s.producer.id, rtpCapabilities: plainCaps(router), preferredLayers: { spatialLayer: 0 } });
  await s.play(5, { key: true });
  await s.producer.dump();
  x.look(s.producer);
  const st = s.f.streams[0];
  const lost = [];
  await s.play(5, { edit: (b, i, j) => { if (j === 0 && i === 2) { lost.push(b); return undefined; } return b; } });
  for (const b of lost) s.send(W.rtp({ pt: s.f.pt + 1, seq: ++st.rtxSeq, ts: b.readUInt32BE(4), ssrc: 4444, exts: [[1, Buffer.from(s.f.mid)], [3, Buffer.from(st.rid)]], payload: Buffer.concat([b.subarray(2, 4), b.subarray(12 + (b[0] & 16 ? 4 + 4 * b.readUInt16BE(14) : 0))]) }));
  await x.sleep(1200);
  await s.producer.getStats();
  await s.producer.dump();
  await s.transport.dump();
  x.heard();
  const stranger = await x.source(router, 'vp8', 'simple', 'ssrc', { transport: s.transport });
  stranger.f.streams[0].ssrc++;
  await stranger.play(5, { key: true });
  x.look(stranger.producer);
  await stranger.producer.getStats();
  await s.transport.getStats();
};

S['orientation'] = async x => {
  const router = await x.router();
  const s = await x.source(router, 'vp8');
  let n = 0;
  const turn = [0, 0, 1, 9, 9, 12, 0, 3];
  await s.play(1, { key: true, edit: () => undefined });
  for (const v of turn) { const p = s.f.streams[0].last; s.send(W.rtp({ ...p, seq: s.f.streams[0].seq + ++n, exts: [[9, Buffer.from([v])]] })); await x.sleep(60); }
  await x.sleep(50);
};

S['trace events'] = async x => {
  const router = await x.router();
  const s = await x.source(router, 'vp8', 'simple', 'mid');
  const sink = await x.sink(router, 'sink');
  const c = await sink.consume({ producerId: s.producer.id, rtpCapabilities: plainCaps(router) });
  for (const types of [['rtp'], ['keyframe'], ['rtp', 'keyframe']]) {
    await s.producer.enableTraceEvent(types);
    await c.enableTraceEvent(types);
    await s.play(3, { key: true });
    x.deaf();
  }
  await s.producer.enableTraceEvent(['sr', 'pli', 'fir', 'nack']);
  await c.enableTraceEvent(['pli', 'fir', 'nack']);
  s.send(W.RTCP.sr(new W.Random(1), s.f.streams[0].ssrc));
  const { ssrc } = c.rtpParameters.encodings[0];
  sink.peer.send(W.RTCP.pli(ssrc));
  sink.peer.send(W.RTCP.fir(ssrc, 1));
  sink.peer.send(W.RTCP.nack(ssrc, [[1, 0]]));
  await x.sleep(800);
};

S['reports to a sender and a receiver'] = async x => {
  x.reports = true;
  const router = await x.router();
  const s = await x.source(router, 'vp8'), a = await x.source(router, 'opus');
  const sink = await x.sink(router, 'sink');
  await sink.consume({ producerId: s.producer.id, rtpCapabilities: plainCaps(router) });
  await sink.consume({ producerId: a.producer.id, rtpCapabilities: plainCaps(router) });
  const sr = f => f.send(Buffer.concat([W.RTCP.sr(new W.Random(1), f.f.streams[0].ssrc), W.RTCP.sdes(f.f.streams[0].ssrc)]));
  for (let i = 0; i < 6; i++) { sr(s); sr(a); await Promise.all([s.play(50, { key: i === 0 }), a.play(50)]); }
  x.heard();
  s.send(W.RTCP.xr(new W.Random(2), 0));
  sink.peer.send(W.RTCP.xr(new W.Random(2), 0));
  await Promise.all([s.play(60), a.play(60)]);
  x.heard();
  await s.producer.getStats();
};

S['srtp suites'] = async x => {
  const router = await x.router();
  const direct = await router.createDirectTransport();
  for (const [a, b] of [['AEAD_AES_256_GCM', 'AEAD_AES_256_GCM'], ['AEAD_AES_128_GCM', 'AES_CM_128_HMAC_SHA1_80'], ['AES_CM_128_HMAC_SHA1_80', 'AES_CM_128_HMAC_SHA1_32']]) {
    // The worker talks to itself, over loopback.
    const from = await router.createPlainTransport({ listenInfo: UDP, enableBwe: false, enableSrtp: true, srtpCryptoSuite: a }), to = await router.createPlainTransport({ listenInfo: UDP, enableSrtp: true, srtpCryptoSuite: b });
    await to.connect({ ip: '127.0.0.1', port: from.tuple.localPort, srtpParameters: from.srtpParameters });
    await from.connect({ ip: '127.0.0.1', port: to.tuple.localPort, srtpParameters: to.srtpParameters });
    x.look(from);
    x.look(to);
    const p = await direct.produce(opus({ rtpParameters: { mid: undefined, encodings: [{ ssrc: 500 + direct.id.length + a.length * 10 + b.length }] } }));
    const c = await from.consume({ producerId: p.id, rtpCapabilities: router.rtpCapabilities });
    const q = await to.produce({ kind: 'audio', rtpParameters: c.rtpParameters });
    const d = await direct.consume({ producerId: q.id, rtpCapabilities: router.rtpCapabilities });
    for (let i = 0; i < 20; i++) { x.real(p).send(pcap(111, 7 + i, i * 960, p.rtpParameters.encodings[0].ssrc)); await x.sleep(10); }
    await x.sleep(2500);
    x.heard({ rtcp: false });
    x.look(d);
    await q.getStats();
    await from.getStats();
    await to.getStats();
  }
};

S['bandwidth estimation'] = async x => {
  x.stamps = true;
  const router = await x.router();
  const s = await x.source(router, 'vp8', 'simulcast', 'ssrc', { noTwcc: false });
  s.answers = true;
  const t = await router.createPlainTransport({ listenInfo: UDP, initialAvailableOutgoingBitrate: 3_000_000 });
  const peer = await x.socket('sink');
  await t.connect({ ip: '127.0.0.1', port: peer.port });
  await t.enableTraceEvent(['bwe']);
  const c = await t.consume({ producerId: s.producer.id, rtpCapabilities: router.rtpCapabilities });
  x.look(c);
  await c.dump();
  await t.getStats();
  await s.play(100, { key: true });
  x.look(c);
  x.note('extensions a consumer gets', [...new Set((x.sinks.get('sink')?.rtp ?? []).map(b => (b[0] & 16 ? 'some' : 'none')))]);
  const st = (await t.getStats())?.[0];
  x.note('has an estimate', { out: typeof st?.availableOutgoingBitrate, in: typeof st?.availableIncomingBitrate });
  const f = (await s.transport.getStats())?.[0];
  x.note('the sender has an estimate', { out: typeof f?.availableOutgoingBitrate, in: typeof f?.availableIncomingBitrate });
  peer.send(W.RTCP.remb(100_000, [c.rtpParameters.encodings[0].ssrc]), t.tuple.localPort, '127.0.0.1');
  await s.play(50);
  await t.setMaxOutgoingBitrate(200_000);
  await t.setMaxIncomingBitrate(200_000);
  await s.transport.setMaxIncomingBitrate(200_000);
  await s.play(100, { key: true });
  await t.getStats();
  await s.transport.getStats();
};

// ---- Data channels.

/** Two transports of one kind that are each other's peer. */
const sctpPair = async (x, router, o = {}, kind = 'createPlainTransport', other = router) => {
  const a = await router[kind]({ listenInfo: UDP, enableSctp: true, ...o }), b = await other[kind]({ listenInfo: UDP, enableSctp: true, ...o });
  await a.connect({ ip: '127.0.0.1', port: b.tuple.localPort });
  await b.connect({ ip: '127.0.0.1', port: a.tuple.localPort });
  await x.until(() => a.sctpState === 'connected' && b.sctpState === 'connected');
  x.look(a);
  x.look(b);
  return [a, b];
};

S['data over sctp'] = async x => {
  const router = await x.router();
  const [a, b] = await sctpPair(x, router, { maxSendMessageSize: 5000, maxReceiveMessageSize: 4000 });
  const direct = await router.createDirectTransport();
  for (const o of [{}, { ordered: false }, { ordered: false, maxPacketLifeTime: 3000 }, { maxRetransmits: 1 }, { ordered: true, maxRetransmits: 1 }, { maxRetransmits: 1, maxPacketLifeTime: 1 }]) {
    const p = await direct.produceData({ label: 'foo', protocol: 'bar', appData: { v: 1 } });
    const c = await a.consumeData({ dataProducerId: p.id, ...o });
    if (!c) continue;
    const q = await b.produceData({ sctpStreamParameters: c.sctpStreamParameters, label: c.label, protocol: c.protocol });
    if (!q) continue;
    const d = await direct.consumeData({ dataProducerId: q.id });
    await p.dump();
    await c.dump();
    await q.dump();
    await d.dump();
    x.real(p).send('text');
    x.real(p).send('');
    x.real(p).send(Buffer.from([1, 2, 3]));
    x.real(p).send(Buffer.alloc(0));
    x.real(p).send(Buffer.alloc(3000, 5), 99);
    x.real(p).send(Buffer.alloc(4000, 6));
    x.real(p).send(Buffer.alloc(4001, 6));
    x.real(p).send(Buffer.alloc(5001, 6));
    x.real(p).send('after');
    await x.sleep(200);
    for (const v of [p, c, q, d]) await v.getStats();
    await c.send('straight');
    await c.send(Buffer.alloc(0));
    await c.send(5);
    await d.send('from a direct one');
    await c.getBufferedAmount();
    await d.getBufferedAmount();
    await x.sleep(100);
    await c.getStats();
  }
  await a.dump();
  await b.dump();
  await a.getStats();
  await b.getStats();
};

S['data channel rules'] = async x => {
  const router = await x.router();
  const [a, b] = await sctpPair(x, router);
  for (const sctpStreamParameters of [undefined, {}, { streamId: -1 }, { streamId: 70000 }, { streamId: 'x' }, { streamId: 5, ordered: true, maxRetransmits: 3 }, { streamId: 5, maxPacketLifeTime: 100000 }, { streamId: 5 }, { streamId: 5 }, { streamId: 65535 }, { streamId: 65534, maxPacketLifeTime: 65535 }]) await b.produceData({ sctpStreamParameters });
  await b.produceData({ id: 'mine', sctpStreamParameters: { streamId: 9 } });
  await b.produceData({ id: 'mine', sctpStreamParameters: { streamId: 10 } });
  await a.produceData({ id: 'mine', sctpStreamParameters: { streamId: 10 } });
  await b.dump();
  const direct = await router.createDirectTransport();
  const p = await direct.produceData();
  await a.consumeData({ dataProducerId: 'nope' });
  await a.consumeData({});
  const c = await a.consumeData({ dataProducerId: p.id, subchannels: [3, 1, 3, 70000], paused: true });
  await c.dump();
  await c.setSubchannels([5, 5, 6]);
  x.look(c);
  await c.addSubchannel(7);
  await c.addSubchannel(7);
  await c.removeSubchannel(5);
  await c.removeSubchannel(50);
  await c.setSubchannels([]);
  x.look(c);
  await c.setBufferedAmountLowThreshold(100);
  await c.setBufferedAmountLowThreshold(-1);
  await c.dump();
  await c.pause();
  await c.resume();
  await p.pause();
  await p.pause();
  await x.sleep(20);
  x.look(c);
  await p.resume();
  await x.sleep(20);
  await c.send();
  await c.send('x', 5);
  c.close();
  await c.send('x');
  await c.dump();
  await c.getBufferedAmount();
  p.close();
  x.call('send on a closed one', () => x.real(p).send('x'));
  await p.dump();
};

S['subchannels'] = async x => {
  const router = await x.router();
  const t = await router.createDirectTransport();
  const p = await t.produceData();
  for (const subchannels of [undefined, [], [1], [1, 2], [2, 666]]) await t.consumeData({ dataProducerId: p.id, subchannels });
  const [a, b] = await sctpPair(x, router, {}, 'createPipeTransport');
  const c = await a.consumeData({ dataProducerId: p.id });
  const q = await b.produceData({ sctpStreamParameters: c.sctpStreamParameters });
  for (const subchannels of [undefined, [1], [2, 666]]) await t.consumeData({ dataProducerId: q.id, subchannels });
  let n = 0;
  for (const [list, required, ignored] of [[], [[1]], [[2]], [[1, 2]], [[666]], [[], 1], [[1], 2], [[1, 2], 666], [[], undefined, 1], [[1], undefined, 2], [undefined, 666, 2]]) {
    x.real(p).send(`message ${++n}`, undefined, list, required, ignored);
    await x.sleep(40);
  }
};

S['a full send buffer'] = async x => {
  const router = await x.router();
  const [a, b] = await sctpPair(x, router, { sctpSendBufferSize: 200_000, sctpPerStreamSendQueueLimit: 100_000, maxSendMessageSize: 60_000 });
  const direct = await router.createDirectTransport();
  const p = await direct.produceData();
  const c = await a.consumeData({ dataProducerId: p.id });
  const q = await b.produceData({ sctpStreamParameters: c.sctpStreamParameters });
  await c.setBufferedAmountLowThreshold(10_000);
  const sends = [];
  for (let i = 0; i < 6; i++) sends.push(c.send(Buffer.alloc(50_000, i)));
  await Promise.all(sends);
  await c.getBufferedAmount();
  await x.sleep(500);
  await c.getBufferedAmount();
  await q.getStats();
  await c.send(Buffer.alloc(60_001));
  await c.send(Buffer.alloc(60_000));
  await x.sleep(200);
  await q.getStats();
  b.close();
  await x.sleep(100);
  x.look(a);
  await c.send('nobody is there');
  await c.getStats();
  await a.getStats();
};

S['data before the association is up'] = async x => {
  const router = await x.router();
  const direct = await router.createDirectTransport();
  const p = await direct.produceData();
  const a = await router.createPlainTransport({ listenInfo: UDP, enableSctp: true }), b = await router.createPlainTransport({ listenInfo: UDP, enableSctp: true });
  const c = await a.consumeData({ dataProducerId: p.id });
  const q = await b.produceData({ sctpStreamParameters: c.sctpStreamParameters });
  const d = await direct.consumeData({ dataProducerId: q.id });
  x.real(p).send('too early');
  await c.send('too early as well');
  await c.getBufferedAmount();
  await c.getStats();
  await a.connect({ ip: '127.0.0.1', port: b.tuple.localPort });
  x.real(p).send('still too early');
  await x.sleep(50);
  x.look(a);
  await b.connect({ ip: '127.0.0.1', port: a.tuple.localPort });
  await x.until(() => a.sctpState === 'connected' && b.sctpState === 'connected');
  x.real(p).send('in time');
  await x.sleep(100);
  await c.getStats();
  await d.getStats();
};

S['pausing data'] = async x => {
  const router = await x.router();
  const direct = await router.createDirectTransport({ maxReceiveMessageSize: 10, maxSendMessageSize: 10 });
  const p = await direct.produceData({ paused: true, label: 'x' });
  const c = await direct.consumeData({ dataProducerId: p.id });
  const say = async text => { x.real(p).send(text); await x.sleep(20); };
  await say('1');
  await p.resume();
  await say('2');
  await c.pause();
  await say('3');
  await p.pause();
  await c.resume();
  await say('4');
  await p.resume();
  await say('5');
  await say('longer than ten');
  await say('');
  await say(Buffer.alloc(0));
  await say(Buffer.from([0]));
  await p.getStats();
  await c.getStats();
  await direct.getStats();
};

S['an association seen from outside'] = async x => {
  const router = await x.router();
  const t = await router.createPlainTransport({ listenInfo: UDP, enableSctp: true });
  const s = await x.socket();
  const kinds = [];
  const end = W.sctpEnd(x.r, b => s.send(b, t.tuple.localPort, '127.0.0.1'));
  s.on('message', d => {
    for (let at = 12; at + 4 <= d.length;) { const len = d.readUInt16BE(at + 2); if (len < 4) break; if (d[at] === 0) kinds.push(`data ${d.subarray(at + 4 + 4, at + 4 + 6).readUInt16BE(0)} ppid ${d.readUInt32BE(at + 12)} flags ${d[at + 1]} ${len}B`); else kinds.push(d[at]); at += (len + 3) & ~3; }
    end.r = { chance: () => true };
    W.answerSctp(end, d);
    // Each request to reset streams is done at once. How soon one is repeated is the worker's affair.
    if (d[12] === 130 && d.readUInt16BE(16) === 13) end.send(W.sctp(end.tag, [W.chunk(130, 0, Buffer.concat([W.u32(0x0010000c), d.subarray(20, 24), W.u32(1)]))]));
  });
  await t.connect({ ip: '127.0.0.1', port: s.port });
  await x.sleep(300);
  x.look(t);
  x.note('chunks', kinds.splice(0));
  const direct = await router.createDirectTransport();
  const p = await direct.produceData();
  const c = await t.consumeData({ dataProducerId: p.id });
  for (const m of ['text', '', Buffer.from([1]), Buffer.alloc(0), Buffer.alloc(3000)]) { x.real(p).send(m); await x.sleep(40); }
  x.note('chunks', kinds.splice(0));
  const q = await t.produceData({ sctpStreamParameters: { streamId: 4 } });
  const d = await direct.consumeData({ dataProducerId: q.id });
  const seqs = {};
  const say = (stream, ppid, body, flags = 3) => end.send(W.sctp(end.tag, [W.sctpData(x.r, { tsn: end.tsn++ >>> 0, stream, seq: (seqs[stream] = (seqs[stream] ?? -1) + 1), ppid, flags, body: Buffer.from(body) })]));
  say(4, 51, 'text');
  say(4, 53, 'binary');
  say(4, 56, '\0');
  say(4, 57, '\0');
  say(4, 50, 'dcep');
  say(4, 777, 'whatever');
  say(9, 51, 'nobody');
  await x.sleep(200);
  await q.getStats();
  c.close();
  await x.sleep(100);
  x.note('chunks', [...new Set(kinds.splice(0))]);
  d.close();
  end.send(W.sctp(end.tag, [W.chunk(7, 0, W.u32(end.seen ?? 0))]));
  await x.sleep(200);
  x.look(t);
  t.close();
  await x.sleep(100);
  x.note('chunks', [...new Set(kinds)]);
};
