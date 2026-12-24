// A real call through a worker: a browser publishes, another page of it subscribes, and we read
// what came out from getStats.
//
// Usage: node tools/browser.cjs <node_modules> <worker> [name=value ...]
//   browser=chromium|firefox|webkit  codec=vp8|vp9|h264|av1  mode=simple|simulcast|svc
//   net=udp|tcp  server=1 (share one port)  seconds=6  limit=<kbit/s for the subscriber>
//   down=<kbit/s to fall to half way>  size=<width>x<height>  subs=1|2  json=1 (print the summary as JSON)
//   test=media|data
//   plan='<seconds> <command>; …' puts the bad network of tools/net.c between browser and worker.
//   Times count from the moment the subscriber asks for video. What is at 0 holds from the start.
//     pub.up loss=10 burst=4 …   one direction of a page's network. The pages are pub, sub and
//                                sub2, and up is towards the worker.
//     end                        the bad time is over: measure the recovery from here
//     ice pub|sub                restart ICE
//     pause|resume consumer|producer
//     layers <spatial>/<temporal>
//     limit <kbit/s>             setMaxOutgoingBitrate for the subscriber
//     top off|on                 stop and start the best simulcast layer
const path = require('node:path');
const { network, judge } = require('./net.cjs');
const [, , modules, workerBin, ...rest] = process.argv;
const need = name => require(path.resolve(modules, name));
const opt = {
  browser: 'chromium', codec: 'vp8', mode: 'simple', net: 'udp', server: '0', seconds: '6', limit: '0', down: '0', size: '1280x720', subs: '1',
  json: '0', test: 'media', plan: '', ...Object.fromEntries(rest.map(x => [x.slice(0, x.indexOf('=')), x.slice(x.indexOf('=') + 1)])),
};
const MIME = { vp8: 'video/VP8', vp9: 'video/VP9', h264: 'video/H264', av1: 'video/AV1' };
const plan = opt.plan.split(';').map(x => x.trim()).filter(Boolean).map(x => { const [at, what, ...args] = x.split(/\s+/); return { at: Number(at), what, args }; });

const page = `
import * as ms from 'mediasoup-client';
window.join = async caps => { window.device = await ms.Device.factory(); await device.load({ routerRtpCapabilities: caps }); return device.recvRtpCapabilities; };
window.link = (kind, params) => {
  const t = kind === 'send' ? device.createSendTransport(params) : device.createRecvTransport(params);
  window[kind] = t;
  t.on('connect', ({ dtlsParameters }, ok, no) => api('connect', { id: t.id, dtlsParameters }).then(ok, no));
  t.on('produce', (p, ok, no) => api('produce', { id: t.id, ...p }).then(id => ok({ id }), no));
  t.on('producedata', (p, ok, no) => api('produceData', { id: t.id, ...p }).then(id => ok({ id }), no));
  t.on('connectionstatechange', s => console.log(kind, 'transport', s));
};
window.publish = async ({ mime, mode, width, height }) => {
  const canvas = document.createElement('canvas');
  canvas.width = width; canvas.height = height;
  const g = canvas.getContext('2d');
  let n = 0;
  const paint = () => {
    for (let i = 0; i < 60; i++) { g.fillStyle = 'hsl(' + (n * 7 + i * 31) % 360 + ' 80% 50%)'; g.fillRect((i * 97 + n * 5) % width, (i * 61 + n * 3) % height, width / 14, height / 12); }
    g.fillStyle = '#fff'; g.font = '80px sans-serif'; g.fillText(String(n++), 40, 100);
  };
  paint(); setInterval(paint, 33);
  const ctx = new AudioContext();
  const osc = ctx.createOscillator(), out = ctx.createMediaStreamDestination();
  osc.connect(out); osc.start();
  await Promise.race([ctx.resume().catch(() => {}), new Promise(r => setTimeout(r, 300))]);
  const codec = device.recvRtpCapabilities.codecs.find(c => c.mimeType.toLowerCase() === mime.toLowerCase());
  if (!codec) throw new Error('browser cannot do ' + mime);
  const encodings = mode === 'simulcast'
    ? [{ scaleResolutionDownBy: 4, maxBitrate: 150000, scalabilityMode: 'L1T3' }, { scaleResolutionDownBy: 2, maxBitrate: 500000, scalabilityMode: 'L1T3' }, { maxBitrate: 1800000, scalabilityMode: 'L1T3' }]
    : mode === 'svc' ? [{ scalabilityMode: 'L3T3_KEY', maxBitrate: 2200000 }] : [{ maxBitrate: 1500000 }];
  const audio = await send.produce({ track: out.stream.getAudioTracks()[0] });
  const video = await send.produce({ track: canvas.captureStream(30).getVideoTracks()[0], encodings, codec, codecOptions: { videoGoogleStartBitrate: 1500 } });
  const data = await send.produceData({ ordered: true, label: 'chat' });
  if (data.readyState !== 'open') await new Promise(r => data.on('open', r));
  window.data = data;
  window.sending = video;
  return { audio: audio.id, video: video.id, data: data.id };
};
window.shown = [];
window.watch = async p => {
  const c = await recv.consume(p);
  const el = document.createElement(p.kind);
  el.autoplay = true; el.muted = p.kind === 'video'; el.playsInline = true;
  el.srcObject = new MediaStream([c.track]);
  document.body.append(el);
  if (p.kind === 'video' && el.requestVideoFrameCallback) {
    const seen = (now, frame) => { shown.push([performance.timeOrigin + frame.presentationTime, frame.width, frame.rtpTimestamp]); el.requestVideoFrameCallback(seen); };
    el.requestVideoFrameCallback(seen);
  }
  el.play().catch(() => {});
  (window.watching ??= {})[p.kind] = c;
};
window.got = [];
window.watchData = async p => { const c = await recv.consumeData(p); c.on('message', m => got.push(m)); if (c.readyState !== 'open') await new Promise(r => c.on('open', r)); };
window.inbound = async kind => {
  for (const s of (await watching[kind].getStats()).values())
    if (s.type === 'inbound-rtp' && s.kind === kind)
      return { bytes: s.bytesReceived, packets: s.packetsReceived, lost: s.packetsLost, frames: s.framesDecoded, width: s.frameWidth, height: s.frameHeight, dropped: s.framesDropped, freezes: s.freezeCount, frozen: s.totalFreezesDuration, nacks: s.nackCount, plis: s.pliCount, keys: s.keyFramesDecoded, energy: s.totalAudioEnergy, concealed: s.concealedSamples, samples: s.totalSamplesReceived, codec: s.decoderImplementation };
  return { bytes: 0, frames: 0, packets: 0 };
};
window.outbound = async () => [...(await sending.getStats()).values()].filter(s => s.type === 'outbound-rtp').map(s => ({ rid: s.rid, active: s.active, width: s.frameWidth, fps: s.framesPerSecond, target: s.targetBitrate, limited: s.qualityLimitationReason, resent: s.retransmittedPacketsSent, keys: s.keyFramesEncoded, plis: s.pliCount, nacks: s.nackCount, bytes: s.bytesSent }));
window.uplink = async () => {
  const all = [...(await send.getStats()).values()], pair = all.find(s => s.type === 'candidate-pair' && s.nominated) ?? {};
  return { estimate: pair.availableOutgoingBitrate, rtt: pair.currentRoundTripTime, reports: all.filter(s => s.type === 'remote-inbound-rtp').map(s => [s.kind, s.fractionLost, s.roundTripTime]) };
};
window.cipher = async () => { for (const s of (await watching.video.getStats()).values()) if (s.type === 'transport' && s.srtpCipher) return s.srtpCipher + ', ' + s.dtlsCipher; return 'cipher unknown'; };

// Data channels, as test=data uses them. A message is its number, padding and a sum over it all.
const pack = (n, size) => { const b = new Uint8Array(size); const v = new DataView(b.buffer); for (let i = 12; i < size; i++) b[i] = n * 31 + i; v.setUint32(0, n); v.setFloat64(4, performance.timeOrigin + performance.now()); return b; };
const intact = b => { const n = new DataView(b.buffer, b.byteOffset).getUint32(0); for (let i = 12; i < b.length; i++) if (b[i] !== (n * 31 + i & 255)) return false; return true; };
window.channels = new Map();
window.openChannel = async (name, params, id) => {
  // Reuses a number at once, where the library would take the next.
  if (id !== undefined) send._handler._nextSendSctpStreamId = id;
  const c = await send.produceData({ label: name, ...params });
  if (c.readyState !== 'open') await new Promise((r, no) => { c.on('open', r); setTimeout(() => no(new Error('channel did not open')), 5000); });
  channels.set(name, c);
  return { id: c.id, stream: c.sctpStreamParameters.streamId };
};
window.sendMany = async (name, count, size, gap) => {
  const c = channels.get(name);
  const until = performance.now();
  for (let i = 0; i < count; i++) {
    while (c.bufferedAmount > 1 << 20) await new Promise(r => setTimeout(r, 5));
    c.send(pack(i, size));
    if (gap && until + (i + 1) * gap > performance.now()) await new Promise(r => setTimeout(r, until + (i + 1) * gap - performance.now()));
  }
};
window.closeChannel = name => { channels.get(name).close(); channels.delete(name); };
window.heard = new Map();
window.hear = async (name, p) => {
  const c = await recv.consumeData(p);
  const log = { numbers: [], late: [], broken: 0, closed: false };
  heard.set(name, log);
  channels.set(name, c);
  c.on('message', async m => {
    const b = new Uint8Array(m instanceof Blob ? await m.arrayBuffer() : m), v = new DataView(b.buffer, b.byteOffset);
    log.numbers.push(v.getUint32(0)); log.late.push(performance.timeOrigin + performance.now() - v.getFloat64(4));
    if (!intact(b)) log.broken++;
  });
  c.on('close', () => { log.closed = true; });
  if (c.readyState !== 'open') await new Promise((r, no) => { c.on('open', r); setTimeout(() => no(new Error('channel did not open')), 5000); });
  return c.sctpStreamParameters?.streamId;
};
window.told = name => heard.get(name);
`;

const wait = ms => new Promise(r => setTimeout(r, ms));
const round = (x, digits = 2) => x === null || x === undefined ? null : Number(x.toFixed(digits));

(async () => {
  const bundle = (await need('esbuild').build({ stdin: { contents: page, resolveDir: path.resolve(modules, '..') }, bundle: true, write: false, format: 'iife', nodePaths: [path.resolve(modules)] })).outputFiles[0].text;
  const mediasoup = need('mediasoup');
  const worker = await mediasoup.createWorker({ ...(workerBin === '-' ? {} : { workerBin }), logLevel: 'warn' });
  worker.on('died', e => { console.error('worker died', e); process.exit(1); });
  const router = await worker.createRouter({ mediaCodecs: [
    { kind: 'audio', mimeType: 'audio/opus', clockRate: 48000, channels: 2 },
    { kind: 'video', mimeType: 'video/VP8', clockRate: 90000 },
    { kind: 'video', mimeType: 'video/VP9', clockRate: 90000, parameters: { 'profile-id': 0 } },
    { kind: 'video', mimeType: 'video/H264', clockRate: 90000, parameters: { 'packetization-mode': 1, 'profile-level-id': '42e01f', 'level-asymmetry-allowed': 1 } },
    { kind: 'video', mimeType: 'video/AV1', clockRate: 90000 },
  ] });
  // Firefox does not use loopback addresses.
  const ip = Object.values(require('node:os').networkInterfaces()).flat().find(a => a.family === 'IPv4' && !a.internal)?.address ?? '127.0.0.1';
  const listenInfos = [{ protocol: opt.net, ip }];
  const webRtcServer = opt.server === '1' ? await worker.createWebRtcServer({ listenInfos }) : undefined;
  const transports = new Map();
  const open = async () => {
    const t = await router.createWebRtcTransport({ ...(webRtcServer ? { webRtcServer } : { listenInfos }), enableUdp: opt.net === 'udp', enableTcp: opt.net === 'tcp', enableSctp: true, initialAvailableOutgoingBitrate: 600000 });
    transports.set(t.id, t);
    return t;
  };
  const net = plan.length ? await network() : undefined;
  const links = {};
  const bend = step => {
    const [name, way] = step.what.split('.');
    if (!links[name] || !['up', 'down'].includes(way)) throw new Error('no such network: ' + step.what);
    net.set(links[name], way, step.args);
  };
  const params = async (t, name) => {
    const p = { id: t.id, iceParameters: t.iceParameters, iceCandidates: t.iceCandidates, dtlsParameters: t.dtlsParameters, sctpParameters: t.sctpParameters };
    if (!net || opt.net !== 'udp') return p;
    links[name] = await net.link(ip, t.iceCandidates[0].port);
    for (const step of plan) if (step.at === 0 && step.what.startsWith(name + '.')) bend(step);
    // The page sees only the relay, and to the worker the relay is the browser.
    return { ...p, iceCandidates: p.iceCandidates.map(c => ({ ...c, port: links[name].port })) };
  };
  const api = async (method, a) => {
    const t = transports.get(a.id);
    if (method === 'connect') return void (await t.connect({ dtlsParameters: a.dtlsParameters }));
    if (method === 'produce') return (await t.produce({ kind: a.kind, rtpParameters: a.rtpParameters })).id;
    const made = await t.produceData({ sctpStreamParameters: a.sctpStreamParameters, label: a.label, protocol: a.protocol });
    dataProducers.set(made.id, made);
    return made.id;
  };
  const dataProducers = new Map();
  const args = opt.browser === 'chromium' ? ['--autoplay-policy=no-user-gesture-required', '--allow-loopback-in-peer-connection', '--disable-features=WebRtcHideLocalIpsWithMdns', '--force-fieldtrials=WebRTC-LegacySimulcastLayerLimit/Disabled/'] : [];
  const firefoxUserPrefs = { 'media.peerconnection.ice.obfuscate_host_addresses': false, 'media.autoplay.default': 0, 'media.autoplay.blocking_policy': 0, 'media.peerconnection.ice.tcp': true };
  const browser = await need('playwright')[opt.browser].launch({ args, ...(opt.browser === 'firefox' ? { firefoxUserPrefs } : {}) });
  const pages = [];
  for (const name of ['publisher', 'subscriber', 'subscriber 2'].slice(0, 1 + Number(opt.subs))) {
    const p = await (await browser.newContext()).newPage();
    p.on('console', m => { if (process.env.VERBOSE || m.type() === 'error') console.log(name + ':', m.text()); });
    p.on('pageerror', e => console.log(name + ':', e.message));
    await p.route('https://soup.test/**', r => r.fulfill({ contentType: 'text/html', body: '<!doctype html><body></body>' }));
    await p.goto('https://soup.test/');
    await p.exposeFunction('api', api);
    await p.addScriptTag({ content: bundle });
    pages.push(p);
  }
  const pub = pages[0];
  await pub.evaluate(c => join(c), router.rtpCapabilities);
  const up = await open();
  const [width, height] = opt.size.split('x').map(Number);
  await pub.evaluate(p => link('send', p), await params(up, 'pub'));
  const subs = [];
  for (const [i, page] of pages.slice(1).entries()) {
    const rtpCapabilities = await page.evaluate(c => join(c), router.rtpCapabilities);
    const down = await open();
    const name = i ? 'sub' + (i + 1) : 'sub';
    await page.evaluate(p => link('recv', p), await params(down, name));
    subs.push({ name, page, down, rtpCapabilities, consumers: {}, seconds: [] });
  }
  const finish = async ok => {
    await browser.close();
    worker.close();
    net?.close();
    process.exit(ok ? 0 : 1);
  };
  if (opt.test === 'data') return finish(await testData({ pub, sub: subs[0], up, dataProducers }));

  const t0 = Date.now();
  const ids = await pub.evaluate(p => publish(p), { mime: MIME[opt.codec], mode: opt.mode, width, height });
  if (opt.limit !== '0') await subs[0].down.setMaxOutgoingBitrate(Number(opt.limit) * 1000);
  for (const x of subs) {
    for (const kind of ['audio', 'video']) {
      const c = await x.down.consume({ producerId: ids[kind], rtpCapabilities: x.rtpCapabilities, paused: true });
      x.consumers[kind] = c;
      c.on('layerschange', l => process.env.VERBOSE && console.log(x.name, 'layers', Date.now() - (x.began ?? t0), l));
      await x.page.evaluate(p => watch(p), { id: c.id, producerId: c.producerId, kind, rtpParameters: c.rtpParameters });
      if (kind === 'video') x.began = Date.now();
      await c.resume();
    }
    const d = await x.down.consumeData({ dataProducerId: ids.data });
    // On a bad network this takes a while, and media must not wait for it.
    x.data = x.page.evaluate(p => watchData(p), { id: d.id, dataProducerId: ids.data, sctpStreamParameters: d.sctpStreamParameters, label: d.label, protocol: d.protocol });
    x.data.catch(e => console.log(x.name, 'data', e.message));
    if (!net) await x.data;
  }
  const sub = subs[0];
  const start = sub.began;
  // On a narrow network a big message would take the place of the picture for seconds.
  const big = net ? 1000 : 100000;
  const texting = Promise.all(subs.map(x => x.data)).then(() => pub.evaluate(big => { for (let i = 0; i < 50; i++) data.send('m' + i); data.send(new Uint8Array(big)); data.send(''); data.send('end'); }, big));
  if (!net) await texting;
  texting.catch(() => {});

  let ended;
  const changes = plan.filter(x => x.at > 0 && x.what !== 'end');
  const act = async step => {
    if (process.env.VERBOSE) console.log(Date.now() - start, step.what, ...step.args);
    const producer = up.getProducerById(ids.video);
    switch (step.what) {
      case 'end': ended = (Date.now() - start) / 1000; break;
      case 'ice': {
        const [page, t, kind] = step.args[0] === 'pub' ? [pub, up, 'send'] : [sub.page, sub.down, 'recv'];
        const iceParameters = await t.restartIce();
        await page.evaluate(([kind, iceParameters]) => window[kind].restartIce({ iceParameters }), [kind, iceParameters]);
        break;
      }
      case 'pause': case 'resume':
        if (step.args[0] === 'consumer') await sub.consumers.video[step.what]();
        else await producer[step.what]();
        break;
      case 'layers': {
        const [spatialLayer, temporalLayer] = step.args[0].split('/').map(Number);
        await sub.consumers.video.setPreferredLayers({ spatialLayer, temporalLayer });
        break;
      }
      case 'limit': await sub.down.setMaxOutgoingBitrate(Number(step.args[0]) * 1000); break;
      case 'top': await pub.evaluate(on => sending.setMaxSpatialLayer(on ? 2 : 1), step.args[0] === 'on'); break;
      default: bend(step);
    }
  };
  const steps = plan.filter(x => x.at > 0).map(x => wait(start + x.at * 1000 - Date.now()).then(() => act(x)).catch(e => console.log('plan', x.at, x.what, e.message)));

  const uplinks = [];
  const look = async x => {
    const a = await x.page.evaluate(() => inbound('video')), s = (await x.down.getStats())[0];
    const from = Date.now();
    await wait(1000);
    const b = await x.page.evaluate(() => inbound('video')), sound = await x.page.evaluate(() => inbound('audio'));
    const l = x.consumers.video.currentLayers, took = (Date.now() - from) / 1000;
    const kbps = (b.bytes - a.bytes) / 125 / took;
    console.log((opt.subs === '1' ? '' : x.name).padEnd(8), 'kbit/s', Math.round(kbps), 'fps', b.frames - a.frames, b.width + 'x' + b.height, 'layers', l ? l.spatialLayer + '/' + l.temporalLayer : '-', 'estimate', Math.round((s.availableOutgoingBitrate ?? 0) / 1000), 'lost', b.lost, 'freezes', b.freezes);
    if (process.env.VERBOSE) {
      console.log(Date.now() - start, 'streams', (await x.consumers.video.getStats()).map(x => x.type.slice(0, 2) + ' ' + Math.round(x.bitrate / 1000) + 'k pli ' + x.pliCount + ' rtx ' + x.packetsRetransmitted).join(' | '), 'sent', s.sendBitrate, 'rtx', s.rtxBytesSent, 'probes', s.probationBytesSent);
      if (process.env.VERBOSE > 1) console.log('sending', JSON.stringify(await pub.evaluate(() => outbound())), 'uplink', JSON.stringify(await pub.evaluate(() => uplink())));
    }
    // How the sender sees its own network: a low estimate looks just like a lossy one from here.
    if (opt.json === '1' && x === sub) uplinks.push(Math.round(((await pub.evaluate(() => uplink())).estimate ?? 0) / 1000));
    x.seconds.push({ at: (Date.now() - start) / 1000, kbps, estimate: Math.round((s.availableOutgoingBitrate ?? 0) / 1000), concealed: sound.concealed, samples: sound.samples, packets: sound.packets });
    return { fps: b.frames - a.frames, kbps, ...b };
  };
  const lookAll = async () => { for (const [i, last] of (await Promise.all(subs.map(look))).entries()) subs[i].last = last; };
  const half = Number(opt.seconds) / 2;
  if (net) {
    while (Date.now() < start + Number(opt.seconds) * 1000) await lookAll();
  } else {
    for (let i = 0; i < half; i++) await lookAll();
    if (opt.down !== '0') await sub.down.setMaxOutgoingBitrate(Number(opt.down) * 1000);
    for (let i = 0; i < half; i++) await lookAll();
  }
  const until = (Date.now() - start) / 1000;
  await Promise.all(steps);

  const { last } = sub;
  const audio = await sub.page.evaluate(() => inbound('audio'));
  const got = await sub.page.evaluate(() => got.map(m => (typeof m === 'string' ? m : (m.byteLength ?? m.size) + ' bytes')));
  const checks = {
    video: last.frames > 0 && last.fps >= 10,
    audio: audio.packets > 100 && !(audio.energy === 0),
    data: got.length === 53 && got[0] === 'm0' && got[49] === 'm49' && got[50] === big + ' bytes' && got[51] === '' && got[52] === 'end',
  };
  console.log(await sub.page.evaluate(() => cipher()));
  console.log('video', JSON.stringify(last));
  console.log('audio', JSON.stringify(audio));
  if (process.env.VERBOSE) console.log('up', (await up.getStats())[0], 'down', (await sub.down.getStats())[0], 'consumer', await sub.consumers.video.getStats());
  if (!checks.data) console.log('data', got.length, got.slice(-4));

  const sender = await pub.evaluate(() => outbound());
  const total = (list, key) => list.reduce((n, x) => n + (x[key] ?? 0), 0);
  const began = changes[0]?.at;
  for (const x of subs) {
    const shown = (await x.page.evaluate(() => shown)).map(f => [(f[0] - start) / 1000, f[1], f[2]]).filter(f => f[0] <= until);
    const out = judge(shown, until, began, ended);
    const during = x.seconds.filter(s => s.at > (began ?? 0) + 0.5 && s.at <= (ended ?? until) + 0.5);
    const seen = await x.page.evaluate(() => inbound('video')), sound = await x.page.evaluate(() => inbound('audio'));
    const stats = (await x.consumers.video.getStats()).find(s => s.type === 'outbound-rtp');
    // Concealment before the first audio packet is not the network's fault.
    const heard = x.seconds.find(s => s.packets > 20) ?? sound;
    // How much longer a frame took than the fastest one, from the camera to the screen.
    const took = shown.filter(f => f[2] !== undefined).map((f, i, all) => (f[0] - all[0][0]) * 1000 - (f[2] - all[0][2] | 0) / 90);
    const best = took.reduce((a, b) => Math.min(a, b), Infinity);
    const delays = took.map(t => t - best).sort((a, b) => a - b);
    const result = {
      sub: x.name, delay: round(delays[delays.length >> 1], 0), late: round(delays[Math.floor(delays.length * 0.99)], 0), fps: round(out.fps, 1), before: round(out.before, 1), uplink: uplinks, estimates: x.seconds.map(s => s.estimate), kbps: Math.round(total(during, 'kbps') / Math.max(during.length, 1)), first: round(out.first), freezes: out.freezes, frozen: round(out.frozen),
      longest: round(out.longest), stuck: out.stuck, recover: round(out.recover), full: round(out.full), chromeFreezes: seen.freezes, chromeFrozen: round(seen.frozen ?? 0),
      upRepeated: total(sender, 'resent'), upKeysAsked: total(sender, 'plis'), keys: seen.keys, downRepeated: stats.packetsRetransmitted, downNacks: seen.nacks, downKeysAsked: seen.plis,
      concealed: round(100 * (sound.concealed - heard.concealed) / Math.max(sound.samples - heard.samples, 1), 1), data: x === sub ? checks.data : undefined, width: seen.width,
    };
    const ms = v => v === null ? 'never' : v + ' s';
    console.log(`summary ${x.name}: fps ${result.fps}, ${result.kbps} kbit/s, first picture ${ms(result.first)}, delay ${result.delay} ms, 1% over ${result.late} ms, freezes ${result.freezes} for ${result.frozen} s (longest ${result.longest})${result.stuck ? ' STUCK' : ''}`
      + (ended === undefined ? '' : `, back after ${ms(result.recover)}, full size after ${ms(result.full)}`)
      + `, repeated ${result.upRepeated} up ${result.downRepeated} down, key frames asked ${result.upKeysAsked} up ${result.downKeysAsked} down, sound concealed ${result.concealed}%`);
    if (opt.json === '1') console.log('RESULT ' + JSON.stringify(result));
  }
  const ok = Object.values(checks).every(Boolean);
  console.log(Object.entries(opt).map(([k, v]) => k + '=' + v).join(' '), ok ? 'OK' : 'FAILED ' + JSON.stringify(checks));
  await finish(ok);
})().catch(e => { console.error(e); process.exit(1); });

/** Messages of every kind of channel, and channels that close and come back under the same number. */
async function testData({ pub, sub, dataProducers }) {
  const out = {};
  const pair = async (name, params, id) => {
    const made = await pub.evaluate(a => openChannel(...a), [name, params, id]);
    const consumer = await sub.down.consumeData({ dataProducerId: made.id });
    await sub.page.evaluate(a => hear(...a), [name, { id: consumer.id, dataProducerId: made.id, sctpStreamParameters: consumer.sctpStreamParameters, label: name, protocol: '' }]);
    return { name, stream: made.stream, consumer, producer: dataProducers.get(made.id) };
  };
  const heard = async (c, count, limit) => {
    const from = Date.now();
    let log, before = -1, still = 0;
    // Done when all came, or nothing more did for three seconds.
    while (Date.now() - from < limit && still < 30) {
      log = await sub.page.evaluate(n => told(n), c.name);
      if (log.numbers.length >= count) break;
      still = log.numbers.length === before ? still + 1 : 0;
      before = log.numbers.length;
      await wait(100);
    }
    const n = log.numbers, late = log.late.toSorted((a, b) => a - b);
    return {
      share: round(n.length / count, 3), seconds: round((Date.now() - from) / 1000), ordered: n.every((x, i) => i === 0 || x > n[i - 1]), twice: n.length - new Set(n).size, broken: log.broken,
      late50: Math.round(late[late.length >> 1] ?? 0), late99: Math.round(late[Math.floor(late.length * 0.99)] ?? 0),
    };
  };
  const reliable = await pair('reliable', { ordered: true });
  for (const [name, count, size, gap] of [['megabyte', 64, 16384, 0]]) {
    const all = heard(reliable, count, 60000);
    await pub.evaluate(a => sendMany(...a), ['reliable', count, size, gap]);
    out[name] = await all;
    console.log(name, JSON.stringify(out[name]));
  }
  for (const [name, params] of [['once', { ordered: false, maxRetransmits: 0 }], ['once in order', { ordered: true, maxRetransmits: 0 }], ['reliable, any order', { ordered: false }], ['small and reliable', { ordered: true }]]) {
    const c = await pair(name, params);
    const all = heard(c, 500, 30000);
    await pub.evaluate(a => sendMany(...a), [name, 500, 1000, 5]);
    out[name] = await all;
    console.log(name, JSON.stringify(out[name]));
  }
  // Numbers come round again after four, so each is used many times.
  sub.down.handleSctpNegotiatedCapabilities?.({ negotiatedMaxOutboundStreams: 12 });
  const again = { rounds: 0, waited: 0, longest: 0, failed: '' };
  try {
    for (let i = 0; i < 20; i++) {
      const from = Date.now();
      let c;
      for (;;) {
        try {
          c = await pair('again ' + i, { ordered: true }, 20);
          break;
        } catch (e) {
          if (Date.now() - from > 15000) throw e;
          for (const [id, p] of dataProducers) if (p.label === 'again ' + i) { p.close(); dataProducers.delete(id); }
          await wait(20);
        }
      }
      const took = Date.now() - from;
      again.waited += took;
      again.longest = Math.max(again.longest, took);
      const all = heard(c, 10, 15000);
      await pub.evaluate(a => sendMany(...a), [c.name, 10, 100, 0]);
      const r = await all;
      if (r.share !== 1 || !r.ordered || r.broken) throw new Error('round ' + i + ': ' + JSON.stringify(r));
      again.rounds++;
      // Every way an application may go about it: the worker first, the browser first, both at once.
      if (i % 3 !== 1) c.producer.close();
      await pub.evaluate(n => closeChannel(n), c.name);
      if (i % 3 === 1) { await wait(50); c.producer.close(); }
      if (i % 3 === 2) await sub.page.evaluate(n => closeChannel(n), c.name);
      if (!c.consumer.closed) c.consumer.close();
      if (i % 3 !== 2) await sub.page.evaluate(n => channels.get(n)?.close(), c.name);
    }
  } catch (e) { again.failed = e.message.split('\n')[0]; }
  out.again = again;
  console.log('again', JSON.stringify(again));
  const whole = r => r.share === 1 && r.ordered && !r.twice && !r.broken;
  const ok = whole(out.megabyte) && whole(out['small and reliable']) && out['reliable, any order'].share === 1 && !out.once.twice && !out.once.broken && out['once in order'].ordered && !again.failed;
  if (opt.json === '1') console.log('RESULT ' + JSON.stringify({ sub: 'sub', data: ok, ...out }));
  console.log(Object.entries(opt).map(([k, v]) => k + '=' + v).join(' '), ok ? 'OK' : 'FAILED');
  return ok;
}
