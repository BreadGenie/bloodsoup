// Runs the same scripts against two workers and prints every difference an application could notice.
//
// Usage: node tools/compare.cjs <node_modules> <their worker> <our worker> [scenario pattern]
//   ALL=1     also prints the differences that are allowed, and why
//   RAW=1     prints both whole records instead
//   AT_ONCE=n scenarios to run side by side (default 4; use 1 when a timing looks doubtful)
//
// The scripts are in scenarios.cjs. Every call they make on a mediasoup object is recorded with what it
// returned or threw, every event with its payload, and every packet that reached a peer. Ids and SSRCs
// come from a counter, so both records have the same. Ports, times, keys and rates are compared loosely.
const childProcess = require('node:child_process');
const { AsyncLocalStorage } = require('node:async_hooks');
const crypto = require('node:crypto');
const dgram = require('node:dgram');
const path = require('node:path');
const W = require('./wire.cjs');

const TIMEOUT_MS = 90_000;
/** Ports a script asks for by number. Both sides run at once, so each has its own. */
const PORTS = 100;
/** On a busy machine timings go wrong, so what differs gets another chance, by itself. */
const ROUNDS = 3;

// ---- What to compare loosely.

const near = (value, by, plus) => ({ near: value, by, plus });
const isPort = /^(localPort|remotePort|port|rtcpPort)$/;
const isRate = /^(recvBitrate|sendBitrate|rtpRecvBitrate|rtpSendBitrate|rtxRecvBitrate|rtxSendBitrate|probationSendBitrate|bitrate|availableOutgoingBitrate|availableIncomingBitrate)$/;
const isSecret = /^(usernameFragment|password|keyBase64|localIceUsernameFragment)$/;

/** Makes one value of a record comparable. `key` is the name it has in its object. */
function clean(x, v, key = '', parent = '') {
  if (v === undefined || v === null || typeof v === 'boolean') return v;
  if (typeof v === 'bigint') return clean(x, Number(v), key, parent);
  if (typeof v === 'function') return '<function>';
  if (typeof v === 'number') {
    if (/^(min|max|rtcMinPort|rtcMaxPort)$/.test(key) || (isPort.test(key) && v !== 0 && v !== 5000)) {
      const place = v - x.base;
      // From 10 on they are in ranges of ten, out of which a worker takes any.
      return place < 0 || place >= PORTS ? (isPort.test(key) ? '<port>' : v) : place < 10 || !isPort.test(key) ? `<port ${place}>` : `<port ${Math.floor(place / 10)}x>`;
    }
    if (key === 'pid') return '<pid>';
    if (key === 'timestamp' && v > 1e6) return '<time>';
    if (key.startsWith('ru_')) return '<number>';
    if (isRate.test(key) || parent === 'bitrateByLayer') return near(v, 0.7, 20_000);
    if (/^(rtp|rtx)?[bB]ytes(Sent|Received)$/.test(key)) return near(v, 0.1, 400);
    if (key === 'jitter') return near(v, 0.5, 900);
    if (key === 'pliCount' || key === 'firCount') return near(v, 0.3, 2);
    // How soon a lost packet is asked for again depends on the round trip time, or on a guess.
    if (key === 'nackCount' || key === 'nackPacketCount') return near(v, 0.7, 20);
    if (key === 'fractionLost') return near(v, 0, 20);
    if (key === 'roundTripTime') return near(v, 0, 60);
    if (key === 'ntpSec' || key === 'ntpFrac') return '<ntp>';
    return v;
  }
  if (typeof v === 'string') {
    if (isSecret.test(key)) return key === 'keyBase64' ? `<${v.length} characters>` : '<random>';
    if (key === 'dtlsRemoteCert') return '<certificate>';
    if (parent === 'fingerprints' && key === 'value') return `<${v.length} characters>`;
    return v.replace(/pid:\d+/g, 'pid').replace(/compare-\w+/g, 'compare').replace(/:(\d{4,5})\b/g, ':<port>');
  }
  if (v instanceof Error) return `${v.constructor.name}: ${clean(x, v.message)}`;
  if (v instanceof Uint8Array) return `<${v.length} bytes ${crypto.createHash('sha1').update(v).digest('hex').slice(0, 8)}>`;
  if (key === 'iceCandidates' && Array.isArray(v)) {
    // Only their order means something.
    const places = v.map(c => c.priority).sort((a, b) => b - a);
    v = v.map(c => ({ ...c, priority: `<place ${places.indexOf(c.priority)}>` }));
  }
  if (/^(traceEventTypes|\w+Ids)$/.test(key) && v.every?.(e => typeof e === 'string')) v = [...v].sort();
  // Dumps of maps, in whatever order the worker keeps them.
  if (Array.isArray(v) && v.every(e => e?.key !== undefined)) v = [...v].sort((a, b) => (String(a.key) < String(b.key) ? -1 : 1));
  if (Array.isArray(v)) return v.map(i => clean(x, i, typeof i === 'object' ? '' : key, key || parent));
  if (v.near !== undefined && v.plus !== undefined) return v;
  if (isEntity(v)) return `<${x.nameOf(v)}>`;
  const out = {};
  for (const k of Object.keys(v)) if (v[k] !== undefined) out[k] = clean(x, v[k], k, Array.isArray(v) ? parent : key || parent);
  // The sides send other header extensions, but receive the same.
  if (v.type === 'outbound-rtp') out.byteCount = near(v.byteCount, 0.2, 400);
  return out;
}

// ---- Recording.

const isEntity = v => /Impl$/.test(v?.constructor?.name ?? '');
const context = new AsyncLocalStorage();
const REAL = Symbol('real');
const real = v => {
  if (v?.[REAL]) return v[REAL];
  if (Array.isArray(v)) return v.map(real);
  if (v && Object.getPrototypeOf(v) === Object.prototype) return Object.fromEntries(Object.entries(v).map(([k, w]) => [k, real(w)]));
  return v;
};

/** The arguments of a call, short enough to read. */
const brief = (x, args) => {
  const text = JSON.stringify(clean(x, args.map(real)), (k, v) => (k === 'rtpCapabilities' ? '…' : k === 'rtpParameters' ? `…${v.encodings?.length ?? 0} encodings` : v)) ?? '';
  return text.slice(1, -1).slice(0, 220);
};

/** What a script gets: ways to make things, and the record of what happened to them. */
class Run {
  constructor(lib, bin, base, name) {
    this.lib = lib;
    this.bin = bin;
    this.base = base;
    this.r = new W.Random(crypto.createHash('sha1').update(name).digest().readUInt32BE());
    this.entries = [];
    this.names = new Map();
    this.counts = {};
    this.promised = {};
    this.proxies = new Map();
    this.sinks = new Map();
    this.repairs = new Map();
    /** What the SSRCs of consumers carry. */
    this.formats = new Map();
    /** SSRCs that pipe consumers send. */
    this.pipes = new Set();
    this.ids = 0;
    this.ends = [];
    this.hush = false;
    /** How many times the script has waited. */
    this.step = 0;
    /** Events that a script records in its own way. */
    this.skip = undefined;
    /** Whether to record send times and transport-wide numbers on packets. */
    this.stamps = false;
    /** Whether to record every RTCP report, and not just who is asked for key frames. */
    this.reports = false;
  }

  note(what, value) { if (!this.hush && !this.skip?.test(what)) this.entries.push({ what, value: clean(this, value), step: this.step }); }
  nameOf(entity) {
    if (!this.names.has(entity)) {
      const kind = entity.constructor.name.replace(/Impl$/, '').replace(/^./, c => c.toLowerCase());
      this.names.set(entity, this.promised[kind]?.shift() ?? this.newName(kind));
      this.watch(entity, this.names.get(entity));
    }
    return this.names.get(entity);
  }

  newName(kind) { this.counts[kind] = (this.counts[kind] ?? 0) + 1; return `${kind}${this.counts[kind]}`; }

  /** Records every event of an object and of its observer. */
  watch(entity, name) {
    for (const [emitter, title] of [[entity, name], [entity.observer, `${name}.observer`]]) {
      if (!emitter?.emit) continue;
      const hear = event => (...args) => {
        if (event === 'rtp' || event === 'rtcp') { if (emitter === entity) this.arrived(name, args[0]); return; }
        this.note(`${title} emits ${event}`, args.length === 1 ? args[0] : args.length ? args : undefined);
      };
      for (const event of EVENTS) emitter.on(event, hear(event));
    }
  }

  /** The object's properties as the application sees them. */
  look(proxy) {
    const entity = real(proxy), out = {};
    for (let p = Object.getPrototypeOf(entity); p && /Impl$/.test(p.constructor.name); p = Object.getPrototypeOf(p))
      for (const [k, d] of Object.entries(Object.getOwnPropertyDescriptors(p))) if (d.get && k !== 'observer' && !k.endsWith('ForTesting') && !(k in out)) out[k] = entity[k];
    if (entity.rtpParameters) for (const e of entity.rtpParameters.encodings) this.formats.set(e.ssrc, entity.rtpParameters.codecs[0].mimeType);
    if (entity.type === 'pipe' && entity.rtpParameters) for (const e of entity.rtpParameters.encodings) this.pipes.add(e.ssrc);
    if (entity.rtpParameters) for (const e of entity.rtpParameters.encodings) if (e.rtx) this.repairs.set(e.rtx.ssrc, e.ssrc);
    this.note(this.nameOf(entity), out);
    return proxy;
  }

  /** The same object, whose methods record what they do. They return undefined instead of throwing. */
  wrap(v) {
    if (Array.isArray(v)) return v.map(i => this.wrap(i));
    if (v && Object.getPrototypeOf(v) === Object.prototype) return Object.fromEntries(Object.entries(v).map(([k, w]) => [k, this.wrap(w)]));
    if (!isEntity(v)) return v;
    if (this.proxies.has(v)) return this.proxies.get(v);
    const run = this, name = this.nameOf(v);
    const proxy = new Proxy(v, {
      get(target, key) {
        if (key === REAL) return target;
        const got = Reflect.get(target, key, target);
        if (typeof got !== 'function' || typeof key !== 'string' || ['on', 'once', 'off', 'emit', 'listenerCount'].includes(key)) return typeof got === 'function' ? got.bind(target) : got;
        return (...args) => run.call(`${name}.${key}(${brief(run, args)})`, () => got.apply(target, args.map(real)), MAKES[key]);
      },
      set(target, key, value) { target[key] = value; return true; },
    });
    this.proxies.set(v, proxy);
    this.look(proxy);
    return proxy;
  }

  /**
   * Does something and records its result under `what`. What it `makes` is numbered even if it fails, so
   * that everything after it has the same name on both sides.
   */
  call(what, f, makes) {
    const name = makes && this.newName(makes);
    if (makes) (this.promised[makes] ??= []).push(name);
    const failed = e => { if (makes) this.promised[makes] = this.promised[makes].filter(n => n !== name); this.note(what, e); return undefined; };
    const done = v => {
      const fresh = isEntity(v) && !this.proxies.has(v);
      this.note(what, v);
      return fresh || typeof v === 'object' ? this.wrap(v) : v;
    };
    let got;
    try { got = f(); } catch (e) { return failed(e); }
    return typeof got?.then === 'function' ? got.then(done, failed) : done(got);
  }

  async worker(settings = {}) {
    const w = await this.call(`createWorker(${brief(this, [settings])})`, () => this.lib.createWorker({ logLevel: 'none', workerBin: this.bin, ...settings }), 'worker');
    if (w) this.ends.push(() => real(w).close());
    return w;
  }

  /** A worker with a router for every codec. */
  async router(mediaCodecs = CODECS) { return (await this.worker()).createRouter({ mediaCodecs }); }

  get real() { return real; }
  get codecs() { return CODECS; }
  async sleep(ms) { await W.sleep(ms); this.step++; }
  /** Waits until something holds, or for `ms` at most, and then a little longer for what follows. */
  async until(f, ms = 3000) {
    for (const end = Date.now() + ms; !f() && Date.now() < end;) await W.sleep(20);
    await this.sleep(150);
  }

  async socket(name, type = 'udp4', ip = type === 'udp4' ? '127.0.0.1' : '::1') {
    const s = dgram.createSocket(type);
    await new Promise(ok => s.bind(0, ip, ok));
    s.on('error', () => {});
    this.ends.push(() => { try { s.close(); } catch {} });
    s.port = s.address().port;
    if (name) s.on('message', b => this.arrived(name, b));
    return s;
  }

  arrived(name, b) {
    if (!this.sinks.has(name)) this.sinks.set(name, { rtp: [], rtcp: [], firsts: new Map(), last: new Map(), other: [] });
    const k = this.sinks.get(name);
    b = Buffer.from(b);
    if (b.length > 1 && b[0] >> 6 === 2) (b[1] >= 192 && b[1] <= 223 ? k.rtcp : k.rtp).push(b); else k.other.push(b);
  }

  /** Records what reached every peer since the last time. */
  heard({ rtcp = true } = {}) {
    for (const [name, k] of this.sinks) {
      const by = new Map();
      for (const b of k.rtp) { const text = describeRtp(this, k, b), ssrc = text.split(' ')[0]; by.set(ssrc, [...(by.get(ssrc) ?? []), text.slice(ssrc.length + 1)]); }
      for (const [ssrc, list] of [...by].sort()) this.note(`${name} hears ${ssrc}`, list);
      if (rtcp && k.rtcp.length) {
        const all = describeRtcp(this, k, k.rtcp);
        const asked = Object.fromEntries(Object.entries(all).filter(([what]) => /^(PLI|FIR)/.test(what)));
        if (this.reports) this.note(`${name} hears RTCP`, all); else if (Object.keys(asked).length) this.note(`${name} is asked for key frames`, asked);
      }
      if (k.other.length) this.note(`${name} hears something else`, `${k.other.length > 0}`);
      k.rtp = []; k.other = [];
      if (rtcp) k.rtcp = [];
    }
  }

  /** Forgets what reached the peers so far. */
  deaf() { for (const k of this.sinks.values()) { k.rtp = []; k.rtcp = []; k.other = []; } }

  /** A plain transport with a peer that receives, by default without bandwidth estimation. */
  async sink(router, name, options = {}) {
    const t = await router.createPlainTransport({ listenInfo: UDP, enableBwe: false, ...options });
    const s = await this.socket(name);
    await t.connect({ ip: '127.0.0.1', port: s.port });
    return Object.assign(t, { peer: { socket: s, port: t.tuple.localPort, send: b => s.send(b, t.tuple.localPort, '127.0.0.1') } });
  }

  /** One of wire.cjs's streams whose packets say when they were really sent. */
  feed(...args) {
    const now = () => { const b = Buffer.alloc(4); b.writeUInt32BE(Math.floor(performance.now() * 262.144) & 0xffffff); return b.subarray(1); };
    return Object.assign(W.feed(...args), { now });
  }

  /** A peer on a plain transport that publishes one stream made by wire.cjs. */
  async source(router, codec, mode = 'simple', by = 'ssrc', { change = o => o, transport, direct, noTwcc = true } = {}) {
    const r = new W.Random(this.r.u32());
    const f = this.feed(r, codec, mode, by, noTwcc);
    const x = { f, r };
    x.transport = transport ?? (direct ? await router.createDirectTransport() : await router.createPlainTransport({ listenInfo: UDP, comedia: true, enableBwe: !noTwcc }));
    x.producer = await x.transport.produce(change(f.options));
    if (!direct) {
      x.socket = transport?.peerOf ?? await this.socket(`source ${codec}`);
      x.transport.peerOf = x.socket;
    }
    x.send = b => (direct ? real(x.producer).send(b) : x.socket.send(b, x.transport.tuple.localPort, '127.0.0.1'));
    x.report = (s, at, ts) => {
      const b = W.rtcp(200, 0, Buffer.concat([W.u32(s.ssrc), W.u32(3_900_000_000 + Math.floor(at)), W.u32(Math.floor(at % 1 * 2 ** 32)), W.u32(ts), W.u32(1), W.u32(1000)]));
      if (direct) real(x.transport).sendRtcp(b); else x.socket.send(b, (x.transport.rtcpTuple ?? x.transport.tuple).localPort, '127.0.0.1');
    };
    /** Sends `n` frames of every stream, or of those in `only`. `edit` may change or drop a packet. */
    x.reports = true;
    /** Whether it sends a key frame when asked for one. */
    x.answers = false;
    const asked = new Set();
    if (!direct) x.socket.on('message', b => { for (let at = 0; at + 12 <= b.length; at += 4 + 4 * b.readUInt16BE(at + 2)) if (b[at + 1] === 206 && (b[at] & 31) === 1) asked.add(b.readUInt32BE(at + 8)); });
    let round = 0;
    x.play = async (n, { every = 20, key = false, only, edit = b => b } = {}) => {
      for (let i = 0; i < n; i++, round++) {
        for (const [j, s] of f.streams.entries()) {
          const step = f.audio ? 960 : 3000;
          if (only && !only.includes(j)) { s.ts = (s.ts + step) >>> 0; continue; }
          // Reports tell how the clocks of the streams relate. Without them theirs never changes layers.
          if (x.reports && round % 10 === 0) x.report(s, round * step / (f.audio ? 48_000 : 90_000), (s.ts + step) >>> 0);
          const wanted = x.answers && asked.delete(s.ssrc);
          for (const b of W.frame(r, f, s, wanted || (key && i === 0))) { const e = edit(b, i, j, s); if (e) x.send(e); }
        }
        await W.sleep(every);
      }
      await this.sleep(60);
    };
    return x;
  }
}

const UDP = { protocol: 'udp', ip: '127.0.0.1' };
const CODECS = [
  ...W.MEDIA,
  { kind: 'audio', mimeType: 'audio/multiopus', clockRate: 48000, channels: 6, parameters: { useinbandfec: 1, channel_mapping: '0,4,1,2,3,5', num_streams: 4, coupled_streams: 2 } },
  { kind: 'audio', mimeType: 'audio/PCMU', clockRate: 8000 },
  { kind: 'audio', mimeType: 'audio/telephone-event', clockRate: 8000 },
];

/** What each method makes. */
const MAKES = {
  createWebRtcServer: 'webRtcServer', createRouter: 'router', createWebRtcTransport: 'webRtcTransport', createPlainTransport: 'plainTransport', createPipeTransport: 'pipeTransport', createDirectTransport: 'directTransport',
  createAudioLevelObserver: 'audioLevelObserver', createActiveSpeakerObserver: 'activeSpeakerObserver', produce: 'producer', consume: 'consumer', produceData: 'dataProducer', consumeData: 'dataConsumer',
};
const EVENTS = [
  'close', 'died', 'subprocessclose', 'newwebrtcserver', 'newrouter', 'workerclose', 'webrtctransporthandled', 'webrtctransportunhandled', 'newtransport', 'newrtpobserver', 'routerclose', 'listenserverclose', 'trace',
  'newproducer', 'newconsumer', 'newdataproducer', 'newdataconsumer', 'icestatechange', 'iceselectedtuplechange', 'dtlsstatechange', 'sctpstatechange', 'tuple', 'rtcptuple', 'rtcp', 'transportclose', 'score',
  'videoorientationchange', 'pause', 'resume', 'producerclose', 'producerpause', 'producerresume', 'layerschange', 'rtp', 'dataproducerclose', 'dataproducerpause', 'dataproducerresume', 'message', 'sctpsendbufferfull',
  'bufferedamountlow', 'dominantspeaker', 'volumes', 'silence', 'addproducer', 'removeproducer', 'listenererror',
];

// ---- Packets as text.

/**
 * One RTP packet. Numbers are told as steps from the packet before of the same SSRC, so that one packet
 * more or less does not make all that follow it differ.
 */
function describeRtp(x, k, b) {
  if (b.length < 12) return `${b.length} bytes`;
  const ssrc = b.readUInt32BE(8), seq = b.readUInt16BE(2), ts = b.readUInt32BE(4);
  const step = (what, now, bits) => {
    const key = `${ssrc} ${what}`, was = k.last.get(key), half = 2 ** (bits - 1);
    k.last.set(key, now);
    let by = was === undefined ? 0 : ((now - was + 3 * half) % (2 * half)) - half;
    // Clocks of different streams only fit to within a tick or two.
    if (what === 'ts' && Math.abs(by) > 20) by = Math.round(by / 10) * 10;
    return `${by < 0 ? '' : '+'}${by}`;
  };
  if (!k.firsts.has(ssrc)) k.firsts.set(ssrc, seq);
  let at = 12 + 4 * (b[0] & 15);
  const exts = [];
  let numbers = '';
  if (b[0] & 16) {
    const two = b.readUInt16BE(at) !== 0xbede, end = at + 4 + 4 * b.readUInt16BE(at + 2);
    for (at += 4; at < end;) {
      if (b[at] === 0) { at++; continue; }
      const id = two ? b[at] : b[at] >> 4, n = two ? b[at + 1] : (b[at] & 15) + 1;
      at += two ? 2 : 1;
      const v = b.subarray(at, at + n);
      at += n;
      // Theirs leaves the name that another consumer or the producer has on what goes through a pipe.
      if (id === 1) { if (!x.pipes.has(ssrc)) exts.push(`mid=${v}`); }
      // The absolute capture time, which theirs pads.
      else if (id === 9) exts.push(`9=${v.subarray(0, 8).toString('hex')}`);
      // Of the dependency descriptor only the template and the frame, for ours also adapts the rest to the
      // layers. Where the numbers of both begin is up to the worker; a structure says it for templates.
      else if ((id === 8 || id === 7) && n >= 3) {
        const key = `${ssrc} templates`;
        if (n >= 5 && v[3] & 0x80) k.last.set(key, (v[3] & 7) << 3 | v[4] >> 5);
        exts.push(`dd=${v[0] >> 6}/${(v[0] - (k.last.get(key) ?? 0)) & 63}`);
        numbers += ` frame${step('frame', v.readUInt16BE(1), 16)}`;
      }
      else if (id === 4) { if (x.stamps) exts.push('time'); }
      else if (id === 5 && n === 2) { if (x.stamps) exts.push(`twcc${step('twcc', v.readUInt16BE(0), 16)}`); }
      else exts.push(`${id}=${v.toString('hex')}`);
    }
    at = end;
  }
  let body = b.subarray(at), more = '';
  const repaired = x.repairs.get(ssrc);
  if (repaired && body.length >= 2) {
    const top = k.last.get(`${repaired} seq`) ?? 0;
    more = ` repeats ${((body.readUInt16BE(0) - top + 98304) & 0xffff) - 32768}`;
    body = body.subarray(2);
  } else if (/vp8/i.test(x.formats.get(ssrc)) && body.length > 4 && body[0] & 0x80 && body[1] & 0x80 && body[2] & 0x80) {
    // Where picture numbers begin is up to the worker.
    const x8 = body[1], tl0 = x8 & 0x40 ? body[4] : undefined;
    more = ` pid${step('pid', body.readUInt16BE(2) & 0x7fff, 15)}${tl0 === undefined ? '' : ` tl0${step('tl0', tl0, 8)}`}`;
    body = Buffer.concat([body.subarray(0, 2), body.subarray(tl0 === undefined ? 4 : 5)]);
  } else if (/vp9/i.test(x.formats.get(ssrc)) && body.length > 5 && (body[0] & 0xb0) === 0xa0 && body[1] & 0x80) {
    // The same, for layers that do not have flexible references.
    more = ` pid${step('pid', body.readUInt16BE(1) & 0x7fff, 15)} tl0${step('tl0', body[4], 8)}`;
    body = Buffer.concat([body.subarray(0, 1), body.subarray(3, 4), body.subarray(5)]);
  }
  return `${ssrc} seq${step('seq', seq, 16)} t${step('ts', ts, 32)} pt=${b[1] & 127}${b[1] & 128 ? ' M' : ''}${b[0] & 32 ? ' padded' : ''} [${exts.sort().join(' ')}]${numbers}${more} ${body.length}B ${body.subarray(0, 8).toString('hex')} ${crypto.createHash('sha1').update(body).digest('hex').slice(0, 6)}`;
}

/** What kinds of RTCP came, about how often, and the last of each. */
function describeRtcp(x, k, list) {
  const out = {}, shapes = new Set();
  const add = (what, detail) => { out[what] = { count: (out[what]?.count ?? 0) + 1, ...detail }; };
  for (const b of list) {
    const shape = [];
    for (let at = 0; at + 4 <= b.length;) {
      const count = b[at] & 31, kind = b[at + 1], end = at + 4 + 4 * b.readUInt16BE(at + 2), c = b.subarray(at + 4, end);
      const blocks = from => Array.from({ length: count }, (_, i) => c.subarray(from + 24 * i, from + 24 * i + 24)).filter(p => p.length === 24)
        .map(p => { const highest = p.readUInt32BE(8); return { ssrc: p.readUInt32BE(0), lost: p.readUIntBE(5, 3), highest: near(highest & 0xffff, 0, 100), cycles: highest >>> 16, jitter: near(p.readUInt32BE(12), 0.5, 900) }; });
      if (kind === 200) { shape.push('SR'); add(`SR ${c.readUInt32BE(0)}`, { packets: near(c.readUInt32BE(16), 0.3, 3), octets: near(c.readUInt32BE(20), 0.3, 200), blocks: blocks(24) }); }
      else if (kind === 201) { shape.push('RR'); for (const { ssrc, ...rest } of blocks(4)) add(`RR about ${ssrc}`, rest); }
      else if (kind === 202) { shape.push('SDES'); add(`SDES ${c.readUInt32BE(0)}`, { cname: c.subarray(6, 6 + c[5]).toString() }); }
      else if (kind === 203) { shape.push('BYE'); add(`BYE ${c.readUInt32BE(0)}`, {}); }
      else if (kind === 205 && count === 1) { shape.push('NACK'); add(`NACK ${c.readUInt32BE(4)}`, {}); }
      else if (kind === 205 && count === 15) { shape.push('TWCC'); add('TWCC', {}); }
      else if (kind === 206 && count === 1) { shape.push('PLI'); add(`PLI ${c.readUInt32BE(4)}`, {}); }
      else if (kind === 206 && count === 4) { shape.push('FIR'); add(`FIR ${c.readUInt32BE(8)}`, { number: c[12] }); }
      else if (kind === 206 && count === 15) { shape.push('REMB'); add('REMB', { ssrcs: c[12] }); }
      else if (kind === 207) {
        for (let p = 4; p + 4 <= c.length; p += 4 + 4 * c.readUInt16BE(p + 2)) { const name = { 4: 'XR clock', 5: 'XR answer' }[c[p]] ?? `XR ${c[p]}`; shape.push(name); add(name, {}); }
      } else { shape.push(`${kind}/${count}`); add(`${kind}/${count}`, {}); }
      if (end <= at) break;
      at = end;
    }
    shapes.add(shape.filter((s, i) => s !== shape[i - 1]).join('+'));
  }
  for (const v of Object.values(out)) v.count = near(v.count, 0.3, 2);
  return { ...Object.fromEntries(Object.entries(out).sort(([a], [b]) => (a < b ? -1 : 1))), shapes: [...shapes].sort() };
}

// ---- One side: runs scripts against one worker.

async function record() {
  const [, , , modules, bin, baseText, atOnce, names] = process.argv;
  const base = Number(baseText);
  const dir = path.resolve(modules, 'mediasoup');
  const lib = require(dir);
  const utils = require(path.join(dir, 'node/lib/utils.js'));
  const next = () => { const x = context.getStore(); return x ? ++x.ids : 0; };
  const uuid = utils.generateUUIDv4, number = utils.generateRandomNumber;
  utils.generateUUIDv4 = () => { const n = next(); return n ? `${n.toString(16).padStart(8, '0')}-0000-4000-8000-000000000000` : uuid(); };
  utils.generateRandomNumber = () => { const n = next(); return n ? 100_000_000 + n * 1_000 : number(); };
  const scenarios = require('./scenarios.cjs');
  const queue = names.split(',');
  await Promise.all(Array.from({ length: Number(atOnce) }, async (_, lane) => {
    for (;;) {
      const name = queue.shift();
      if (!name) return;
      const x = new Run(lib, path.resolve(bin), base + lane * PORTS, name);
      let late;
      const script = context.run(x, () => scenarios[name](x)).catch(e => x.note('the script failed', `${e.stack.split('\n').slice(0, 4).join(' ')}`));
      await Promise.race([script, new Promise(ok => { late = setTimeout(() => { x.note('the script took too long'); ok(); }, TIMEOUT_MS); })]);
      clearTimeout(late);
      x.hush = true;
      for (const end of x.ends.reverse()) end();
      await new Promise(ok => process.send({ name, entries: x.entries }, ok));
    }
  }));
  process.disconnect();
  setTimeout(() => process.exit(0), 200);
}

// ---- Comparing.

const isNear = v => v && typeof v === 'object' && 'near' in v && 'plus' in v;
const show = v => (isNear(v) ? `about ${Math.round(v.near)}` : v === undefined ? 'nothing' : typeof v === 'string' ? v : JSON.stringify(v, (k, w) => (isNear(w) ? `about ${Math.round(w.near)}` : w)));
const same = (a, b) => !differences(a, b, '', 1).length;

/** Pairs up two lists in order, as `[a, b]` with undefined for what only one has. */
function align(a, b, score) {
  const n = a.length, m = b.length;
  const best = Array.from({ length: n + 1 }, () => new Float64Array(m + 1));
  const s = (i, j) => score(a[i], b[j]);
  const memo = Array.from({ length: n }, (_, i) => Float64Array.from({ length: m }, (_, j) => s(i, j)));
  for (let i = n - 1; i >= 0; i--) for (let j = m - 1; j >= 0; j--) best[i][j] = Math.max(best[i + 1][j], best[i][j + 1], memo[i][j] > 0 ? memo[i][j] + best[i + 1][j + 1] : 0);
  const out = [];
  let i = 0, j = 0;
  while (i < n || j < m) {
    if (i < n && j < m && memo[i][j] > 0 && best[i][j] === memo[i][j] + best[i + 1][j + 1]) out.push([a[i++], b[j++]]);
    else if (j >= m || (i < n && best[i][j] === best[i + 1][j])) out.push([a[i++], undefined]);
    else out.push([undefined, b[j++]]);
  }
  return out;
}

/** Where two values differ, as `{ at, theirs, ours }`, `most` of them at most. */
function differences(a, b, at = '', most = Infinity) {
  if (a === b) return [];
  const one = [{ at, theirs: a, ours: b }];
  if (isNear(a) && isNear(b)) return Math.abs(a.near - b.near) <= a.plus + a.by * Math.max(Math.abs(a.near), Math.abs(b.near)) ? [] : one;
  // Scores have no definition beyond 0 for dead and 10 for perfect.
  if (a > 0 && b > 0 && /score(s\[\d+\])?$/i.test(at) && Math.abs(a - b) <= 3) return [];
  if (!a || !b || typeof a !== 'object' || typeof b !== 'object' || Array.isArray(a) !== Array.isArray(b) || isNear(a) || isNear(b)) return one;
  const out = [];
  if (Array.isArray(a) && a.concat(b).every(v => typeof v === 'string') && a.length + b.length > 8) {
    if (a.length === b.length && a.every((v, i) => v === b[i])) return [];
    if (most === 1) return one;
    const lines = align(a, b, (p, q) => (p === q ? 1 : 0)).filter(([p, q]) => p !== q);
    return [{ at: `${at} (${a.length} theirs, ${b.length} ours)`, theirs: lines.filter(l => l[0]).map(l => l[0]), ours: lines.filter(l => l[1]).map(l => l[1]) }];
  }
  const keys = Array.isArray(a) ? Array.from({ length: Math.max(a.length, b.length) }, (_, i) => i) : [...new Set([...Object.keys(a), ...Object.keys(b)])];
  for (const k of keys) {
    out.push(...differences(a[k], b[k], Array.isArray(a) ? `${at}[${k}]` : `${at}.${k}`, most));
    if (out.length >= most) return out;
  }
  return out;
}

/** Events that come and go by themselves, at any time. */
const RESTLESS = / emits (score|layerschange|videoorientationchange)$/;
/** Events in an order of their own, that waits for a peer and not for the script. */
const STATES = /^(.* emits )(ice|dtls|sctp)(state|tuple)/;

/**
 * Whose entry it is. Only the events of one object, and the calls on it, have an order worth comparing.
 * An event and an answer in the same read reach the script in an order that means nothing.
 */
const owner = e => (RESTLESS.test(e.what) ? e.what : STATES.exec(e.what)?.slice(0, 3).join('') ?? /^[a-zA-Z]+\d+(\.observer)?( emits)?(?=[. ]|$)/.exec(e.what)?.[0] ?? /^(.+) (hears|is asked)/.exec(e.what)?.[1] ?? '');

/** Of what goes up and down by itself only the last before the script goes on, for how it got there is chance. */
function settled(entries) {
  const last = new Map(), told = new Map();
  for (const e of entries) if (RESTLESS.test(e.what)) last.set(`${e.step} ${e.what}`, e);
  return entries.filter(e => {
    if (!RESTLESS.test(e.what)) return true;
    if (last.get(`${e.step} ${e.what}`) !== e || (told.has(e.what) && same(told.get(e.what), e.value))) return false;
    told.set(e.what, e.value);
    return true;
  });
}

function compare(theirs, ours) {
  const lists = [theirs, ours].map(settled).map(l => {
    const by = new Map();
    for (const [i, e] of l.entries()) if (!/^the script /.test(e.what)) by.set(owner(e), [...(by.get(owner(e)) ?? []), { ...e, i }]);
    return by;
  });
  const out = [];
  for (const who of new Set([...lists[0].keys(), ...lists[1].keys()])) {
    for (const [a, b] of align(lists[0].get(who) ?? [], lists[1].get(who) ?? [], (p, q) => (p.what !== q.what ? 0 : same(p.value, q.value) ? 3 : 1))) {
      const i = (a ?? b).i;
      if (!a) out.push({ i, at: b.what, only: 'ours', ours: b.value });
      else if (!b) out.push({ i, at: a.what, only: 'theirs', theirs: a.value });
      else out.push(...differences(a.value, b.value).map(d => ({ ...d, i, at: a.what + d.at })));
    }
  }
  return out.sort((p, q) => p.i - q.i);
}

function print(d) {
  const list = (v, sign) => v.slice(0, 6).map(l => `      ${sign} ${l}`).concat(v.length > 6 ? [`      ${sign} and ${v.length - 6} more`] : []);
  if (d.only) return [`  only ${d.only}: ${d.at}${d[d.only] === undefined ? '' : ` → ${show(d[d.only]).slice(0, 400)}`}`];
  if (Array.isArray(d.theirs) && Array.isArray(d.ours)) return [`  ${d.at}`, ...list(d.theirs.map(show), 'theirs'), ...list(d.ours.map(show), 'ours  ')];
  return [`  ${d.at}`, `      theirs ${show(d.theirs).slice(0, 400)}`, `      ours   ${show(d.ours).slice(0, 400)}`];
}

async function main() {
  const [, , modules, theirs, ours, pattern = '.'] = process.argv;
  if (!ours) { console.error('usage: node tools/compare.cjs <node_modules> <their worker> <our worker> [scenario pattern]'); process.exit(2); }
  const names = Object.keys(require('./scenarios.cjs')).filter(n => new RegExp(pattern).test(n));
  /** Records some scenarios on both sides at once. Returns two maps of entries by name. */
  const both = (some, atOnce) => {
    // Below what systems and workers pick by themselves.
    const base = 2_000 + crypto.randomInt(60) * PORTS;
    return Promise.all([theirs, ours].map((bin, i) => new Promise((ok, no) => {
      const got = new Map();
      const child = childProcess.fork(__filename, ['--record', modules, bin, String(base + i * 10 * PORTS), String(atOnce), some.join(',')], { env: { ...process.env, DEBUG: process.env.DEBUG ?? '' } });
      child.on('message', m => { got.set(m.name, m.entries); if (process.stderr.isTTY) process.stderr.write(`\r${i ? 'ours' : 'theirs'}: ${got.size}/${some.length}  `); });
      child.on('exit', code => (got.size === some.length ? ok(got) : no(new Error(`the ${i ? 'our' : 'their'} side ended early with code ${code}: ${some.filter(n => !got.has(n))}`))));
    })));
  };
  const used = new Set(), found = new Map(), chance = [];
  let left = names;
  for (let round = 0; round < ROUNDS && left.length; round++) {
    const [a, b] = await both(left, round ? 1 : process.env.AT_ONCE ?? 4);
    if (process.stderr.isTTY) process.stderr.write('\r                              \r');
    if (process.env.RAW) {
      for (const name of names) for (const [who, got] of [['theirs', a], ['ours', b]]) for (const e of got.get(name)) console.log(`${name} ${who}: ${e.what} → ${show(e.value)}`);
      return;
    }
    for (const name of left) {
      const now = judge(name, a.get(name), b.get(name), used);
      if (round && !now.bad) chance.push(`${name}: ${found.get(name).bad}`);
      found.set(name, now);
    }
    left = left.filter(name => found.get(name).bad);
  }
  let bad = 0, fine = 0;
  for (const [name, now] of found) {
    bad += now.bad;
    fine += now.fine;
    if (now.lines.length) console.log([name, ...now.lines].join('\n'));
  }
  if (pattern === '.') for (const w of require('./allowed.cjs').allowed) if (!used.has(w)) console.log(`not needed this time: ${w.why}`);
  for (const text of chance) console.log(`differences that did not come back in ${text}`);
  console.log(`${names.length} scenarios, ${bad} differences, ${fine} allowed`);
  process.exit(bad ? 1 : 0);
}

/** Compares two records of a scenario. Notes in `used` which allowances it took. */
function judge(name, theirs, ours, used) {
  const { allowed } = require('./allowed.cjs');
  const lines = [];
  let bad = 0, fine = 0;
  // A script that fails alike on both sides has compared nothing after that point.
  for (const [who, got] of [['theirs', theirs], ['ours', ours]]) for (const e of got) if (/^the script /.test(e.what)) { bad++; lines.push(`  ${who}: ${e.what} ${show(e.value ?? '')}`); }
  const holds = (w, d) => { try { return w.when(d.theirs, d.ours); } catch { return false; } };
  const rule = d => allowed.find(w => (!w.in || w.in.test(name)) && w.at.test(d.at) && (!w.only || w.only === d.only) && (!w.when || holds(w, d)));
  const all = compare(theirs, ours);
  // What only one side made because of an allowed difference, by name and by id.
  const extra = new Map();
  for (const d of all) {
    const made = /^<(\w+)>$/.exec(typeof d.theirs === 'string' && typeof d.ours === 'string' ? [d.theirs, d.ours].find(v => v[0] === '<') : '')?.[1];
    const why = made && rule(d);
    if (!why) continue;
    extra.set(made, why);
    for (const e of [...theirs, ...ours]) if (e.what === made && e.value.id) extra.set(e.value.id, why);
  }
  const belongs = d => {
    const text = `${d.at} ${show(d.theirs)} ${show(d.ours)}`;
    return d.theirs === undefined || d.ours === undefined ? [...extra].find(([k]) => new RegExp(`(^|\\W)${k}($|\\W)`).test(text))?.[1] : undefined;
  };
  for (const d of all) {
    const why = rule(d) ?? belongs(d);
    if (why) { used.add(why); fine++; if (process.env.ALL) lines.push(...print(d), `      allowed: ${why.why}`); } else { bad++; lines.push(...print(d)); }
  }
  return { lines, bad, fine };
}

(process.argv[2] === '--record' ? record() : main()).catch(e => { console.error(e); process.exit(3); });
