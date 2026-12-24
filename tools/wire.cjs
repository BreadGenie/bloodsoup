// Builds the packets a peer can send, good and bad, for the tools that attack or load a worker.
// Everything random comes from a seeded generator, so a run can be repeated.
const crypto = require('node:crypto');
const fs = require('node:fs');

class Random {
  constructor(seed) { this.s = [seed >>> 0 || 1, 0x9e3779b9, 0x243f6a88, 0xb7e15162]; for (let i = 0; i < 20; i++) this.u32(); }
  u32() {
    const s = this.s;
    let t = s[3];
    t ^= t << 11; t ^= t >>> 8;
    s[3] = s[2]; s[2] = s[1]; s[1] = s[0];
    t ^= s[0]; t ^= s[0] >>> 19;
    return (s[0] = t) >>> 0;
  }
  below(n) { return this.u32() % n; }
  chance(p) { return this.u32() < p * 0x100000000; }
  pick(list) { return list[this.below(list.length)]; }
  bytes(n) { const b = Buffer.allocUnsafe(n); for (let i = 0; i < n; i++) b[i] = this.u32() >>> 11; return b; }
}

const table = poly => Uint32Array.from({ length: 256 }, (_, i) => { for (let k = 0; k < 8; k++) i = i & 1 ? (i >>> 1) ^ poly : i >>> 1; return i >>> 0; });
const CRC32 = table(0xedb88320), CRC32C = table(0x82f63b78);
const crc = (t, b) => { let c = ~0; for (let i = 0; i < b.length; i++) c = t[(c ^ b[i]) & 255] ^ (c >>> 8); return ~c >>> 0; };
const u16 = v => Buffer.from([v >> 8 & 255, v & 255]);
const u32 = v => { const b = Buffer.allocUnsafe(4); b.writeUInt32BE(v >>> 0); return b; };
const pad4 = b => (b.length % 4 ? Buffer.concat([b, Buffer.alloc(4 - b.length % 4)]) : b);

// STUN (RFC 8489).

const attribute = (id, value) => Buffer.concat([u16(id), u16(value.length), pad4(value)]);

/** A connectivity check as a browser sends it, signed with the transport's password. */
function stunRequest({ ufrag, pwd, id, nominate = true, extra = [] }) {
  const attrs = [attribute(0x0006, Buffer.from(`${ufrag}:peer`)), attribute(0x0024, u32(0x6e7f00ff)), attribute(0x802a, id.subarray(0, 8)), ...extra];
  if (nominate) attrs.push(attribute(0x0025, Buffer.alloc(0)));
  const body = Buffer.concat(attrs);
  const head = len => Buffer.concat([u16(1), u16(len), u32(0x2112a442), id.subarray(0, 12)]);
  const mac = crypto.createHmac('sha1', pwd).update(head(body.length + 24)).update(body).digest();
  const signed = Buffer.concat([body, attribute(0x0008, mac)]);
  const all = Buffer.concat([head(signed.length + 8), signed]);
  return Buffer.concat([all, attribute(0x8028, u32((crc(CRC32, all) ^ 0x5354554e) >>> 0))]);
}

// RTP (RFC 3550, RFC 8285).

/** `exts` is `[[id, bytes]]`; `extLen` and `padLen` override the truth. */
function rtp({ pt, seq, ts, ssrc, marker = false, csrcs = 0, exts = [], two = false, payload, pad = 0, padLen, extLen }) {
  const parts = [Buffer.from([0x80 | (pad ? 0x20 : 0) | (exts.length ? 0x10 : 0) | csrcs & 15, (marker ? 0x80 : 0) | pt & 127]), u16(seq & 0xffff), u32(ts), u32(ssrc), Buffer.alloc(4 * csrcs, 7)];
  if (exts.length) {
    const body = pad4(Buffer.concat(exts.flatMap(([id, v]) => (two ? [Buffer.from([id, v.length]), v] : [Buffer.from([id << 4 | (v.length - 1) & 15]), v]))));
    parts.push(u16(two ? 0x1000 : 0xbede), u16(extLen ?? body.length / 4), body);
  }
  parts.push(payload);
  if (pad) parts.push(Buffer.alloc(pad - 1), Buffer.from([padLen ?? pad]));
  return Buffer.concat(parts);
}

const rtx = (packet, seq, body) => rtp({ ...packet, payload: Buffer.concat([u16(seq & 0xffff), body]) });

/** One frame's payload descriptor and some bytes, plausible for the codec. */
function payload(r, codec, n, { key, first, last, pid = 0, tl0 = 0, temporal = 0, spatial = 0, apart = false }) {
  const body = r.bytes(n);
  const long = Buffer.from([0x80 | pid >> 8 & 127, pid & 255]);
  switch (codec) {
    case 'vp8': {
      if (body.length) body[0] = key ? body[0] & 0xfe : body[0] | 1;
      return Buffer.concat([Buffer.from([0x80 | (first ? 0x10 : 0), 0xf0]), long, Buffer.from([tl0 & 255, temporal << 6 | 0x20]), body]);
    }
    case 'vp9': {
      const ss = key && first && spatial === 0;
      const head = 0x80 | 0x20 | (key ? 0 : 0x40) | (first ? 8 : 0) | (last ? 4 : 0) | (ss ? 2 : 0) | (apart && !key ? 1 : 0);
      return Buffer.concat([Buffer.from([head]), long, Buffer.from([temporal << 5 | 0x10 | spatial << 1 | (spatial && !(apart && !key) ? 1 : 0), tl0 & 255]), ss ? Buffer.from([2 << 5 | 0x08, 1, 0x04, 0x01]) : Buffer.alloc(0), body]);
    }
    case 'h264': {
      if (key && first) return Buffer.concat([Buffer.from([0x78]), u16(4), Buffer.from([0x67, 1, 2, 3]), u16(2), Buffer.from([0x68, 1]), u16(1 + body.length), Buffer.from([0x65]), body]);
      return Buffer.concat([Buffer.from([0x7c, (first ? 0x80 : 0) | (last ? 0x40 : 0) | (key ? 5 : 1)]), body]);
    }
    case 'av1': return Buffer.concat([Buffer.from([(first ? 0 : 0x80) | (last ? 0 : 0x40) | (key && first ? 8 : 0) | 0x10]), body]);
    default: return body;
  }
}

class Bits {
  constructor() { this.list = []; }
  put(n, v) { for (let i = n - 1; i >= 0; i--) this.list.push(Math.floor(v / 2 ** i) & 1); return this; }
  /** The AV1 specification's ns(n). */
  ns(n, v) {
    const w = 32 - Math.clz32(n), m = 2 ** w - n;
    return v < m ? this.put(w - 1, v) : this.put(w, v + m);
  }
  bytes() { const b = Buffer.alloc(Math.ceil(this.list.length / 8)); this.list.forEach((x, i) => { b[i >> 3] |= x << (7 - i % 8); }); return b; }
}

/**
 * A dependency descriptor for `spatial` x `temporal` layers; `structure` adds the templates. Each
 * spatial layer has one for its key frames, which are `fresh`, and then one for each temporal layer.
 */
function descriptor(r, { first, last, frame, spatial = 1, temporal = 1, layer = [0, 0], fresh = false, structure = false, offset = 0, wild = false }) {
  const each = temporal + 1, reach = temporal > 2 ? 4 : temporal;
  const b = new Bits();
  b.put(1, first).put(1, last).put(6, (offset + layer[0] * each + (fresh ? 0 : 1 + layer[1])) & 63).put(16, frame & 0xffff);
  const custom = wild ? r.below(16) : 0;
  if (!structure && !custom) return b.bytes();
  const targets = spatial * temporal, count = spatial * each;
  b.put(1, structure).put(1, custom >> 3 & 1).put(1, custom >> 2 & 1).put(1, custom >> 1 & 1).put(1, custom & 1);
  if (structure) {
    b.put(6, offset).put(5, targets - 1);
    for (let i = 1; i < count; i++) b.put(2, i % each === 0 ? 2 : i % each === 1 ? 0 : 1);
    b.put(2, 3);
    for (let i = 0; i < count; i++) for (let j = 0; j < targets; j++) {
      const inside = Math.floor(i / each) <= Math.floor(j / temporal) && Math.max(i % each - 1, 0) <= j % temporal;
      b.put(2, inside ? (wild ? r.below(4) : 2) : 0);
    }
    for (let i = 0; i < count; i++) {
      // Of an earlier picture, and of the layer below in this one.
      const t = i % each - 1;
      if (t >= 0) b.put(1, 1).put(4, Math.min(16, spatial * (t === 0 ? reach : reach >> t)) - 1);
      if (i >= each) b.put(1, 1).put(4, 0);
      b.put(1, 0);
    }
    const chains = wild ? r.below(targets + 1) : spatial;
    b.ns(targets + 1, chains);
    if (chains) { for (let j = 0; j < targets; j++) b.ns(chains, Math.min(chains - 1, Math.floor(j / temporal))); for (let i = 0; i < count * chains; i++) b.put(4, 1); }
    b.put(1, 1);
    for (let i = 0; i < spatial; i++) b.put(16, 320 << i).put(16, 180 << i);
  }
  if (custom & 8) b.put(targets, r.u32() % 2 ** targets);
  if (custom & 4) for (let j = 0; j < targets; j++) b.put(2, r.below(4));
  if (custom & 2) { for (let k = r.below(4); k > 0; k--) { const n = 1 + r.below(3); b.put(2, n).put(4 * n, r.below(2 ** (4 * n))); } b.put(2, 0); }
  if (custom & 1) for (let j = 0; j < spatial; j++) b.put(8, r.below(256));
  return b.bytes();
}

// RTCP (RFC 3550, RFC 4585, RFC 5104, RFC 3611).

const rtcp = (kind, count, body, words = body.length / 4) => Buffer.concat([Buffer.from([0x80 | count & 31, kind]), u16(words), body]);
const block = (ssrc, r) => Buffer.concat([u32(ssrc), Buffer.from([r.below(256)]), r.bytes(19)]);
const RTCP = {
  sr: (r, ssrc, blocks = []) => rtcp(200, blocks.length, Buffer.concat([u32(ssrc), r.bytes(8), r.bytes(12), ...blocks.map(s => block(s, r))])),
  rr: (r, blocks = []) => rtcp(201, blocks.length, Buffer.concat([u32(1), ...blocks.map(s => block(s, r))])),
  nack: (ssrc, items) => rtcp(205, 1, Buffer.concat([u32(1), u32(ssrc), ...items.map(([pid, mask]) => Buffer.concat([u16(pid & 0xffff), u16(mask)]))])),
  pli: ssrc => rtcp(206, 1, Buffer.concat([u32(1), u32(ssrc)])),
  fir: (ssrc, n) => rtcp(206, 4, Buffer.concat([u32(1), u32(0), ...Array.from({ length: n }, (_, i) => Buffer.concat([u32(ssrc), Buffer.from([i & 255, 0, 0, 0])]))])),
  remb: (bps, ssrcs) => {
    let exp = 0;
    while (bps > 0x3ffff) { bps /= 2; exp++; }
    return rtcp(206, 15, Buffer.concat([u32(1), u32(0), Buffer.from('REMB'), u32((ssrcs.length << 24 | exp << 18 | Math.floor(bps)) >>> 0), ...ssrcs.map(u32)]));
  },
  twcc: (r, base, n, count) => {
    // Runs of small deltas, as if everything had arrived, or random chunks.
    const chunks = r.chance(0.7) ? [u16(1 << 13 | Math.min(n, 8191))] : Array.from({ length: Math.ceil(n / 7) }, () => u16(r.below(65536)));
    return rtcp(205, 15, pad4(Buffer.concat([u32(1), u32(r.u32()), u16(base & 0xffff), u16(n), u32((r.below(0x1000000) << 8 | count & 255) >>> 0), ...chunks, r.bytes(n)])));
  },
  xr: (r, asked) => rtcp(207, 0, Buffer.concat([u32(1), Buffer.from([4, 0, 0, 2]), r.bytes(8), Buffer.from([5, 0, 0, 3]), u32(r.u32()), u32(asked), u32(r.below(65536))])),
  bye: ssrc => rtcp(203, 1, u32(ssrc)),
  sdes: ssrc => rtcp(202, 1, pad4(Buffer.concat([u32(ssrc), Buffer.from([1, 4]), Buffer.from('peer'), Buffer.from([0])]))),
};

// SCTP (RFC 9260).

const chunk = (kind, flags, body, len = 4 + body.length) => Buffer.concat([Buffer.from([kind, flags]), u16(len), pad4(body)]);
function sctp(tag, chunks) {
  const b = Buffer.concat([u16(5000), u16(5000), u32(tag), u32(0), ...chunks]);
  b.writeUInt32LE(crc(CRC32C, b), 8);
  return b;
}
const sctpInit = (kind, tag, tsn, extra = [], streams = 65535) => chunk(kind, 0, Buffer.concat([u32(tag), u32(5_000_000), u16(streams), u16(streams), u32(tsn), Buffer.from([0xc0, 0, 0, 4, 0x80, 8, 0, 6, 0x82, 0xc0, 0, 0]), ...extra]));
const sctpData = (r, { tsn, stream, seq, ppid = 51, flags = 3, body }) => chunk(0, flags, Buffer.concat([u32(tsn), u16(stream), u16(seq & 0xffff), u32(ppid), body]));

/** One end of an association, whose packets go to `send`. */
const sctpEnd = (r, send) => ({ r, send, tag: 0, tsn: r.u32(), mine: 1 + r.below(0xfffffffe), seqs: new Map(), up: false, ups: 0 });

/** Enough of an SCTP endpoint to bring an association up and acknowledge about half of what comes. */
function answerSctp(x, d) {
  if (d.length < 16 || d[0] >> 6 !== 0 || d.readUInt16BE(0) !== 5000) return;
  for (let at = 12; at + 4 <= d.length;) {
    const kind = d[at], len = d.readUInt16BE(at + 2);
    if (len < 4) return;
    const c = d.subarray(at, at + len);
    if (kind === 1 && c.length >= 20) {
      x.tag = c.readUInt32BE(4);
      x.send(sctp(x.tag, [sctpInit(2, x.mine, x.tsn, [u16(7), u16(8), Buffer.from('cook')])]));
    } else if (kind === 2 && c.length >= 20) {
      x.tag = c.readUInt32BE(4);
      for (let p = 20; p + 4 <= c.length;) {
        const n = c.readUInt16BE(p + 2);
        if (n < 4) break;
        if (c.readUInt16BE(p) === 7) x.send(sctp(x.tag, [chunk(10, 0, c.subarray(p + 4, p + n))]));
        p += (n + 3) & ~3;
      }
    } else if (kind === 10) { x.send(sctp(x.tag, [chunk(11, 0, Buffer.alloc(0))])); x.up = true; x.ups++; }
    else if (kind === 11) { x.up = true; x.ups++; }
    else if (kind === 6 || kind === 14) x.up = false;
    else if (kind === 0 && c.length >= 16) { x.seen = c.readUInt32BE(4); if (x.r.chance(0.5)) x.send(sctp(x.tag, [chunk(3, 0, Buffer.concat([u32(x.seen), u32(1 << 20), u32(0)]))])); }
    at += (len + 3) & ~3;
  }
}

// SRTP with AES-GCM (RFC 7714) and the key derivation of RFC 3711.

function derive(key, salt, label, n) {
  const iv = Buffer.alloc(16);
  salt.copy(iv);
  iv[7] ^= label;
  return crypto.createCipheriv(`aes-${key.length * 8}-ctr`, key, iv).update(Buffer.alloc(n));
}

/** One direction of an SRTP session. `master` is the key followed by its 12-byte salt. */
class Srtp {
  constructor(master) {
    const n = master.length - 12;
    const key = master.subarray(0, n), salt = Buffer.concat([master.subarray(n), Buffer.alloc(2)]);
    this.cipher = `aes-${n * 8}-gcm`;
    [this.key, this.salt, this.rtcpKey, this.rtcpSalt] = [derive(key, salt, 0, n), derive(key, salt, 2, 12), derive(key, salt, 3, n), derive(key, salt, 5, 12)];
    this.index = 0;
  }
  static iv(salt, parts) { const iv = Buffer.concat(parts); for (let i = 0; i < 12; i++) iv[i] ^= salt[i]; return iv; }
  /** `index` is the extended sequence number. */
  seal(packet, index) {
    let at = 12 + 4 * (packet[0] & 15);
    if (packet[0] & 16) at += 4 + 4 * packet.readUInt16BE(at + 2);
    const iv = Srtp.iv(this.salt, [u16(0), packet.subarray(8, 12), u32(Math.floor(index / 65536)), u16(index & 0xffff)]);
    const c = crypto.createCipheriv(this.cipher, this.key, iv);
    c.setAAD(packet.subarray(0, at));
    return Buffer.concat([packet.subarray(0, at), c.update(packet.subarray(at)), c.final(), c.getAuthTag()]);
  }
  open(packet, index) {
    let at = 12 + 4 * (packet[0] & 15);
    if (packet[0] & 16) at += 4 + 4 * packet.readUInt16BE(at + 2);
    const iv = Srtp.iv(this.salt, [u16(0), packet.subarray(8, 12), u32(Math.floor(index / 65536)), u16(index & 0xffff)]);
    const d = crypto.createDecipheriv(this.cipher, this.key, iv);
    d.setAAD(packet.subarray(0, at));
    d.setAuthTag(packet.subarray(packet.length - 16));
    return Buffer.concat([packet.subarray(0, at), d.update(packet.subarray(at, packet.length - 16)), d.final()]);
  }
  sealRtcp(packet) {
    const word = u32((0x80000000 | ++this.index) >>> 0);
    const iv = Srtp.iv(this.rtcpSalt, [u16(0), packet.subarray(4, 8), u16(0), u32(this.index)]);
    const c = crypto.createCipheriv(this.cipher, this.rtcpKey, iv);
    c.setAAD(Buffer.concat([packet.subarray(0, 8), word]));
    return Buffer.concat([packet.subarray(0, 8), c.update(packet.subarray(8)), c.final(), c.getAuthTag(), word]);
  }
}

// DTLS (RFC 6347).

/** A ClientHello that offers what a browser does. */
function clientHello(r, { cookie = Buffer.alloc(0), seq = 0 } = {}) {
  const ext = (id, v) => Buffer.concat([u16(id), u16(v.length), v]);
  const exts = Buffer.concat([
    ext(10, Buffer.from([0, 4, 0, 29, 0, 23])), ext(11, Buffer.from([1, 0])), ext(13, Buffer.from([0, 4, 4, 3, 8, 4])),
    ext(14, Buffer.from([0, 4, 0, 7, 0, 1, 0])), ext(23, Buffer.alloc(0)), ext(0xff01, Buffer.from([0])),
  ]);
  const body = Buffer.concat([Buffer.from([0xfe, 0xfd]), r.bytes(32), Buffer.from([0, cookie.length]), cookie, u16(4), Buffer.from([0xc0, 0x2b, 0xc0, 0x2f]), Buffer.from([1, 0]), u16(exts.length), exts]);
  const u24 = v => Buffer.from([v >> 16 & 255, v >> 8 & 255, v & 255]);
  const shake = Buffer.concat([Buffer.from([1]), u24(body.length), u16(seq), u24(0), u24(body.length), body]);
  return record(22, seq, shake);
}
const record = (kind, seq, body, epoch = 0) => Buffer.concat([Buffer.from([kind, 0xfe, 0xfd]), u16(epoch), u16(0), u32(seq), u16(body.length), body]);

/** A few of the ways a packet can be wrong. */
function mutate(r, packet) {
  let b = Buffer.from(packet);
  for (let n = 1 + r.below(3); n > 0 && b.length; n--) {
    switch (r.below(9)) {
      case 0: b[r.below(b.length)] ^= 1 << r.below(8); break;
      case 1: b[r.below(b.length)] = r.u32(); break;
      case 2: b = b.subarray(0, r.below(b.length + 1)); break;
      case 3: b = Buffer.concat([b, r.bytes(r.below(40))]); break;
      case 4: if (b.length > 1) b.writeUInt16BE(r.pick([0, 1, 0xffff, 0x7fff, 0x8000, b.length, b.length - 4 & 0xffff]), r.below(b.length - 1)); break;
      case 5: { const at = r.below(b.length), n2 = r.below(9); b = Buffer.concat([b.subarray(0, at), b.subarray(Math.min(b.length, at + n2))]); break; }
      case 6: { const at = r.below(b.length); b = Buffer.concat([b.subarray(0, at), r.bytes(r.below(9)), b.subarray(at)]); break; }
      case 7: if (b.length > 3) b.writeUInt32BE(r.pick([0, 1, 0xffffffff, 0x7fffffff, 0x80000000]), r.below(b.length - 3)); break;
      default: b[Math.min(b.length - 1, r.below(24))] = r.u32();
    }
  }
  return b;
}

// Whole streams, as an application would publish them.

const URI = {
  1: 'urn:ietf:params:rtp-hdrext:sdes:mid', 2: 'urn:ietf:params:rtp-hdrext:sdes:rtp-stream-id', 3: 'urn:ietf:params:rtp-hdrext:sdes:repaired-rtp-stream-id',
  4: 'http://www.webrtc.org/experiments/rtp-hdrext/abs-send-time', 5: 'http://www.ietf.org/id/draft-holmer-rmcat-transport-wide-cc-extensions-01',
  6: 'urn:ietf:params:rtp-hdrext:ssrc-audio-level', 8: 'https://aomediacodec.github.io/av1-rtp-spec/#dependency-descriptor-rtp-header-extension',
  9: 'urn:3gpp:video-orientation',
};
const MEDIA = [
  { kind: 'audio', mimeType: 'audio/opus', clockRate: 48000, channels: 2 }, { kind: 'video', mimeType: 'video/VP8', clockRate: 90000 },
  { kind: 'video', mimeType: 'video/VP9', clockRate: 90000 }, { kind: 'video', mimeType: 'video/AV1', clockRate: 90000 },
  { kind: 'video', mimeType: 'video/H264', clockRate: 90000, parameters: { 'packetization-mode': 1, 'profile-level-id': '42e01f', 'level-asymmetry-allowed': 1 } },
];
const PAYLOAD_TYPE = { opus: 100, vp8: 101, vp9: 103, av1: 105, h264: 107 };
const feedback = ['nack', 'nack pli', 'ccm fir', 'transport-cc', 'goog-remb'].map(x => { const [type, parameter = ''] = x.split(' '); return { type, parameter }; });

/**
 * A stream to publish: `options` for `produce`, and what [[frame]] needs to make its packets. `mode` is
 * simple, simulcast or svc, and `by` says how packets name their stream: ssrc, mid or rid.
 */
function feed(r, codec, mode, by, noTwcc) {
  const media = MEDIA.find(m => m.mimeType.toLowerCase().endsWith(`/${codec}`));
  const audio = media.kind === 'audio';
  const layers = mode === 'simulcast' ? 3 : 1;
  const spatial = mode === 'svc' ? 3 : 1, temporal = audio || mode === 'simple' ? 1 : 3;
  const pt = PAYLOAD_TYPE[codec];
  const streams = Array.from({ length: layers }, (_, i) => ({ ssrc: 1 + r.below(0xfffffffe), rtx: 1 + r.below(0xfffffffe), rid: `r${i}`, seq: r.below(65536), rtxSeq: r.below(65536), ts: r.u32(), pid: r.below(32768), tl0: 0, frame: r.below(65536), n: 0 }));
  const mid = `m${r.below(1e9)}`;
  const ext = [1, 2, 3, 4, 5, 6, 8, 9].filter(id => (audio ? [1, 4, 5, 6].includes(id) : id !== 6) && !(noTwcc && id === 5));
  return {
    streams, codec, spatial, temporal, pt, mid, by, audio, twcc: 0,
    options: {
      kind: media.kind, paused: false, keyFrameRequestDelay: r.pick([0, 0, 1000]),
      rtpParameters: {
        mid: by === 'ssrc' ? undefined : mid,
        codecs: [
          { mimeType: media.mimeType, payloadType: pt, clockRate: media.clockRate, channels: media.channels, parameters: media.parameters ?? {}, rtcpFeedback: audio ? [{ type: 'transport-cc', parameter: '' }] : feedback.filter(f => !(noTwcc && f.type === 'transport-cc')) },
          ...(audio ? [] : [{ mimeType: 'video/rtx', payloadType: pt + 1, clockRate: 90000, parameters: { apt: pt }, rtcpFeedback: [] }]),
        ],
        headerExtensions: ext.map(id => ({ uri: URI[id], id, encrypt: false, parameters: {} })),
        encodings: streams.map(s => ({
          ...(by === 'rid' ? { rid: s.rid } : { ssrc: s.ssrc, ...(audio ? {} : { rtx: { ssrc: s.rtx } }) }),
          ...(audio || mode === 'simple' ? {} : { scalabilityMode: `L${spatial}T${temporal}`, maxBitrate: 1_000_000 }),
        })),
        rtcp: { cname: 'hostile', reducedSize: true },
      },
    },
  };
}

/** The packets of the next frame of stream `s` of feed `f`. Their send times are nonsense, unless `f.now` gives them. */
function frame(r, f, s, key) {
  const out = [];
  // Encoders begin their pattern anew with every key frame.
  if (key) s.n = 0;
  const temporal = f.temporal > 1 ? [0, 2, 1, 2][s.n % 4] : 0;
  s.ts = (s.ts + (f.audio ? 960 : 3000)) >>> 0;
  if (temporal === 0) s.tl0++;
  s.pid = (s.pid + 1) & 32767;
  for (let spatial = 0; spatial < f.spatial; spatial++) {
    s.frame = (s.frame + 1) & 0xffff;
    const parts = f.audio ? 1 : 1 + r.below(3);
    for (let i = 0; i < parts; i++) {
      const first = i === 0, last = i === parts - 1;
      const exts = [];
      if (f.by !== 'ssrc') { exts.push([1, Buffer.from(f.mid)]); if (f.by === 'rid') exts.push([2, Buffer.from(s.rid)]); }
      if (r.chance(0.8)) exts.push([4, f.now?.() ?? r.bytes(3)], [5, u16(f.twcc++ & 0xffff)]);
      if (f.audio) exts.push([6, Buffer.from([r.below(256)])]);
      else if (r.chance(0.05)) exts.push([9, Buffer.from([r.below(16)])]);
      let two = r.chance(0.1);
      if (f.codec === 'av1' || (f.codec === 'vp9' && f.dd)) {
        const d = descriptor(r, { first: +first, last: +last, frame: s.frame, spatial: f.spatial, temporal: f.temporal, layer: [spatial, temporal], fresh: key, structure: +(key && first && spatial === 0), offset: f.offset ?? 0, wild: r.chance(0.02) });
        if (d.length > 16) two = true;
        exts.push([8, d]);
      }
      s.seq++;
      s.last = {
        pt: f.pt, seq: s.seq, ts: s.ts, ssrc: s.ssrc, marker: last && spatial === f.spatial - 1, exts, two,
        payload: payload(r, f.codec, f.audio ? 20 + r.below(80) : r.pick([10, 200, 1000, 1000]), { key, first, last, pid: s.pid, tl0: s.tl0, temporal, spatial, apart: f.apart }),
      };
      out.push(rtp(s.last));
    }
  }
  s.n++;
  return out;
}

// What a process uses.

/** CPU time so far, to the microsecond. */
const cpuMs = pid => Number(fs.readFileSync(`/proc/${pid}/schedstat`, 'utf8').split(' ')[0]) / 1e6;
const status = (pid, key) => Number(new RegExp(`^${key}:\\s+(\\d+)`, 'm').exec(fs.readFileSync(`/proc/${pid}/status`, 'utf8'))[1]);
const rssKb = pid => status(pid, 'VmRSS');
/** Its own memory, without the code it shares. */
const heapKb = pid => status(pid, 'RssAnon');
/** How often it went to sleep, which is how often something woke it. */
const wakeups = pid => status(pid, 'voluntary_ctxt_switches');
const fdCount = pid => fs.readdirSync(`/proc/${pid}/fd`).length;
const sleep = ms => new Promise(resolve => setTimeout(resolve, ms));

module.exports = { Random, u16, u32, stunRequest, rtp, rtx, payload, descriptor, RTCP, rtcp, chunk, sctp, sctpInit, sctpData, sctpEnd, answerSctp, Srtp, clientHello, record, mutate, MEDIA, feed, frame, cpuMs, rssKb, heapKb, wakeups, fdCount, sleep };
