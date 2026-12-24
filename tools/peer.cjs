// A WebRTC peer for the tools that attack or load a worker: ICE by hand, DTLS by OpenSSL's command
// line and SRTP by wire.cjs. What it sends is up to the caller, so it can also misbehave.
const childProcess = require('node:child_process');
const crypto = require('node:crypto');
const dgram = require('node:dgram');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const W = require('./wire.cjs');

const SUITE = 'SRTP_AEAD_AES_128_GCM';
const spawn = childProcess.spawn;
let identity;

/** One certificate for all peers. */
function self() {
  if (identity) return identity;
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'peer-'));
  process.on('exit', () => fs.rmSync(dir, { recursive: true, force: true }));
  const key = path.join(dir, 'key.pem'), cert = path.join(dir, 'cert.pem');
  childProcess.execFileSync('openssl', ['req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes', '-keyout', key, '-out', cert, '-days', '30', '-subj', '/CN=peer'], { stdio: 'ignore' });
  const value = new crypto.X509Certificate(fs.readFileSync(cert)).fingerprint256;
  return identity = { key, cert, fingerprints: [{ algorithm: 'sha-256', value }] };
}

const udp = async () => {
  const s = dgram.createSocket('udp4');
  s.on('error', () => {});
  await new Promise(ok => s.bind(0, '127.0.0.1', ok));
  return s;
};

/**
 * Connects to a WebRtcTransport over UDP and returns the peer once both have keys, or undefined
 * when they did not agree within `ms`.
 */
async function connect(r, transport, ms = 5000) {
  const me = self(), port = transport.iceCandidates.find(c => c.protocol === 'udp').port;
  const { usernameFragment: ufrag, password: pwd } = transport.iceParameters;
  const socket = await udp(), relay = await udp();
  const peer = {
    transport, port, socket, data: () => {}, media: () => {},
    check: () => socket.send(W.stunRequest({ ufrag, pwd, id: r.bytes(12) }), port, '127.0.0.1'),
    send: b => socket.send(b, port, '127.0.0.1'),
    /** Sends one DTLS record of application data, which is where SCTP goes. */
    sendData: b => { if (child.stdin.writable) child.stdin.write(b); },
    close: () => { child.kill('SIGKILL'); socket.close(); relay.close(); },
  };
  let at;
  socket.on('message', d => {
    if (d[0] >= 20 && d[0] < 64) { if (at) relay.send(d, at, '127.0.0.1'); } else if (d[0] >= 128) peer.media(d);
  });
  relay.on('message', (d, from) => { at = from.port; peer.send(d); });
  peer.check();
  const child = spawn('openssl', ['s_client', '-dtls1_2', '-connect', `127.0.0.1:${relay.address().port}`, '-mtu', '1200', '-nocommands', '-cert', me.cert, '-key', me.key, '-use_srtp', SUITE, '-keymatexport', 'EXTRACTOR-dtls_srtp', '-keymatexportlen', '56'], { stdio: ['pipe', 'pipe', 'ignore'] });
  child.on('error', () => {});
  child.stdin.on('error', () => {});
  await transport.connect({ dtlsParameters: { role: 'client', fingerprints: me.fingerprints } });
  let text = '';
  const keys = await new Promise(ok => {
    const late = setTimeout(ok, ms);
    child.stdout.on('data', d => {
      if (text === undefined) { peer.data(d); return; }
      text += d.toString('latin1');
      const found = /Keying material: ([0-9A-F]{112})/.exec(text);
      if (!found) return;
      text = undefined;
      clearTimeout(late);
      ok(Buffer.from(found[1], 'hex'));
    });
  });
  if (!keys) { peer.close(); return undefined; }
  const half = i => Buffer.concat([keys.subarray(16 * i, 16 * i + 16), keys.subarray(32 + 12 * i, 44 + 12 * i)]);
  peer.out = new W.Srtp(half(0));
  peer.in = new W.Srtp(half(1));
  return peer;
}

module.exports = { connect };
