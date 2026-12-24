// Drives a worker through mediasoup's own Node library. Usage: node smoke.cjs <mediasoup dir> <worker>
const [, , dir, workerBin] = process.argv;
const mediasoup = require(dir);
const mediaCodecs = [
  { kind: 'audio', mimeType: 'audio/opus', clockRate: 48000, channels: 2 },
  { kind: 'video', mimeType: 'video/VP8', clockRate: 90000 },
];
(async () => {
  const worker = await mediasoup.createWorker({ workerBin, logLevel: 'warn' });
  worker.on('died', e => { console.error('DIED', e); process.exit(1); });
  const router = await worker.createRouter({ mediaCodecs });
  const listenInfo = { protocol: 'udp', ip: '127.0.0.1' };
  const a = await router.createPlainTransport({ listenInfo, enableSrtp: true, srtpCryptoSuite: 'AEAD_AES_128_GCM', comedia: true });
  const b = await router.createPlainTransport({ listenInfo });
  await b.connect({ ip: '127.0.0.1', port: 40000 });
  const producer = await a.produce({
    kind: 'video',
    rtpParameters: { codecs: [{ mimeType: 'video/VP8', payloadType: 101, clockRate: 90000 }], encodings: [{ ssrc: 1111 }], rtcp: { cname: 'x' } },
  });
  const consumer = await b.consume({ producerId: producer.id, rtpCapabilities: router.rtpCapabilities });
  console.log('tuple', a.tuple, 'type', consumer.type, 'ssrc', consumer.rtpParameters.encodings[0].ssrc);
  console.log('router', JSON.stringify(await router.dump()));
  const closed = new Promise(r => consumer.on('producerclose', r));
  const paused = new Promise(r => consumer.on('producerpause', r));
  await producer.pause();
  await paused;
  await producer.resume();
  await b.consume({ producerId: producer.id, rtpCapabilities: router.rtpCapabilities, paused: true });
  await router.createWebRtcTransport({ listenInfos: [listenInfo] }).then(() => console.log('webrtc ok'), e => console.log('refused cleanly:', e.message));
  producer.close();
  await closed;
  await b.dump();
  console.log('usage', (await worker.getResourceUsage()).ru_maxrss, 'KiB');
  worker.close();
  console.log('OK');
})().catch(e => { console.error('FAIL', e); process.exit(1); });
