<div align="center">

<img src="assets/icon.svg" width="64" height="64" alt="">
<h1>bloodsoup</h1>

</div>

bloodsoup is a drop-in replacement for [mediasoup](https://mediasoup.org)'s media worker, written in [Blood](https://blood-lang.org). It used less CPU and memory in our loopback tests. Your app, mediasoup's Node library and your clients stay the same.

> [!WARNING]
> Blood is pre-alpha. Nobody has audited bloodsoup's cryptography. Use it only for calls you can afford to lose.

[Build the worker](#build), then start your app with it from the repo root.

```sh
MEDIASOUP_WORKER_BIN=$PWD/build/bloodsoup-worker node your-app.js
```

To switch just one worker, use `mediasoup.createWorker({ workerBin: "…/bloodsoup-worker" })`.

bloodsoup has only run on Linux x86-64. It compiles for ARM64 but has never run there. mediasoup's Rust crate links its worker into the app, so it can't use this binary.

## Results

We ran the same traffic through mediasoup 3.32.1 on loopback with AES-GCM, changing only the worker. We divided each worker's CPU time by the number of packets received.

| Publishers × subscribers | mediasoup | bloodsoup | CPU reduction | Memory (mediasoup → bloodsoup) |
| --- | --- | --- | --- | --- |
| 4 × 4, video | 44.3 µs | 15.6 µs | 2.8× less | 19.2 → 6.3 MB |
| 10 × 10, video | 36.1 µs | 11.3 µs | 3.2× less | 42.3 → 7.6 MB |
| 10 × 10, audio | 38.7 µs | 27.0 µs | 1.4× less | 22.8 → 6.2 MB |
| 1 × 60, video | 32.4 µs | 7.0 µs | 4.6× less | 44.8 → 7.6 MB |
| 20 × 30, video | 18.1 µs, lost 23% | 8.7 µs, lost none | 2.1× less | 127 → 11.5 MB |
| 1 × 300, video | 21.7 µs, lost 43% | 6.2 µs, lost none | 3.5× less | 119 → 11.9 MB |

These are medians of seven rounds, alternating workers on a busy machine with 8 virtual cores. Trust the ratios more than the times. With a dedicated core, mediasoup would lose fewer packets.

bloodsoup uses 5.0 MB at idle versus mediasoup's 11.2 MB. Its binary is 1.2 MB versus 9.7 MB. bloodsoup uses the system's OpenSSL for DTLS. mediasoup ships its own.

## How it works

bloodsoup reads the packets already waiting on a socket and stores them once per stream. It then sends each subscriber's packets together using UDP segmentation offload (GSO). It never waits for a batch to fill.

[Design and benchmark method](docs/design.md)

## Compatibility

bloodsoup passed all of mediasoup's Node tests for 3.32.2 (215 of 215) and 3.34.1 (216 of 216).

- WebRTC, plain, pipe and direct transports, and `WebRtcServer`, over UDP and TCP, IPv4 and IPv6
- Simulcast and SVC for VP8, VP9, H.264 and AV1, and bandwidth estimation both ways
- SRTP with AES-GCM and AES-CM, DTLS 1.2, ICE-lite, SCTP data channels
- Audio level and active speaker observers, stats, dumps and trace events

The workers differ in how they pick video layers, pace packets and recover from loss. See [differences from mediasoup](docs/design.md#differences-from-mediasoup).

## Build

Needs Blood 0.0.19, Clang 16 or newer, `ld.lld`, and OpenSSL 3 with its headers.

```sh
. tools/env.sh
blood test
blood build soup.main -o build/bloodsoup-worker
```

## Check it yourself

`$MS` is a `node_modules` directory with `mediasoup` in it.

```sh
# mediasoup's own tests. MEDIASOUP_SRC is a checkout of it with generated FlatBuffers code.
MEDIASOUP_SRC=path/to/mediasoup tools/upstream.sh

# Test a call under attack, then check for leaks.
node tools/hostile.cjs $MS/mediasoup build/bloodsoup-worker 60
node tools/soak.cjs $MS/mediasoup build/bloodsoup-worker 10

# A call between two Chromium pages; add browser=firefox for Firefox. $MS also needs
# mediasoup-client, esbuild and playwright.
node tools/browser.cjs $MS build/bloodsoup-worker codec=vp9 mode=svc

# Compare CPU and memory over five rounds per worker.
clang -O2 -o build/load bench/load.c -lcrypto -lpthread
node bench/run.cjs $MS/mediasoup "$PWD/build/load" room 5 \
  mediasoup=$MS/mediasoup/worker/out/Release/mediasoup-worker bloodsoup="$PWD/build/bloodsoup-worker"
```

## License

[ISC](LICENSE), like mediasoup.
