<img src="assets/icon.svg" width="64" height="64" alt="">

# bloodsoup

A drop-in replacement for [mediasoup](https://mediasoup.org)'s worker, written in [Blood](https://blood-lang.org). Your application, mediasoup's Node library and your clients stay as they are. Only the process that moves the media changes:

```sh
MEDIASOUP_WORKER_BIN=$PWD/build/bloodsoup-worker node your-app.js
```

or, for one worker, `mediasoup.createWorker({ workerBin: "…/bloodsoup-worker" })`.

> [!WARNING]
> Young software on a pre-alpha language, with cryptography nobody has audited. Try it on calls you can afford to lose.

## Results

The same Node library, traffic and load generator, with only the worker swapped. CPU is what the worker used per packet that arrived.

| Publishers × subscribers | mediasoup | bloodsoup | CPU | Memory |
| --- | --- | --- | --- | --- |
| 4 × 4, video | 44.3 µs | 15.6 µs | 2.8× less | 19.2 → 6.3 MB |
| 10 × 10, video | 36.1 µs | 11.3 µs | 3.2× less | 42.3 → 7.6 MB |
| 10 × 10, audio | 38.7 µs | 27.0 µs | 1.4× less | 22.8 → 6.2 MB |
| 1 × 60, video | 32.4 µs | 7.0 µs | 4.6× less | 44.8 → 7.6 MB |
| 20 × 30, video | 18.1 µs, lost 23% | 8.7 µs, lost none | 2.1× less | 127 → 11.5 MB |
| 1 × 300, video | 21.7 µs, lost 43% | 6.2 µs, lost none | 3.5× less | 119 → 11.9 MB |

An idle worker takes 5.0 MB instead of 11.2 MB. The binary is 1.2 MB instead of 9.7 MB, but uses the system's OpenSSL, where mediasoup brings its own.

Medians of seven rounds, taking turns, on loopback with AES-GCM, against mediasoup 3.32.1. The machine has 8 virtual cores and had other work to do, so trust the ratios more than the times. With a core to itself, mediasoup would lose fewer packets.

## What works

Everything mediasoup's Node library offers. Its own test suite, from versions 3.32.2 and 3.34.1, passes in full against bloodsoup: 215 of 215 and 216 of 216.

- WebRTC, plain, pipe and direct transports, and `WebRtcServer`, over UDP and TCP, IPv4 and IPv6
- Simulcast and SVC for VP8, VP9, H.264 and AV1, and bandwidth estimation both ways
- SRTP with AES-GCM and AES-CM, DTLS 1.2, ICE-lite, SCTP data channels
- Audio level and active speaker observers, stats, dumps and trace events

Real calls between Chromium and Firefox pages are checked with `tools/browser.cjs`, also over bad networks.

It does not do these:

- **Run anywhere but Linux.** Only x86-64 has been tried. It compiles for ARM64 too, but has never run there.
- **Replace the worker of mediasoup's Rust crate,** which links it in instead of starting a process.

## Build

Needs Blood 0.0.19, Clang 16 or newer, `ld.lld`, and OpenSSL 3 with its headers.

```sh
. tools/env.sh     # finds the three on most machines
blood test
blood build soup.main -o build/bloodsoup-worker
```

## Check it yourself

`$MS` is a `node_modules` directory with `mediasoup` in it.

```sh
# mediasoup's own tests. MEDIASOUP_SRC is a checkout of it with generated FlatBuffers code.
MEDIASOUP_SRC=path/to/mediasoup tools/upstream.sh

# Attacks from every side while a call runs, and minutes of opening and closing everything.
node tools/hostile.cjs $MS/mediasoup build/bloodsoup-worker 60
node tools/soak.cjs $MS/mediasoup build/bloodsoup-worker 10

# A call between two real browser pages. $MS also needs mediasoup-client, esbuild and playwright.
node tools/browser.cjs $MS build/bloodsoup-worker codec=vp9 mode=svc

# CPU and memory next to mediasoup's worker, five rounds each.
clang -O2 -o build/load bench/load.c -lcrypto -lpthread
node bench/run.cjs $MS/mediasoup "$PWD/build/load" room 5 \
  mediasoup=$MS/mediasoup/worker/out/Release/mediasoup-worker bloodsoup="$PWD/build/bloodsoup-worker"
```

[How it works, and how it was measured](docs/design.md).

## License

[ISC](LICENSE), like mediasoup.
