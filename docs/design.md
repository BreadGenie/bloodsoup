# Design

## The idea

An SFU's cost is mostly the kernel's, not its own. Sending one 1,200-byte datagram costs about 2,200 ns of CPU here, and sealing it about 450 ns. `sendmmsg` does not help. UDP GSO does: 8 to 16 packets to one destination in a single send cost 420 to 590 ns each.

GSO needs consecutive packets for the *same* subscriber. The usual loop takes each packet and sends it to every subscriber, so they never line up. bloodsoup turns the loop around:

1. Read everything waiting on a socket (up to 64 packets), decrypt it, and append it to the stream's log.
2. Then go subscriber by subscriber, sealing all they are owed side by side into one buffer.
3. Hand the kernel each subscriber's span as one GSO send.

Nothing waits for a batch to fill. Batches form because packets are already queued, so the busier the worker, the cheaper each packet.

## Where things are

| Files in `src/` | What they do |
|---|---|
| `main`, `native`, `tx`, `tcp` | The event loop, sockets, and datagrams on their way out |
| `control`, `fb`, `params`, `transports`, `rtc`, `media`, `data`, `dump`, `notify`, `logs` | mediasoup's channel: requests, dumps, stats and notifications |
| `engine`, `state`, `pacer` | Forwarding: packets in, packets out, and again when they were lost |
| `requests`, `reports` | What we ask of publishers, and what both sides are told once a second |
| `rtp`, `rtcp`, `srtp`, `stun`, `ice`, `sctp*` | Protocols, as functions of bytes and time |
| `codecs`, `layers` | What a packet means to a decoder, and which ones a subscriber gets under which numbers |
| `bwe`, `twcc`, `share`, `congestion` | What a path can carry, and who gets how much of it |
| `dtls` with `native/dtls.c` | DTLS 1.2 through OpenSSL |
| `channels`, `observers`, `traces` | Data channels, who speaks, and debugging events |

## Decisions

| Decision | Why |
|---|---|
| Speak mediasoup's channel | Applications switch by changing one environment variable, and mediasoup's tests measure our parity |
| The engine does no I/O and has no clock | Loss, replay and hostile input are ordinary tests: packets and a time in, packets out |
| One log per stream, shared by all subscribers | A subscriber costs a small record, not a buffer. A NACK is answered by arithmetic on the number asked for |
| Logs grow to hold one second | Memory follows bitrate instead of a worst case |
| A subscriber's numbering is a list of stretches | Pausing, switching layers and dropping frames each add one entry. Any number sent can be turned back into the packet behind it |
| Drop when a socket is full | Late media is worth less than lost media, and NACK recovers what matters |
| OpenSSL for DTLS, and nothing else | Handshakes and certificates are not a place for new code. AES-GCM in Blood's library is as fast as OpenSSL's here and needs no context per key |
| C only in `native/` | `io.c` is sockets and the clock, `dtls.c` is OpenSSL's API. Neither has policy |

**One nonce, one packet.** Without RTX, a resend reuses its sequence number, and AES-GCM breaks when one number ever covers two different packets. So a header depends only on the packet and the subscriber, except for the send time or transport-wide number that bandwidth estimation needs. Those are never put on a stream that uses AES-GCM and may repeat packets without RTX.

## Differences from mediasoup

- **Preferred temporal layer.** It caps every spatial layer. mediasoup lets lower spatial layers have more.
- **SRTP suites.** AES-128-GCM is preferred over AES-256-GCM, because it is cheaper and is WebRTC's own default. Clients that offer neither get AES-CM, which costs about five times as much to seal.
- **Probing.** Repeats of recent packets are preferred to padding, since they also repair losses.
- **Bursts.** Once a subscriber's path has been full, video leaves at the pace the path was seen to carry, so a key frame does not overflow a short queue. A packet waits 300 ms at most. Until then it leaves as it comes in, as in mediasoup.
- **Frame rate before size.** With three temporal layers, a larger picture is only sent at half its frame rate or more. mediasoup also takes it at a quarter. And a simulcast stream with less than a third of a smaller one's pictures is left until it moves again: a browser with a narrow uplink goes on with its largest stream at two or three pictures a second, while the smaller ones still flow.
- **Superseded packets.** While a subscriber's path is narrow, packets from before a newer key frame are neither sent nor repeated.
- **Going down a layer.** An encoder asked for a key frame of one simulcast stream sends one on all of them. The one on the stream being left is dropped, because it is the largest, and the path is too full already.
- **Repeats.** They leave no faster than the path can take them, so that a lost key frame does not overflow the same queue twice, and nobody can have thousands sent with one short request. A consumer gets them for asking, even without negotiated `nack`.
- **After an outage.** Who asks for packets that are long gone gets a key frame. mediasoup leaves that to the browser, which may ask for one only after three seconds without a picture.
- **Distant subscribers.** Packets are kept for a second, and for up to two and a half when a subscriber's round trip is long, so that a repeat that gets lost can be repeated.
- **Stream resets.** One that got no answer is repeated after about two round trips, together with our answer to the peer's own, instead of after a timeout of 400 ms or more. That is how long an application would wait to open a data channel under the same number.
- **Requests.** What can never work is refused at once, such as a WebRTC transport with nothing to listen on or a fingerprint that is none.
- **Layers.** Simulcast starts at the best layer it has a key frame of, and VP9 and AV1 can use it, as in mediasoup 3.33.

[tools/allowed.cjs](../tools/allowed.cjs) lists the small ones, with a reason each. `tools/compare.cjs` checks that there are no others.

## Limits

- A trap in Blood code ends the worker, as a crash does in mediasoup. `worker.on("died")` works the same.
- Firefox sends its smaller simulcast streams at about ten pictures a second. A subscriber whose link narrows and who has to go down to one sees a choppier picture for a while.
- OpenSSL reads the wall clock for its retransmissions, so handshakes cannot be tested in simulated time.

## Ideas for later

- **One process, many cores.** Cores would share nothing but read-only logs, so one router could outgrow a core without pipe transports.
- **Upgrades without dropping calls.** Engine state is plain data, so a new process could take over the sockets and carry on. OpenSSL's sessions are the hard part.
- **Kernel bypass** with AF_XDP, as the kernel is again most of what is left.

## How it was measured

`bench/run.cjs` drives both workers through mediasoup's Node library, so only the binary differs. `bench/load.c` sends SRTP video frames and receives them on real sockets. It authenticates one packet in 16 and checks its contents. CPU time comes from `/proc/<pid>/stat`, divided by packets received.

- Loopback charges some receive work to the sender, for both workers. A real network card will give different absolute numbers.
- In the four smaller scenarios neither worker loses packets. In the two big ones mediasoup does, so its figure there also holds the work for packets that never arrived.
- Each round waits for the last worker to exit. Before that fix, leftovers from an overloaded worker reached the next round's sockets and looked like corruption.
- Probes count as received packets.
- `blood bench -k engine` times the engine alone, without the kernel.
