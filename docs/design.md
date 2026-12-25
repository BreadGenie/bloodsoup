# Design

## The idea

An SFU's cost is mostly the kernel's, not its own. Sending one 1,200-byte datagram costs about 2,200 ns of CPU here, and sealing it about 450 ns. `sendmmsg` does not help. UDP GSO does: 8 to 16 packets to one destination in a single send cost 420 to 590 ns each.

GSO needs consecutive packets for the *same* subscriber. The usual loop takes each packet and sends it to every subscriber, so they never line up. bloodsoup turns the loop around:

1. Read everything waiting on a socket (up to 64 packets), decrypt it, and append it to the stream's log.
2. Then go subscriber by subscriber, sealing all they are owed side by side into one buffer.
3. Hand the kernel each subscriber's span as one GSO send.

Nothing waits for a batch to fill. Batches form because packets are already queued, so the busier the worker, the cheaper each packet.

How much this gives depends on how packets arrive. Chrome spreads a frame's packets out, so on an idle worker most sends carry one packet: we counted 1.2 to 1.3 per send in real calls, against nearly 4 when a whole frame arrives at once. A lightly loaded worker saves little this way. We tried two ways to change what leaves when, and kept neither:

- **Waiting 2 ms for more packets.** It saved about 40% of the CPU in a room of 20 × 30 and nothing certain in smaller calls. Browser calls saw more late frames, on a clean link too.
- **Pacing the first key frame** before the path has shown what it carries. It saved some repeats, but calls froze as often.

When the kernel refuses a GSO send, that one span goes out packet by packet, and the next is tried with GSO again.

## Where things are

| Files in `src/` | What they do |
|---|---|
| `main`, `native`, `tx`, `tcp` with `native/io.c` | The event loop, sockets, and datagrams on their way out |
| `control`, `fb`, `params`, `transports`, `rtc`, `media`, `data`, `dump`, `notify`, `logs` | mediasoup's channel: requests, dumps, stats and notifications |
| `engine`, `state`, `pacer` | Forwarding: packets in, packets out, and again when they were lost |
| `requests`, `reports` | What we ask of publishers, and what both sides are told once a second |
| `rtp`, `rtcp`, `stun`, `ice`, `sctp*` | Protocols, as functions of bytes and time |
| `srtp` with `native/crypt.c` | SRTP's keys, nonces and replay windows here, its ciphers in OpenSSL |
| `codecs`, `layers` | What a packet means to a decoder, and which ones a subscriber gets under which numbers |
| `bwe`, `twcc`, `share`, `congestion` | What a path can carry, and who gets how much of it |
| `dtls` with `native/dtls.c` | DTLS 1.2 through OpenSSL |
| `channels`, `observers`, `traces` | Data channels, who speaks, and debugging events |
| `health` | What the worker's log says about lost datagrams and late timers |

## Decisions

| Decision | Why |
|---|---|
| Speak mediasoup's channel | Applications switch by changing one environment variable, and mediasoup's tests measure our parity |
| The engine does no I/O and has no clock | Loss, replay and hostile input are ordinary tests: packets and a time in, packets out |
| One log per stream, shared by all subscribers | A subscriber costs a small record, not a buffer. A NACK is answered by arithmetic on the number asked for |
| Logs grow to hold one second, and shrink again step by step when they stay mostly empty | Memory follows bitrate instead of a worst case. All logs together stay below 512 MB, and past that they hold less than a second |
| A subscriber's numbering is a list of stretches | Pausing, switching layers and dropping frames each add one entry. Any number sent can be turned back into the packet behind it |
| Drop when a socket is full | Late media is worth less than lost media, and NACK recovers what matters |
| OpenSSL for DTLS and for SRTP's ciphers | Neither is a place for new code. It costs 4 to 11% more CPU per packet than ciphers in Blood did. A test checks the result against one written straight from the RFCs |
| C only in `native/` | `io.c` is sockets and the clock, `dtls.c` and `crypt.c` are OpenSSL's API. None has policy |
| Turns are short | A turn reads at most 64 messages or 256 KB from the application, and what is left waits for the next, after the media. When 80 MB of replies wait for an application that does not read them, it is not heard until it does |

**One nonce, one packet.** Without RTX, a resend reuses its sequence number, and AES-GCM breaks when one number ever covers two different packets. So a header depends only on the packet and the subscriber, except for the send time or transport-wide number that bandwidth estimation needs. Those are never put on a stream that uses AES-GCM and may repeat packets without RTX.

## Differences from mediasoup

- **Preferred temporal layer.** It caps every spatial layer. mediasoup lets lower spatial layers have more.
- **SRTP suites.** AES-128-GCM is preferred over AES-256-GCM, because it is cheaper and is WebRTC's own default. Clients that offer neither get AES-CM, which costs three to six times as much to seal.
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

- A trap in Blood code ends the worker and every call in it, as a crash does in mediasoup. `worker.on("died")` works the same. The last line of the log says where it happened and what the worker was doing: the request's method, or a packet's length and header, never media or keys. It does not try to go on. To lose fewer calls at once, run more workers with fewer rooms each.
- Firefox sends its smaller simulcast streams at about ten pictures a second. A subscriber whose link narrows and who has to go down to one sees a choppier picture for a while.
- OpenSSL reads the wall clock for its retransmissions, so handshakes cannot be tested in simulated time.

## Ideas for later

- **One process, many cores.** Cores would share little but the logs, which only one of them writes, so one router could outgrow a core without pipe transports.
- **Upgrades without dropping calls.** Engine state is plain data, so a new process could take over the sockets and carry on. OpenSSL's sessions are the hard part.
- **Fewer kernel crossings.** Most of what is left is the kernel's. AF_XDP and io_uring are large changes, `SO_TXTIME` times a whole GSO send and not its packets, and GRO is only worth it once a profile shows that receiving costs much.

## How it was measured

`bench/run.cjs` drives both workers through mediasoup's Node library, so only the binary differs. `bench/load.c` sends SRTP video and receives it on real sockets, one packet at a time as browsers do. With `:burst` after a scenario's name it sends each frame at once, which is the best case for bloodsoup. It authenticates one packet in 16 and checks its contents. CPU time is what the scheduler counted for the worker's threads, in nanoseconds, divided by packets received. The x86-64 figures in the README were taken from `/proc/<pid>/stat`, which counts in steps of 10 ms.

- Loopback charges some receive work to the sender, for both workers. Over Wi-Fi the gain was larger for packets that come one at a time and smaller for whole frames.
- `LINK=` sends the traffic over a network, with the load on another machine. The head of `bench/run.cjs` shows how.
- In the four smaller scenarios neither worker loses packets. In the two big ones mediasoup does, so its figure there also holds the work for packets that never arrived.
- Each round waits for the last worker to exit. Before that fix, leftovers from an overloaded worker reached the next round's sockets and looked like corruption.
- Probes count as received packets.
- CPU time leaves out what the kernel does in soft interrupts, most of it handing packets on. With the core full on the M4 that was 21–31% of the core for mediasoup and 31–45% for bloodsoup, so the CPU ratios flatter bloodsoup somewhat. The search for the most subscribers (`room/max`) does not depend on it.
- `CORE=7` keeps every worker on core 7 and the rest of the benchmark off it. Use it where cores differ in speed.
- `src/engine_speed_tests.blood` times the engine alone, without the kernel. Its head says how to run it.
