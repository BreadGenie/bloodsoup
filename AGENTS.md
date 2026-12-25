# bloodsoup

A drop-in replacement for mediasoup's worker process, written in Blood. mediasoup's Node library starts it through `MEDIASOUP_WORKER_BIN` and talks FlatBuffers on fds 3 and 4. Read [docs/design.md](docs/design.md) first.

## Commands

```sh
. tools/env.sh
blood test                  # everything
blood test src/sctp.blood   # one file's tests
blood check                 # types and ownership
blood build soup.main -o build/bloodsoup-worker
tools/upstream.sh           # mediasoup's own Node tests, against our worker
BLOOD_NO_VERDICT_CACHE=1 blood test --release -k "engine speed" --show-output   # without the kernel
```

These take `$MS`, a `node_modules` directory with `mediasoup` in it (`browser.cjs` also needs `mediasoup-client`, `esbuild` and `playwright`):

```sh
node tools/browser.cjs $MS build/bloodsoup-worker codec=vp9 mode=svc   # a real call; its head lists the options
node tools/compare.cjs $MS <mediasoup's worker> build/bloodsoup-worker  # what an application could tell apart
node tools/matrix.cjs $MS build/bloodsoup-worker only='up 1M' rounds=5   # both workers on bad networks; its head lists the options
node tools/hostile.cjs $MS/mediasoup build/bloodsoup-worker 60         # attacks while a call runs
node tools/soak.cjs $MS/mediasoup build/bloodsoup-worker 10            # leaks, over minutes
tools/sanitize.sh                                                      # native/ under ASan and UBSan
```

`blood check` reports each bad definition separately, so an error in a file you did not touch may be someone else's work in progress. Ignore it, and never edit files outside your task.

## Rules

- **Write original code.** Work from RFCs, the FlatBuffers schemas and mediasoup's documented behaviour. Do not translate mediasoup, libwebrtc or dcSCTP source.
- **Protocol modules are pure.** No sockets, no clock, no randomness: take `now` in microseconds and random bytes as arguments. Only `native/` and `src/main.blood` touch the system. SRTP's ciphers are the `Crypt` service: what seals or opens packets `needs { Crypt }`, and its tests `provide { Crypt }`.
- **Never trap on input.** Slicing, indexing and `+ - *` are checked and a trap kills every call in the worker. Check lengths before reading. Use `wrapping_add` and friends for wire arithmetic. Every parser needs a test that feeds it random and truncated bytes.
- **Nothing on the per-packet path allocates or scans** transports, producers or packets.
- Comments say why, not what. Names are plain words. No dead options.
- Tests go in `src/<name>_tests.blood`. Test behaviour through the public functions.

## Blood, for people who have not written it

Read `blood guide language`, `ownership`, `bytes`, `perf` and `traps` (the last also has the runtime traps). Find functions with `blood map --sig 'std.bytes.*'`. What cost us time:

- One flat namespace: everything is `namespace soup`, there are no imports, and every top-level name must be unique in the package. Prefix private helpers with your module's name (`sctp_…`). `priv fn Type.method` is only visible in its own file.
- `let x: u64 = 0` is mutable. There is no `let mut`. A bare literal needs a type from somewhere.
- Parameters borrow. `mut x` writes, `move x` takes. Call with the same word: `f(mut x)`. A method call supplies the receiver's `mut`.
- `v[i]` borrows; `v.get(i)` clones. A closure cannot be stored, and `retain` with a closure needs a local or parameter, not `a.b[i].c`: put it in a helper taking `mut`.
- `e.items[i].field = x` works, and disjoint fields of one struct can be borrowed at once. Holding `let s = e.items[i]` while writing `e` does not.
- Failures: `fn f() -> T fails { E }`, call with `f()?`, `f() ?? fallback` or `f() catch { _ => … }`.
- `Vec.zeroed_u8(n)`, `Vec.filled(n, x)`, `v.resize_u8(n, 0)`, `std.slice.copy_bytes(mut dst[a..b], src)`, `Bytes.put_u16_be(at, v)`, `std.bytes.load_u32_be(b, at)`, `std.rand.seeded(seed)`, `rng.below(n)`, `std.enc.hex_decode_vec(s)`, `std.crypto.hmac_sha1(key, data)`.
- `from` is a keyword, so name it `from_`. `a - b` on unsigned traps below zero.
