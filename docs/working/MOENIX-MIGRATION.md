> **Written for pompom v1.** v1's cipher is broken and v2 changes the API and wire format.
> Follow [POMPOM-V2.md](POMPOM-V2.md), section 7.

# MoeNix migration: pompom `7bc02ec`

Commit `7bc02ec` breaks the pompom wire format, ABI and payload limit. This page lists what that
breaks in MoeNix, file by file, and how to fix each one.

Checked against MoeNix `5585281`.

## Read this first: MoeNix is already tracking this commit

- `moenix/build/versions.env:582` sets `POMPOM_SOURCE` to `/Users/allbrancereal/source/playground/pompom`.
  That path is a **symlink to `cutestack/pompom`**.
- `POMPOM_COMMIT` on the next line is empty, so nothing is pinned.
- `build/pompom-cute.sh` copies `POMPOM_SOURCE` and rebuilds every time.

So **the next image build links `7bc02ec`**, whether or not the fixes below have landed. Until they
land, choose one:

- pin the previous commit, `489ebe6`, by checking out a worktree and pointing `POMPOM_SOURCE` at it, or
- apply the fixes below in the same change that moves the pin to `7bc02ec`.

## Summary

| # | Break | Affects | Kind | Severity |
|---|---|---|---|---|
| 1 | `POMPOM_MAX_PEERS` removed | `tools/moe-tlsterm.c` | build | build fails |
| 2 | Max payload 1460 → 1444 bytes (1412 after the ecosystem HMAC) | moe-tlsproxy, moe-tlsterm, moe-netd, pompom-dns-upstream | runtime | tunnels drop, large DNS answers lost |
| 3 | Host tools can link a stale `libpompom.a` | `tools/build-pompom-upstream.sh` | build | old ↔ new pompom on either side of a link |
| 4 | Old and new peers on one link | image vs host tools | wire | mostly works; see matrix |
| 5 | HELLO cookies under load | moe-netd → pompom-dns-upstream | runtime | extra round trip; old clients refused |
| 6 | Connect timeout 3 s → 5 s | moe-netd, moe-tlsproxy | behaviour | slower failover |
| 7 | Concurrent calls on one host | `tools/moe-tlsterm.c` | runtime (was already a bug) | sessions die; possible crash |
| 8 | 8-byte PSKs are the weaker compatibility mode | all consumers | security | MAC can be stripped by an on-path attacker |

`src/pompom-dns/pompom-dns.c` has no pompom calls and is unaffected. moe-netd, moe-tlsproxy and
pompom-dns-upstream compile unchanged against the new headers. moe-tlsterm does not.

---

## 1. `POMPOM_MAX_PEERS` removed (build break)

**Where:**
- `tools/moe-tlsterm.c:77`: `#define MAX_PEERS POMPOM_MAX_PEERS`.
- Uses at lines 147, 152, 160 and 318.

**Why:** the host no longer has a fixed 64-peer array. Peers live in hash tables with no cap by
default.

**Error:**
```
tools/moe-tlsterm.c:147:28: error: use of undeclared identifier 'POMPOM_MAX_PEERS'
```

**Fix:** give moe-tlsterm its own table size, and cap the host to match. Without the cap, the host
accepts more peers than `g_peers[]` has slots for.
```c
#define MAX_PEERS 64
...
pompom_host_t *h = pompom_host_create(psk, listen_port);
pompom_host_set_max_peers(h, MAX_PEERS);
```

## 2. Maximum payload is now 1444 bytes (runtime break)

**Why:** every packet now carries a 16-byte Poly1305 tag.
- `POMPOM_MAX_PAYLOAD` drops from 1460 to **1444**.
- New `POMPOM_MAX_PACKET` is 1470 bytes; 1498 on the wire with IPv4 and UDP.

MoeNix appends a 32-byte ecosystem HMAC inside each pompom payload. So the most application data one
`pompom_*_send` call can carry is **1444 − 32 = 1412 bytes** (it was 1428).

A larger send returns `-1` and **nothing is sent**. Receivers also now reject any incoming payload
over 1444 bytes, including from old peers.

This was already broken above 1428 bytes. The limit simply got 16 bytes lower. Four call sites pass
buffers larger than one packet:

| File | Code | Send size | Effect |
|---|---|---|---|
| `src/moe-tlsproxy/moe-tlsproxy.c:207–215` (`fwd_tcp_to_pompom`) | `read(tcp, buf, 4096 − 32)` → `pompom_client_send(n + 32)` | up to 4096 | any TCP read over 1412 B fails the send and **tears down the bridge** |
| `tools/moe-tlsterm.c:206–213` (`peer_reader`) | same pattern → `pompom_host_send` | up to 4096 | same, host → client |
| `tools/pompom-dns-upstream.c:268–279` | upstream answer (`rbuf`, 4096) + 32 → `pompom_host_send` | up to 4096 | DNS answers over 1412 B are dropped; moe-netd waits out its 3 s recv timeout, then tries the next upstream |
| `src/moe-netd/moe-netd.c:680–698` (`forward_pompom`) | query + 32 → `pompom_client_send`; bounded by `MAX_FRAME` (16 KiB), not by pompom | up to 16 KiB | queries over 1412 B fail with `pompom_client_send ... failed` |

DNS answers over 1412 bytes are common with DNSSEC, large TXT records and big referrals. HTTP and TLS
tunnels see TCP reads over 1412 bytes all the time.

**Fixes:**

- **TCP tunnels (moe-tlsproxy, moe-tlsterm):** chunk each read before sending. Put an ecosystem HMAC
  on every chunk so the receiving code keeps working unchanged:
  ```c
  enum { ECO_CHUNK = POMPOM_MAX_PAYLOAD - SHA256_DIGEST_SIZE };  /* 1412 */
  ssize_t n = read(tcp_fd, buf, ECO_CHUNK);                      /* read at most one chunk */
  hmac_sha256(key, SHA256_DIGEST_SIZE, buf, (size_t)n, buf + n);
  pompom_client_send(c, buf, (size_t)n + SHA256_DIGEST_SIZE);    /* or pompom_host_send */
  ```
  Reading at most `ECO_CHUNK` bytes is the smallest change. The loop's existing HMAC and send stay
  as they are.

  The main channel is lockstep and loses nothing silently, but UDP can still drop a packet. **Losing
  one packet stalls the pompom session for good** (this was true before as well). A TCP tunnel over
  pompom needs `pompom_pipe_*` (retransmit) or a way to reconnect.

- **DNS (moe-netd ↔ pompom-dns-upstream):**
  1. **Upstream answers:** stop answers exceeding 1412 bytes. Either
     - rewrite the forwarded query's EDNS0 UDP size (OPT record) to at most 1412, or
     - when an answer is larger, send back a truncated reply (TC=1) so the client retries over TCP.
  2. **moe-netd queries:** reject queries over 1412 bytes before calling `pompom_client_connect`, and
     log why. Today it logs a generic send failure after already paying for a handshake.
  3. **Longer term:** use `pompom/dgram.h`. It splits messages up to `max_message` (default 1 MiB)
     into fragments and reassembles them. A lost fragment drops the whole message, which suits DNS
     because the resolver retries.

- **Everywhere:** use `POMPOM_MAX_PAYLOAD` instead of hard-coding 1460 or 4096 when sizing sends.

Receive buffers need no change. All consumers use buffers of at least 4096 bytes, and `*_recv` now
copies at most `bufsize` bytes (it used to write up to 1460 regardless).

## 3. Host tools can link a stale library (build hazard)

**Where:** `tools/build-pompom-upstream.sh:34–47` builds `libpompom.a` **only if
`${OUT}/libpompom.a` does not already exist**. It then compiles against `${POMPOM_SOURCE}/include`,
which is always current.

After this commit, an existing `build/.cache/pompom-upstream/` therefore gives:
- **Old library, new headers:** moe-tlsterm and pompom-dns-upstream link the old code while
  compiling against the new headers. They only use the opaque host API, so it links, but you are
  testing old pompom.
- **Old tools, new image:** the image (always rebuilt by `pompom-cute.sh`) runs the new code, so
  every link crosses versions. See §4.

**Fix:**
- **Now:** `rm -rf build/.cache/pompom-upstream` before running `build-pompom-upstream.sh`.
- **Durable:** rebuild whenever `POMPOM_COMMIT` (or `git -C "$POMPOM_SOURCE" rev-parse HEAD`)
  differs from a stamp file written next to the library.

## 4. Old and new peers on one link

Handshake flags are only used when both ends understand them, so most mixed pairs still connect.
With the 8-byte PSK MoeNix uses today:

| Client ↓ / Host → | old host | new host |
|---|---|---|
| **old client** | works as before | works; untagged main channel; **refused while the host demands cookies** (§5) |
| **new client** | works; untagged (old host ignores `POMPOM_HS_MAC`, HELLO padding is ignored) | tagged (Poly1305); cookies answered |

On mixed links:
- **No MAC:** traffic is untagged, same as before this commit.
- **Size mismatch:** an old sender may send 1445–1460-byte payloads, which a new receiver rejects.
  §2's fixes avoid this.
- **32-byte PSK:** only works when both ends are new and both use a 32-byte PSK. A mixed PSK size is
  refused in the handshake.

Rebuild the image and the host tools from the same pompom commit (§3).

## 5. HELLO cookies under load

**What changed:**
- A new host allocates nothing for a HELLO from an unknown address while it is "under load". Instead
  it replies with a 30-byte COOKIE, and allocates a peer only when a second HELLO echoes the cookie.
- The default mode is `POMPOM_COOKIE_LOAD`. "Under load" means more than **64 HELLOs per second
  from unknown addresses**, and it stays on for 5 s after the rate drops.
- New clients answer cookies automatically, at the cost of one extra round trip. Old clients send an
  unpadded HELLO and **cannot** answer.

**Why MoeNix hits this:** `forward_pompom` (`src/moe-netd/moe-netd.c:692–707`) opens a **new pompom
session for every DNS query**. Each session uses a new ephemeral source port, and the host counts
every address + port pair as an unknown address. More than 64 queries per second from one moe-netd
(boot, a browser loading a page) is enough to turn cookies on at pompom-dns-upstream.

**Consequences:**
- **New moe-netd:** each query gets one extra round trip (COOKIE plus a second HELLO) while the
  cookie window lasts.
- **Old moe-netd against a new upstream:** queries fail until the rate falls and the 5 s window ends.

**Fixes (pick one or more):**
1. **Pool sessions in moe-netd.** Keep one client per upstream and reuse it; its own comment already
   plans this ("a future revision will pool connections"). Pooling removes nearly all HELLOs, but the
   pooled session needs reconnecting on failure because the main channel is lockstep.
2. **Loopback upstream:** where the upstream is only reached from the host, it may call
   `pompom_host_set_cookie_mode(h, POMPOM_COOKIE_OFF)`. Do **not** do this on anything
   internet-facing: without cookies, spoofed HELLOs allocate peers.
3. **Cap and expire peers** on every host: `pompom_host_set_max_peers()` and
   `pompom_host_set_idle_timeout()`. Without an idle timeout, abandoned sessions stay allocated
   forever.

## 6. Connect timeout 3 s → 5 s

**What changed:**
- `pompom_client_connect*` is now a blocking wrapper over the non-blocking handshake.
- It resends HELLO at 250 ms, doubling up to 1 s, and gives up after `POMPOM_CONNECT_TIMEOUT_MS`
  (5000 ms). The old code sent one HELLO and waited 3 s.

**Effect:**
- A lost HELLO or ACCEPT now recovers instead of failing.
- A **dead** upstream takes 5 s to fail instead of 3 s:
  - **moe-netd:** worst case per upstream becomes 5 s connect + 3 s recv (`POMPOM_TIMEOUT_MS`,
    `src/moe-netd/moe-netd.c:69`) before `forward_request` tries the next one. With up to 8
    upstreams (`MAX_UPSTREAMS`), resolver timeouts stack up.
  - **moe-tlsproxy:** the CONNECT reply is delayed by up to 5 s when the registry host is down.

**Fix:** drive the handshake yourself with a shorter deadline:
```c
pompom_client_t *c = pompom_client_start(key, 8, host, port, 0);
int st = POMPOM_CONNECT_PENDING;
int64_t end = now_ms() + 1500;                          /* per-upstream connect budget */
while (st == POMPOM_CONNECT_PENDING && now_ms() < end)
    st = pompom_client_handshake_poll(c, (int)(end - now_ms()));
if (st != POMPOM_CONNECT_ESTABLISHED) { pompom_client_destroy(c); /* next upstream */ }
```
`pompom_client_socket(c)` also lets moe-netd poll all upstreams in parallel from one loop.

## 7. moe-tlsterm calls the host from several threads (pre-existing bug, now more dangerous)

**Where:**
- The main loop calls `pompom_host_recv` (`tools/moe-tlsterm.c:313`) and `pompom_host_send` for
  replies.
- Each peer's reader thread calls `pompom_host_send` concurrently (`:212`).
- The comment at `:131–134` claims the two "never write the same field concurrently".

**Why that claim is false:**
- **The session is shared:** a peer's `pompom_session_t` tx state and `tx_seq` belong to the host and
  are written by *every* send to that peer. The main loop and the reader thread both send to the
  same peer.
- **Peer lookup and removal race:** `pompom_host_send` looks the peer up in the host's hash tables
  while `pompom_host_recv` may be adding peers (the table can grow and reallocate) or removing them
  (CLOSE, or idle expiry if enabled, frees the peer).

**Before this commit:** a race produced garbled plaintext.

**After this commit:**
- **Tagged sessions die:** a race corrupts the keystream or sequence, the receiver rejects the tags,
  and the lockstep session stalls for good.
- **Crash risk:** a lookup can land on a freed peer or a reallocated table.

**Fix:** pompom objects are single-threaded (pompom `CLAUDE.md`, rule 4). Either:
- **Mutex:** hold one mutex around every `pompom_host_*` call (recv with a short timeout so senders
  don't starve), or
- **Single thread:** have reader threads hand data to the main loop (for example over a pipe) and do
  all sends from the main loop.

## 8. Keys: every consumer uses an 8-byte PSK (compatibility mode)

**Where:**

| File | Key |
|---|---|
| `src/moe-netd/moe-netd.c:80,168` | `key[8]` from `dns.toml`, 16 hex characters |
| `src/moe-tlsproxy/moe-tlsproxy.c:86` | hard-coded `g_pompom_psk[8]` = dev key `5005506050046005` |
| `tools/moe-tlsterm.c:73,102,280` | `--key`, 16 hex characters |
| `tools/pompom-dns-upstream.c:90,203` | `--key`, 16 hex characters |

pompom's `CLAUDE.md` describes `pompom.key` as a 32-byte PSK. The code above reads 8 bytes.

**What 8-byte mode means now:**
- **Same key every session:** the PSK itself is every session's cipher key, and nonces are 4 bytes.
- **Tags can be stripped:** handshake flags are not bound to the keys, so an on-path attacker can
  remove `POMPOM_HS_MAC` and force the main channel untagged. The ecosystem HMAC still catches
  tampering inside that session.
- **Still no confidentiality upgrade:** the ecosystem HMAC authenticates payloads but does not stop
  this downgrade.

**Upgrade to 32-byte PSKs (recommended):**
- **APIs:** `pompom_host_create_key(key, 32, port)`, `pompom_client_connect_key(key, 32, host, port, 0)`
  (or `pompom_client_start(key, 32, …)`).
- **What you get:** 16-byte nonces, fresh cipher keys for every session, handshake flags bound into
  the key derivation (stripping one breaks the connection), and mandatory tags.
- **Honest limit:** this is not 256-bit security. Each session is as strong as pompom's cipher under
  one 8-byte lane key.

**The key size must change on both ends of a link at once;** mixed sizes are refused. Changes:
1. **Parsing:** accept 64 hex characters (32 bytes) in `dns.toml`, `--key`, and `pompom.key`.
2. **moe-tlsproxy:** load the key from `pompom.key` instead of the hard-coded `g_pompom_psk`.
3. **Dev key:** replace the default `5005506050046005` with a 32-byte one in all four places.

---

## Other changes (nothing breaks)

- **ABI:** `pompom_session_t`, `pompom_dgram_config_t` and `pompom_dgram_stats_t` changed layout.
  MoeNix uses only the opaque host/client handles, but a stale object built against old headers still
  corrupts memory. Do a full rebuild; `pompom-cute.sh` already does.
- **Wire sizes (8-byte PSK):**
  - HELLO is 46 bytes (was 14).
  - ACCEPT is still 14 bytes.
  - COOKIE is 30 bytes.
  - With a 32-byte PSK, ACCEPT is 26 bytes.
- **Available for later:**
  - side channel (loss-tolerant): `pompom_*_send_side`, `*_recv_ex`
  - datagram mode (`pompom/dgram.h`)
  - non-blocking connect
  - peer caps and idle timeout
- **Not yet built on Linux:** the new asm (`asm/*/side_core.*`, `asm/*/mac_core.*`) has passed the
  stress suite only on macOS arm64 and on x86_64 under Rosetta. Build the MoeNix image on both
  `MOENIX_ARCH`es and run the pompom round trip (moe-netd → pompom-dns-upstream) before shipping.
  pompom's native x86 Linux CI job (`.github/workflows/ci.yml`) runs `make stress` on push.

## Checklist

- [ ] Pin `POMPOM_COMMIT` (or check out a worktree), so the image can't pick up an untested pompom
- [ ] §1 moe-tlsterm: local `MAX_PEERS` + `pompom_host_set_max_peers`
- [ ] §2 Chunk TCP tunnel sends to 1412 B (moe-tlsproxy, moe-tlsterm)
- [ ] §2 Cap DNS answers at 1412 B or truncate with TC=1 (pompom-dns-upstream); check query size in moe-netd
- [ ] §3 Clear `build/.cache/pompom-upstream`; add a rebuild stamp
- [ ] §5 Pool moe-netd sessions and/or set cookie mode; set idle timeout on hosts
- [ ] §6 Per-upstream connect budget via `pompom_client_start`
- [ ] §7 Serialize moe-tlsterm's host calls
- [ ] §8 (recommended) 32-byte PSKs end to end
- [ ] Rebuild image + host tools from the same commit; test DNS and the TLS tunnel on aarch64 and x86_64
