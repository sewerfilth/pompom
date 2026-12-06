# pompom v2

pompom is a messaging protocol with its own rolling cipher: no external
libraries, hot paths in assembly (arm64, x86_64) with C references. It protects
messages in transit. It is not a long-term storage format.

**For the design — the reconstruction principle behind these pieces,
the threat model, and how an outside system composes with the vault —
see `docs/ARCHITECTURE.md`. This document is the build, test, and API
reference: what the v2 code does today and how to move onto it.**

**v2 does not interoperate with v1.** v1's keystream exposed the cipher state, so
16 bytes of known plaintext broke a session. Move off v1.

## 1. Status

| | |
|---|---|
| Review | No independent security review. BLAKE3 is well studied; this implementation and the protocol around it are new. |
| Tested | macOS arm64, x86_64 under Rosetta; native Linux x86_64 and i686 in CI |
| Builds (mingw-w64), not yet CI-verified | Windows x86_64 and x86_32 — `libpompom.a`/`libpompom_beacon.a` and all four example binaries (`pompom_host`, `pompom_client`, `pompom_chain_example`, `pompom_beacon_runner`) build and link clean with real asm (`-f win64`/`win32`, `x64_abi.inc`'s Win64-ABI thunk, underscore-prefixed Win32 cdecl symbols), verified locally against `x86_64-w64-mingw32-gcc`/`i686-w64-mingw32-gcc`. See `make`'s `OS=windows` usage note. Not yet run under CI or on real Windows/MSVC, and not part of `make check` (see the next row). |
| Not tested | Nintendo Switch, MSVC specifically (only mingw-w64 verified), libFuzzer runs of the v2 code |
| Storage backend | Built on Windows: `src/store.c`, `src/vault.c`, `src/chain.c`, `src/wal.c` all gained a real Win32 path (previously each had its own `#if !defined(_WIN32)` whole-file guard, found and lifted one by one, not just store.c's). `MoveFileExA(MOVEFILE_REPLACE_EXISTING)` for atomic replace (POSIX `rename()`'s nearest equivalent there), `LockFileEx` for the advisory lock, `GetModuleFileNameA` for the executable-identity read. Caught and fixed two real bugs along the way, not just link errors: (1) a file handle from `_open` has to be closed *before* calling `MoveFileEx` on it — Windows refuses to rename a file still held open, unlike POSIX; (2) `open()` without `O_BINARY` defaults to text mode on Windows, silently corrupting any written byte sequence containing `0x0A` (inserts `\r`) — every raw `open()` writing binary state now passes `O_BINARY` (a `#define O_BINARY 0` fallback keeps POSIX builds unaffected). Verified for real, not just linked: built both x86_64 and x86_32 Windows binaries on a native x86_64 Ubuntu box (via SSH, mingw-w64 + nasm) and ran the actual `.exe` under Wine — vault create/enrol/score, a fresh-process `attempts` reopen (proving on-disk persistence, not just same-process state), and cage create/add/list all worked on both architectures. Same POSIX-only guard pattern in `src/beacon_proc.c` is untouched — that's sandboxed-process code, a different feature, not part of this fix. Switch (`__SWITCH__`) still has no backend; unrelated platform, not attempted. |

## 2. Keys

| Name | Size | Secret | Use |
|---|---|---|---|
| lower key (PSK) | 32 random bytes | yes | everything is derived from it; never sent |
| upper id | 16 bytes | no | `pompom_key_id(psk, id)`, one-way; for selecting a record. Not sent on the wire. |

The lower key must be random. No amount of mixing protects a guessable one.

## 3. Cipher

* Keystream: BLAKE3 keyed mode, `key = stream key`, `input = 16-byte nonce`,
  read as 64-byte blocks. The key is only ever an input to the compression
  function.
* Ratchet: `pompom_ratchet(state, receipt)` replaces the key with
  `BLAKE3_keyed(old key, generation, block, nonce, H(receipt))` and restarts the
  block counter.
* MAC: Poly1305 (RFC 8439), one-time key = first 32 bytes of the packet's first
  keystream block; payload starts at the next block.

## 4. Sessions and packets (`proto.h`, `net.h`, `dgram.h`)

Handshake, in the clear:

    HELLO  [nonce:16][cookie:20] ->
                                 <- COOKIE [cookie:20]   (only when demanded)
    HELLO  [nonce:16][cookie:20] ->
                                 <- ACCEPT [nonce:16]

Session keys: BLAKE3 key derivation over `psk, client nonce, server nonce, hello
flags, accept flags`, giving a key per direction for the main channel and a key
and nonce base per direction for the side channel.

Frame: `"P2" | type:1 | flag:1 | seq:4 | len:2 | ciphertext (<= 1444) | tag:16`.
Every encrypted packet is tagged. `tag = Poly1305(otk, header | 0^6 | ciphertext)`.

* **Main channel:** lockstep. After each packet both ends ratchet that direction
  with the packet's tag, so each packet changes the key of all later ones. A
  forged packet changes nothing.
* **Side channel:** loss tolerant. Fresh stream per sequence number, 64-packet
  replay window, keys do not ratchet.
* **Cookies:** `BLAKE3_keyed(host secret, address, client nonce, epoch, counter)`.

## 5. Chunk sets and chains (`chain.h`, `beacon.h`, `setwire.h`)

For whole messages up to 64 KiB over any transport. One chain is one direction,
with a public 16-byte chain id: use a different id per direction, and never
restart a deleted chain under an old one. `net.h` and `dgram.h` do
**not** use chains; they send ratcheted single packets.

### 5.1 Flow

    sender                        receiver
    seal -> manifest per beacon -> beacons: check tag and chunk hash, queue
            + chunks               |
                                   v
                                  assembler: apply chunks in index order,
                                  re-scramble the queue, compile, commit
    ack  <------- 88 bytes ------- last_ack

A working program is in `examples/chain.c` (`make examples`).

### 5.2 Guarantees

* **All or nothing.** Chunks are encrypted under a random set key, which is
  stored masked by a hash of every ciphertext chunk. Without all of them,
  unaltered, the set key cannot be computed.
* **Generation per chunk.** Applying chunk i advances the set's chain with the
  chunk's hash; every held chunk is re-scrambled under the new value. A set
  commits only if the final value meets the sealed commitment.
* **Collapse.** A commit replaces the root with a function of the old root, all
  chunks, and fresh randomness from both ends. The old arrival keys stop working.
* **Atomic commit.** Root, generation, delivered message, ack and log head are
  one encrypted, authenticated file, written aside, synced and renamed. Every
  write uses a new nonce.
* **Delivery.** A committed message stays pending until `consumed()`. After a
  crash it is delivered again under the same set id.
* **Retransmission** sends identical bytes. The sender cannot seal another
  message until the ack arrives. Ask for repeats from your transport; if an ack
  is lost, send `pompom_chain_last_ack` again.

### 5.3 Attempt log

`<state>.log`, one hash-chained entry per commit or failed convergence: time,
generation, set id, pass/fail and the BLAKE3 hash of the executable that made the
attempt. `pompom_chain_attempts` returns -1 if committed entries were edited,
reordered or cut off. It records only attempts made through this library, and
packets rejected for a bad tag are not logged.

### 5.4 Scars

A ring of 8 slots in the state file. Each commit overwrites one with a value
derived from the new root and both ends' fresh randomness. Failures write none.
The slots are only written: nothing reads them and no API exposes them.

### 5.5 Beacons

`libpompom_beacon.a` links only the set wire format and BLAKE3. A beacon holds
one arrival key for one generation; reopen beacons after each commit with a new
`pompom_chain_assignment`. Assignments and reports are flat bytes, so they can
cross a pipe, shared memory or a VM boundary. The assembler rechecks everything.
Beacons in the same process organise work; they do not isolate it.

### 5.6 Set packet layout

    common    kind:1 | beacon:1 | beacons:1 | 0:1 | generation:8 | set_id:16
    manifest  count:2 | total_len:4 | merkle_root:32 | sealed:112
    chunk     index:2 | len:2 | path_len:1 | path:32*path_len | data

A 16-byte BLAKE3 tag under the beacon's arrival key is spliced into the body at
an offset derived from that key and the packet length.

## 6. What v2 does not protect against

* **A leaked lower key.** With it and a recorded handshake, a session can be
  derived: there is no key exchange. With it and recorded sets, a chain can be
  followed from the start.
* **A stolen current root.** Someone who also sees the following traffic can
  follow the collapses, since the fresh values are sealed under keys they hold.
* **Rollback.** Restoring an older state file and log together is not detected.
  That needs a counter outside the machine's snapshots (TPM, server).
* **Old disk blocks.** "Burning" replaces keys; SSDs and copy-on-write file
  systems may keep earlier blocks.
* **An administrator on the same machine** can read memory. Masking the root and
  moving the tag slow analysis; nothing depends on them for secrecy.
* **Non-repudiation.** Everything is symmetric: whoever can verify can also seal.
* **The session WAL** (`wal.h`) stores a live key. Restoring an old entry on the
  sending side repeats keystream.

## 7. Moving from v1

| v1 | v2 |
|---|---|
| 8- or 32-byte PSK | 32 bytes only |
| `pompom_init(st, key[8], nonce[4])` | `pompom_stream_init(st, key[32], nonce[16])` |
| `POMPOM_BLOCK_SIZE` 16 | **64**: check every buffer passed to `pompom_block`/`blockN` |
| `pompom_session_init` | `pompom_session_init_key(s, key, 32)` |
| `pompom_host_create(key, port)` | `pompom_host_create_key(key, 32, port)` |
| `pompom_client_connect(key, h, p)` | `pompom_client_connect_key(key, 32, h, p, 0)` |
| `pompom_client_connect_side` | `pompom_client_connect_key(..., POMPOM_CLIENT_SIDE)` |
| `pompom_dgram_host` / `_connect` | `pompom_dgram_host_key` / `pompom_dgram_connect_start` + `_poll` |
| `pompom_session_offer_mac` | gone; tags are always on |
| `KEY32ONLY=1` | gone; it is the only mode |
| wire magic `PP` | `P2` |
| WAL format 1 | format 2; old files are refused |

Data encrypted with v1 `pompom_crypt` cannot be decrypted by v2. Decrypt it with
v1 first, then re-encrypt. The v1 sources remain on the `v1-legacy` branch.

## 8. Building and testing

    make            # libpompom.a and libpompom_beacon.a
    make check      # BLAKE3 vectors, unit/bench, chain, vault, largefile, beacon_proc, stress (UDP ports 9910-9945)
    make examples
    make ARCH=x86_64 CC="cc -arch x86_64" check     # Rosetta

    # Windows cross-compile (mingw-w64; MSVC untested). Library + examples
    # only — `make check`'s chain/vault/largefile/beacon_proc/stress tests
    # need src/store.c, which has no Windows backend yet (section 1).
    make ARCH=x86_64 OS=windows CC=x86_64-w64-mingw32-gcc AR=x86_64-w64-mingw32-ar examples
    make ARCH=x86_32 OS=windows CC=i686-w64-mingw32-gcc   AR=i686-w64-mingw32-ar   examples

Programs link `libpompom.a`; beacon-only processes link `libpompom_beacon.a`.
On Windows, programs also link `-lws2_32 -lbcrypt` (`LDLIBS`, already
wired into the Makefile's own link rules under `OS=windows`).

## 9. Vault (`pompom/vault.h`)

A run-only dictionary, separate from a chain: `pompom_vault_score` never
returns which answer it gave.

* **Codes.** `pompom_vault_code(lower, name)` is `XXXX-XXXX-XXXX`: a one-way
  function of the 32-byte lower key and a name, same alphabet and shape as
  Baopai's B code. A code identifies an entry; it authorizes nothing.
* **Table.** A fixed array of slots, every byte random from the moment the
  file is created. `pompom_vault_enrol` turns one slot real: a secret and a
  mark, both plausible as noise. Nothing in the file distinguishes a real
  slot from an untouched one without the lower key and the right token.
* **Score, not open.** `pompom_vault_score(code, token)` always returns OK.
  With the current token it returns the entry's value and the only token
  that will work next time; the entry's secret has already mutated. With
  anything else — wrong token, reused token, unknown code — it returns a
  value and next-token drawn from a shared trash bucket that the attempt
  itself stirs, deterministically, so a given wrong answer always looks
  the same on replay but never looks like the real one. Right or wrong,
  the whole file is rewritten with a fresh nonce and the attempt is logged.
* **Derivation.** `pompom_vault_derive(parent, child name)` reads and mutates
  the parent exactly as a passing score would, then folds the parent's
  spent value into fresh randomness to seed a brand-new child entry. The
  child is a snapshot: later activity on the parent does not move it, and
  the parent's token is spent, so deriving twice from the same state is
  not possible without first scoring the parent again to learn its next
  token (which this API does not expose, by design).
* **Cross-vault derivation.** `pompom_vault_derive_into(parent vault,
  parent code, child vault, child name)` is the same operation across two
  open vaults — possibly two files, possibly two different lower keys —
  instead of within one. The parent's spent value never leaves this call
  to pass through caller memory on its way to seeding the child. This is
  the one primitive a "multi-vault" layout needs: a single vault is still
  the primary unit, derivation (same-file or cross-file) is how one entry
  seeds another, and anything beyond that — a registry of vault kinds, a
  policy for which vault seeds which, propagating a scar from one vault to
  another automatically — is orchestration the caller builds on top, not
  something this library takes on (`CLAUDE.md`: not a framework).
* **Log.** The owner's `pompom_vault_attempts` is the only place pass and
  fail are told apart; it is not visible to whoever is scoring.
* **Caller.** `pp_caller_id` uses the kernel's code-directory hash
  (`csops`) when the running binary is codesigned; otherwise BLAKE3 of the
  executable file. Chains and the vault both use it for their logs.

## 9a. Cage (`pompom/cage.h`) and the CLI/GUI

A cage is a named group of vault entries, nothing more: a local
manifest mapping a group name to a list of (member name, code) pairs,
persisted as its own flat file next to the vault. It holds no secret —
a code authorizes nothing by itself (section 9) — and never stores a
token; the caller's own flow still holds and spends tokens exactly as
without a cage. See `include/pompom/cage.h`'s header comment for why
this stays a thin manifest rather than a new primitive, and
`test/cage_test.c` (22 checks: create/open, add/remove/find/get,
duplicate-name and out-of-range rejection, persistence across close
and reopen).

`cli/pompom_cli.c` (`make cli` → `build/<arch>/pompom`) is a small CLI
over `vault.h` and `cage.h`: `pompom vault create/enrol/score/derive/
attempts` and `pompom cage create/add/remove/list`, every secret
moving through it as a hex string on argv/stdout — keeping that off a
shell history is the caller's job, same as any credential-bearing CLI.

`gui/pompom_app.py` is a PyQt6 app over that same CLI (no logic of its
own beyond driving it and showing raw output) walking the full flow
end to end: create a vault, enrol, score, derive, read the attempt
log, then group entries into a cage. See `gui/README.md`.

## 10. Large files (`pompom/largefile.h`)

A chain seals at most 64 KiB at a time, one set at a time: the next seal is
BUSY until the receiver's ack arrives. This layer drives that loop for a
buffer of any size — split into an ordered run of pieces, each one a normal
chain message — the same way the caller already drives a chain: step,
wait for commit, ack, step again. See `test/largefile_test.c`.

Compression is a pointer to four functions the caller supplies (`bound`,
`compress`, `decompress`, a context), applied once to the whole buffer
before splitting. **pompom does not ship one.** Two reasons: pompom has no
sibling dependency by design (`CLAUDE.md`), and LSC's own codec is lossy by
construction — it needs reconciliation layers and trained weights to reach
bit-exact, which is a per-deployment decision this layer should not make
for you. Wire in `lsc_spear_stream_encode`/`decode` or `lsc_rans_encode`,
or a plain lossless compressor, by filling in that struct.

## 11. A beacon as its own process (`pompom/beacon_proc.h`)

A beacon's API is already flat bytes with no pointers (section 5.5); this
puts a process boundary at that same seam, not just a library one.

`pompom_beacon_proc_open(runner_path, assignment)` forks and execs
`tools/pompom_beacon_runner` and sends it the assignment over a pipe.
That binary links only `libpompom_beacon.a` — the linker can show it holds
no root key — and on the way in applies a best-effort, platform-specific
sandbox: `SECCOMP_MODE_STRICT` on Linux (read, write, `_exit` and
`sigreturn` on its already-open fds only, nothing else), `sandbox_init`
with `"no-network"` on macOS. `pompom_beacon_proc_push`/`_report` then
talk the same push/report shape as a beacon called directly, over the
pipe. The parent process never runs the beacon's own code.

What is load-bearing here is the process boundary and the flat-byte
protocol, not the sandbox step — that part is best-effort and treated as
such everywhere else in this document too. A VM boundary or a container
fits the same seam; `pompom_beacon_proc.c` is the reference for wiring one
in. Windows and Switch have no process backend (`_open` returns NULL),
same as chains on those platforms. See `test/beacon_proc_test.c` for a
full message carried through a real forked, sandboxed child.

## 12. Whole messages over the main channel (`dgram.h`)

`pompom_dgram_recv` already returns main-channel data as one result with
`cls = POMPOM_DG_MAIN`, but only one packet's worth (`POMPOM_MAX_PAYLOAD`,
1444 bytes) at a time — a bigger message needed the loss-tolerant
fragmentation path instead, which drops the whole message on any lost
fragment and gives no atomicity.

`cfg.whole_message = 1` (both ends) frames every main-channel packet as
one piece of a larger message. `pompom_dgram_send_whole` sends it;
`pompom_dgram_recv` then holds pieces until the message is complete and
returns it whole, still `cls = POMPOM_DG_MAIN`, of any size up to
`max_message`. With this on, a raw `pompom_host_send`/`pompom_client_send`
on the main channel is read as a malformed piece and the reassembly in
progress is dropped — the two sides must agree on the setting.

**This is not `pompom/chain.h` wired into dgram**, and it does not claim
to be the planned row in full. The two don't fit together without
changing what one of them means: a chain seals and acks one set at a
time to a transport you drive yourself, with disk state that survives a
crash and a scar/log trail; the main channel is a live, lockstep session
with no disk state of its own, where "a lost packet stalls the session"
(net.h) by design. This closes the part of that gap that does fit —
*whole* messages, not just one packet — without pretending the rest is
solved. For a message that must survive a crash, use `pompom/chain.h`
directly, over whatever transport you have, as `examples/chain.c` does.

## 13. Open v2 scope

Everything below is v2 scope, not a separate wishlist to revisit later —
section 1's "Status" is incomplete until every row here reads "Built."
Some rows are fully built, some partly, some not started; none are
optional extras outside v2's boundary. Keep this table current as the
actual tracker for what v2 still owes, including the cross-repo rows
(cascade↔vault wiring, `CC_WITH_POMPOM` on Windows) that
`../cutecontainer/docs/CUTECONTAINER-HARDENING.md` also tracks from the
other side, and that `docs/ARCHITECTURE.md` section 4 covers as a
general composition pattern.

| Idea in the plan | State in v2 |
|---|---|
| Upper (visible) / lower (hidden) keys | Built: `pompom/vault.h`, section 9. |
| Hidden position-based registry | Built as the vault's slot table (section 9). Integrated with sessions and chains at the one point that's actually sound: `pompom/vault_bind.h`'s `pompom_host_create_from_vault`/`pompom_chain_create_from_vault` key a long-lived host or chain from one vault score. Deliberately NOT integrated for "connect" or "reopen" — the vault mutates its secret on every score (section 9), so a second independent score of the same entry can never reproduce the first score's key; `vault_bind.h`'s own header comment and `test/vault_bind_test.c` demonstrate this directly rather than paper over it. A reconnecting client or a reopened chain needs its key delivered through some other channel; that is true of any vault client, not a gap in this wiring. |
| BLAKE3 namespace between a real and a fictional dictionary | Built in the vault: every slot is BLAKE3 noise; a real one differs only under the lower key and token (section 9). |
| Cascade taking its value from a secured dictionary | Built, cross-repo: `cc_cascade_plot_from_vault` in cutecontainer's `crypt/cascade.c`, behind its `CC_WITH_POMPOM` flag, scores a vault entry for the cascade's seed instead of taking a bare one. `tests/test_cascade_vault.c` on cutecontainer's side, 9/9. See `docs/ARCHITECTURE.md` section 4 for the general pattern this is an instance of. |
| `CC_WITH_POMPOM` reaching Windows | Further built: pompom's storage backend (previous row) closes the half of this row that was "more fundamental" — `pompom_vault_create`/`open` now actually work on Windows, verified end to end under Wine, not just linking. One blocker remains, deliberately not worked around: pompom's Windows build is mingw-w64-verified only, never MSVC, and cutecontainer's own Windows CI builds with MSVC — an untried toolchain pairing, not a known-good one. cutecontainer's `CMakeLists.txt` refusal and `CUTECONTAINER-HARDENING.md` section 3a need a second pass to drop the now-resolved store.c half of their reasoning and keep only the toolchain-pairing half; not done yet as of this row. Closing this row fully needs either an MSVC-verified pompom build, or cutecontainer building with mingw-w64 too. |
| Bytes on disk earmarked by the OS or pompom against replay | Deliberately out of scope: see section 6, "Rollback." Collapsing keys and re-encrypting on every write mean a restored old file cannot be driven forward, but nothing here or anywhere in software on this machine can refuse to read a copy that is byte-for-byte a past, legitimate state, without a counter outside it (TPM, server). |
| Every key check mutating state | Chains: commits and failed convergence change the file. The vault goes further: every score, pass or fail, rewrites it. Rejected packets and opening either do not. |
| Score as a scar that traps misuse | The vault's trash bucket (section 9) is the scoring/trapping piece. The chain's scar ring now has a reader, `pompom_chain_scars` (section 5.4); the two stay separate subsystems by design — a chain's scars are a record of collapses, not a trap. |
| Logging the attempting executable's signature | `pp_caller_id`: the OS code-signature hash on macOS when the binary is signed, else a file hash (section 9). Other platforms still fall back to a file hash; no Windows Authenticode or Linux IMA support. |
| Derivative keys mutating the secret | Built: `pompom_vault_derive` and, across two open vaults, `pompom_vault_derive_into` (section 9). A child's secret descends from the parent's value at the moment of derivation; deriving spends the parent's token exactly as a passing score would. |
| Multi-vault layouts (separate Identity/Receipt/Session/Container vaults, one deriving another) | `pompom_vault_derive_into` (section 9) is the primitive this needs. A registry of vault kinds, and any automatic cross-vault scar propagation, is orchestration for the caller to build — not planned inside this library. |
| A `.cute` folder assembled by compilation | Resolved out of pompom's scope, not built here: a `.cute` folder is cutecontainer's own format, not pompom's. If it's ever built, it belongs in cutecontainer as an optional extension (the same off-by-default, flat-sibling shape as `CC_WITH_POMPOM`/`CC_WITH_EMMR`), not inside this repo. See `../cutecontainer/docs/CUTECONTAINER-HARDENING.md`, "Future extensions" — no design exists yet, so nothing is scaffolded there either; this row stays closed on pompom's side regardless of when or whether that happens. |
| Large files, chunked, with LSC compression | Built: `pompom/largefile.h` (section 10). Splits a buffer of any size into an ordered run of sets, driven one at a time; compression is a pluggable codec the caller supplies. pompom does not ship an LSC adapter — see section 10 for why. |
| Hypervisor-style separation | Built: `pompom/beacon_proc.h` + `tools/beacon_runner.c` (section 11). A beacon as its own process, linked only to the beacon library, with a best-effort OS sandbox. |
| `net.h` / `dgram.h` delivering only committed messages | Partly built: `pompom_dgram_send_whole`/`cfg.whole_message` (section 12) deliver a whole message atomically over the main channel. It does not use `pompom/chain.h` and gives no crash durability — that is a deliberate, narrower reading of this row; see section 12 for why. |
| cutecontainer relying on pompom, independent of ML-KEM | Built, on cutecontainer's side, independent of pompom's vault specifically: its signature break is fixed (real multi-tree Schnorr, section 4 of `CUTECONTAINER-HARDENING.md`) and its encapsulation break is fixed with an in-house multi-key X25519 KEM (`crypt/cascade_kem.h`), not ML-KEM and not pompom-backed — no cutestack sibling has asymmetric EC primitives for cutecontainer to depend on instead of its own curve.c (`docs/ARCHITECTURE.md` section 4/6). `CC_WITH_POMPOM` remains a separate, optional KDF/vault-seed composition, unrelated to this fix. |
| A second keystream backend, so pompom isn't welded to BLAKE3 | Built: `include/pompom/sha3.h`/`src/sha3.c` (pompom's own copy of the SHA3-256/SHAKE256-over-Keccak-f[1600] reference, not a sibling dependency on cutecontainer's copy, which backs its `cascade_kem`). `pompom_state_t` carries a `backend` field; `pompom_stream_init_backend(..., POMPOM_BACKEND_SHA3)` opts in, `pompom_ratchet` stays within the chosen backend's primitive for key derivation too. Not exposed as a per-session negotiated flag — see `docs/WHITEPAPER.md` section 3 for why. |
| In-house hardening review for BLAKE3/SHA3, similar to emmr-aes's | Planning docs (`docs/BLAKE3-MAPPING.md`, `docs/SHA3-MAPPING.md`) led to two built accessories, not a full in-house review of either primitive: `include/pompom/cadence.h`/`src/cadence.c` (SHA3-backed cadence sidecar — a SHAKE256 signature over a measured, caller-supplied time delta accepted within a tolerance window, keyed by a direction's value; not a hardware identifier, not a liveness challenge; `make cadence`, 15/15) and `include/pompom/blake3_masked.h`/`src/blake3_masked.c` (first-order boolean-masked BLAKE3 compression, pinning emmr-aes's "mask the one nonlinear op, let linear ops ride free" architecture onto BLAKE3's mod-2³² addition the way emmr-aes already does for AES's S-box — covers the single-chunk keyed-hash shape `src/cipher.c` actually uses, correctness-proven against `pompom_b3_compress_ref`/`pompom_b3_keyed`, not yet leakage-tested; `make blake3_masked`, 11/11). A full implementation-level review of either primitive (constant-time verification, TVLA leakage testing of the masked adder) remains open. |
| Threat model, security test suite, whitepaper | Built: `docs/THREAT-MODEL.md` (assets, adversary classes, a claim-to-test map), `test/security_test.c` (19/19 — backend divergence, ratchet key replacement and backward-reconstruction resistance, cage/vault at-rest plaintext-leak checks), and `docs/WHITEPAPER.md` tying the design thesis, threat model, test evidence, and real benchmark/brute-force numbers into one presentable document. `make security` runs the new suite, and it's also in `make check`'s target list — `make check` now runs clean end to end (53/53 in the stress suite; see the next row for why it didn't at first). |
| WAL checkpoint/recover failure (self-inflicted by this session's own `backend` field) | Fixed: when `pompom_state_t` gained `uint8_t backend` (for the SHA3 keystream backend, two rows up), its size went from exactly 64 bytes to 65, so the compiler padded it to 72 — 7 trailing bytes `pompom_stream_init_backend` never zeroed, left as stack garbage. `test/bench.c`'s WAL test compares the struct's raw bytes, so a recovered (zeroed-then-field-filled) state no longer matched a freshly-initialized one even though every named field was equal — an artifact of the padding, not of WAL logic. Separately, and more importantly: `pompom_wal_checkpoint`/`_recover`'s own `wal_entry_t` had no `backend` field at all, so recovering a session would have silently resumed it under BLAKE3 even if it had been running SHA3 — a real correctness gap, not just a test artifact. Fixed both: `pompom_stream_init_backend` now `memset`s the whole struct before filling named fields (deterministic padding), and `wal_entry_t` gained its own `backend` byte, checkpointed and restored across recovery (`WAL_VERSION` bumped 2→3, since this changes the on-disk entry layout). `make test` 13/13, `make check` clean through to the CLI build. This was wrongly reported in an earlier pass as "pre-existing and unrelated" — it was introduced by this session's own backend-plurality change; corrected here. |
| In-memory churn + overlap test, cost-efficiency estimate | Built: `test/churn_test.c` (`make churn`, also in `make check`) ratchets one state 200,000 times per backend purely in RAM (no disk I/O in the loop) and sorts the resulting keystream digests to directly check for any collision between an early and a late state's output — 0 found for both backends. Reports a deliberately rough ratchets-per-second-per-$500 figure against a stated cheap reference machine, for an order-of-magnitude "is this viable on inexpensive hardware" read, not a precise benchmark. Folded into `docs/WHITEPAPER.md` section 6. |
| Chain mutation: additive + cipher-ratchet modes, keycard data ratchet | **Fully built**, all four §7 delivery-spec pieces plus the core mechanism: `include/pompom/keycard.h`/`src/keycard.c` — `pompom_keycard_derive` (§3's `R + {directions} → distinct manifest`), `pompom_keycard_additive` (§2.1), `pompom_keycard_direction_from_vault` (vault-compatible-not-vault-dependent bridge), and `pompom_keycard_authorize` (§7.4's core: derive-then-compare governance) — `test/keycard_test.c`, 23/23. §7.1 cipher-ratchet commit markers: `include/pompom/ratchet_marker.h`/`src/ratchet_marker.c` (`pompom_ratchet_marker_make`/`_verify`, governance-gated `pompom_ratchet_propose`) — `test/ratchet_marker_test.c`, 15/15. §7.2 manifest lineages: `include/pompom/lineage.h`/`src/lineage.c`, a `cage.h`-shaped flat registry, built **strict** (a recorded manifest can never become a direction for a further derivation under the same root — recursive governance is a deliberate non-goal, to keep a lineage's graph bounded) — `test/lineage_test.c`, 16/16. §7.3 access token layer: `include/pompom/access_token.h`/`src/access_token.c` (`pompom_access_token_issue`/`_verify`/`_reissue`, MAC'd by a direction's own value, expiry checked by the caller's own clock, reissue a wrapper not a re-derive) — `test/access_token_test.c`, 16/16. All four new test targets are folded into `make check`. Docs synced: `THREAT-MODEL.md` (new claim-to-test rows), `WHITEPAPER.md` §4, `ARCHITECTURE.md` §7, and `KEYCARD-DATA-RATCHET.md`'s own status line and §7 subsections, all updated from "spec" to "built." §8's web-hosting derivative stays explicitly a separate cutestack project, not pompom's to build. Also built: `include/pompom/fabric.h`/`src/fabric.c`, a scoped generalization of `lineage.h` — one file, many named scopes, each its own lineage keyed by its own root id with its own entry cap, instead of one-file-per-root and a single global cap. `lineage.h`/`.c` kept as-is for single-root callers. Both now carry a proper tri-state `shape_state` (MATCHED/UNANCHORED/DIVERGED) instead of a boolean — widening it surfaced and fixed a real latent bug, where the old "find the reference entry" scan could mistake an un-anchored entry recorded before any reference existed for the reference itself; fixed by tracking the designated reference entry explicitly (`is_reference`) rather than inferring it, with a version bump (`POMPOM_LINEAGE_VERSION`/`POMPOM_FABRIC_VERSION` 1→2) for the on-disk layout change. `test/lineage_test.c` (`make lineage`, 20/20) and `test/fabric_test.c` (`make fabric`, 38/38) both cover the UNANCHORED case and reject a second reference entry. Two further weaknesses, raised directly by the user and reframed as explicit design stances (not defects) in a follow-up pass, are now built rather than just documented: (1) `include/pompom/access_handshake.h`/`src/access_handshake.c` — a challenge-response liveness check on top of the access-token layer's passive `expires_at` field, so a captured `(token, response)` pair cannot answer a fresh, different nonce; one challenge-response, not a session protocol, and does not replace expiry — `test/access_handshake_test.c`, 8/8. (2) opt-in scoring over lineage/fabric entries: `pompom_lineage_record_scored`/`pompom_fabric_record_scored` add a per-entry MAC keyed by a caller-supplied `scoring_key` never written to the file, verified by `pompom_lineage_entry_verify_score` — catches a hand-edited or forged entry the way `vault.h`'s `score()` catches a wrong token, by what it fails to validate, not by anything the file format itself enforces; an unscored entry still has no tamper-evidence at all. On-disk format bumped again (`POMPOM_LINEAGE_VERSION`/`POMPOM_FABRIC_VERSION` 2→3). `test/lineage_test.c` (`make lineage`, 26/26) and `test/fabric_test.c` (`make fabric`, 44/44) both cover scoring. Also, `keycard.h`'s "never verifies a direction is genuine" gap was reframed and given direct test coverage of the property that actually matters: ISOLATION — a captured direction derives a valid solo manifest (accepted replay) but leaks neither a sibling's value nor the root, and a forged value (right id, wrong value) derives an unrelated manifest — `test/keycard_test.c`, 27/27. Docs synced across `KEYCARD-DATA-RATCHET.md`, `THREAT-MODEL.md`, `WHITEPAPER.md` for all three. |
| Sibling projects (chxx, latentrouter, pim, prong) on v2 | `prong` ported: its `PRONG_WITH_POMPOM` scramble backend now calls `pompom_stream_init` (32-byte key, 16-byte nonce) instead of the gone v1 `pompom_init`; full `make WITH_CATIME=1 WITH_POMPOM=1 WITH_EMMR=1 test` passes. `pim` ported: `pompom_host_create`/`pompom_client_connect` (gone in v2) are now `pompom_host_create_key`/`pompom_client_connect_key`; pim's own public API (`pim_server_create`, `pim_client_connect*`) widened from an 8-byte to a 32-byte key to match (a breaking change for pim's own callers, not just an internal swap — v2 has no 8-byte PSK option, section 2); verified end to end with a real client→server UDP send, not just a clean build. `chxx` ported: `src/lsc_codec.c`'s encrypted-blob path, the CLI's `-k`/`-n` hex args, and `bench/bench_pompom.c` all moved from the gone v1 `pompom_init`/`pompom_session_init`/8-byte-key to v2's `pompom_stream_init`/`pompom_session_init_key`/32-byte key (16-byte nonce) — a breaking change to chxx's own CLI contract (`-k HEX16 -n HEX8` → `-k HEX64 -n HEX32`), same shape as pim's. Verified: `codec_test` 7/7, a real CLI encrypted round trip (bit-exact), and `bench_pompom`'s atomic checks (crypt, padlock, packet codec) all `ok`. `latentrouter` ported: `LR_KEY_BYTES`/`LR_NONCE_BYTES` (used in every `key[LR_KEY_BYTES]`/`nonce[LR_NONCE_BYTES]` signature across the whole header) widened 8/4 → 32/16, and every `pompom_init` call across `latentrouter.c`/`sbox.c`/`ortho.c`/`prop.c`/`route.c`/`lr_tower.c`/`hemi.c` renamed to `pompom_stream_init`. Caught and fixed a real bug along the way: `test/monolith_usage.c` called `pompom_block` into a 16-byte buffer, which v2's 64-byte `POMPOM_BLOCK_SIZE` would have overflowed. Verified: full `make test` (14 suites, 0 failures), including seal/unseal bit-exactness, wrong-key rejection and tamper rejection against the real v2 cipher. All four siblings (`prong`, `pim`, `chxx`, `latentrouter`) are now ported. |
