# pompom v2

pompom is a messaging protocol with its own rolling cipher: no external
libraries, hot paths in assembly (arm64, x86_64) with C references. It protects
messages in transit. It is not a long-term storage format.

**This describes what the v2 code does today. It is not the whole hardening plan;
section 9 lists what is planned and not built.**

**v2 does not interoperate with v1.** v1's keystream exposed the cipher state, so
16 bytes of known plaintext broke a session. Move off v1.

## 1. Status

| | |
|---|---|
| Review | No independent security review. BLAKE3 is well studied; this implementation and the protocol around it are new. |
| Tested | macOS arm64, x86_64 under Rosetta; native Linux x86_64 and i686 in CI |
| Not tested | Windows (MSVC/MinGW), Nintendo Switch, libFuzzer runs of the v2 code |
| No storage backend | `pompom/chain.h` on Windows and Switch: `create`/`open` return NULL |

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

Programs link `libpompom.a`; beacon-only processes link `libpompom_beacon.a`.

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

## 13. Planned, not built

| Idea in the plan | State in v2 |
|---|---|
| Upper (visible) / lower (hidden) keys | Built: `pompom/vault.h`, section 9. |
| Hidden position-based registry | Built as the vault's slot table (section 9); not integrated with chains or sessions. |
| BLAKE3 namespace between a real and a fictional dictionary | Built in the vault: every slot is BLAKE3 noise; a real one differs only under the lower key and token (section 9). |
| Cascade taking its value from a secured dictionary | The dictionary now exists (the vault) but cutecontainer's `cascade.c` does not call it; still cross-repo work. |
| Bytes on disk earmarked by the OS or pompom against replay | Deliberately out of scope: see section 6, "Rollback." Collapsing keys and re-encrypting on every write mean a restored old file cannot be driven forward, but nothing here or anywhere in software on this machine can refuse to read a copy that is byte-for-byte a past, legitimate state, without a counter outside it (TPM, server). |
| Every key check mutating state | Chains: commits and failed convergence change the file. The vault goes further: every score, pass or fail, rewrites it. Rejected packets and opening either do not. |
| Score as a scar that traps misuse | The vault's trash bucket (section 9) is the scoring/trapping piece. The chain's scar ring now has a reader, `pompom_chain_scars` (section 5.4); the two stay separate subsystems by design — a chain's scars are a record of collapses, not a trap. |
| Logging the attempting executable's signature | `pp_caller_id`: the OS code-signature hash on macOS when the binary is signed, else a file hash (section 9). Other platforms still fall back to a file hash; no Windows Authenticode or Linux IMA support. |
| Derivative keys mutating the secret | Built: `pompom_vault_derive` and, across two open vaults, `pompom_vault_derive_into` (section 9). A child's secret descends from the parent's value at the moment of derivation; deriving spends the parent's token exactly as a passing score would. |
| Multi-vault layouts (separate Identity/Receipt/Session/Container vaults, one deriving another) | `pompom_vault_derive_into` (section 9) is the primitive this needs. A registry of vault kinds, and any automatic cross-vault scar propagation, is orchestration for the caller to build — not planned inside this library. |
| A `.cute` folder assembled by compilation | Not built. |
| Large files, chunked, with LSC compression | Built: `pompom/largefile.h` (section 10). Splits a buffer of any size into an ordered run of sets, driven one at a time; compression is a pluggable codec the caller supplies. pompom does not ship an LSC adapter — see section 10 for why. |
| Hypervisor-style separation | Built: `pompom/beacon_proc.h` + `tools/beacon_runner.c` (section 11). A beacon as its own process, linked only to the beacon library, with a best-effort OS sandbox. |
| `net.h` / `dgram.h` delivering only committed messages | Partly built: `pompom_dgram_send_whole`/`cfg.whole_message` (section 12) deliver a whole message atomically over the main channel. It does not use `pompom/chain.h` and gives no crash durability — that is a deliberate, narrower reading of this row; see section 12 for why. |
| cutecontainer relying on pompom, independent of ML-KEM | Not started. Its known encapsulation and signature breaks are unfixed. |
| Sibling projects (chxx, latentrouter, pim, prong) on v2 | Not ported; they use v1 calls. |
