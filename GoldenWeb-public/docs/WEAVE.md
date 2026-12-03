# Two-dimensional ledger lattice (Weave)

> A ledger that is centralized yet decentralized.
> The two properties are placed on **different axes** so they don't conflict.

Code: `weave.h` (public — shared with nodes and verification tools), the hub server (sealing, API),
`edgenode.h` (the edge itself), `verify.cpp` (independent verification).
The lattice tests live on the hub server side (logic tests + real TCP tests).

---

## 1. Why two axes

As `ARCHITECTURE.md` diagnosed, MeshChain (distributed consensus) and GoldenWeb (hub-only commits)
never merged because **they competed on the same layer**. You can't give two answers at once
to the single question "who commits?".

So the question was split in two.

| Question | Answer | Axis |
|---|---|---|
| Who sets the order and commits | one hub | vertical axis (central) |
| Who testifies to the history the hub set | several mutually independent edges | horizontal axis (distributed) |

Commits keep happening immediately at the center (a property payments need). In exchange, the hub can't own
the **history** of those commits alone, because the edges each hold a copy they've signed.

```
        horizontal axis (space) — edge lanes, each signed with its own key
        ─────────────────────────────────────────────▶
   lane A :  a1 ──── a2 ──────── a3 ──────── a4
               ╲       ╲   ╲       ╲           ╲
   lane B :  b1 ──── b2 ──╳── b3 ──╲──────── b4
               ╲       ╲       ╲    ╲          ╲
   hub    :  H1 ──── H2 ──────── H3 ──────── H4        ▼ vertical axis (time)
                                                         only the hub writes
```

- Vertical line `H1 → H2 → …` : hub blocks. Each carries the previous block's hash.
- Horizontal line `a1 → a2 → …` : edge A's lane. Each carries the previous lane block's hash.
- Diagonal `a2 ╲ H2` : a lane block carries **the hub block it verified** (the crossing with the vertical axis).
- Cross `╳` : a lane block carries **a neighbor lane's head** (crossings between horizontal lines).
- Hub blocks also **absorb the lane heads** received in the meantime and carry them.

As a result every block has several parents — it's a DAG.

| Block | Parents |
|---|---|
| Hub block | previous hub block + N absorbed lane heads |
| Lane block | previous lane block + witnessed hub block + M neighbor lane heads |

The journal-entry-level chain stays linear. The hub gives a total order, so a DAG at the journal level
has no meaning, and the hub's existing journal verification logic wasn't touched.

---

## 2. Block formats

### Hub block (vertical axis)

```
GWB1 | height | prev | journal_from | journal_to | journal_head | ts_ms | hub_key | lanes…
hash = SHA-256(canonical form)      sig = Ed25519(hub identity key, "GWB1-SIG|" + hash)
```

- `journal_from..journal_to` : the journal range this block seals. Ranges must be contiguous.
- `journal_head` : the head of the ledger hash chain up to the `journal_to`-th entry.
  → Changing the ledger after the block is sealed is caught in the audit as `JOURNAL_HEAD_MISMATCH`.
- The signing key is **the same as the hub pinning key.** It's verified directly with the pin built into the node.
- Sealing happens only when there are new journal entries or new lane heads (default 5-second interval, `GW_WEAVE_SEAL_MS`).
- Even with several hub processes looking at the same store, there is one block per height
  (`putIfAbsent` claim + `__weave__` lock — no forks in concurrent sealing measurements).

### Lane block (horizontal axis)

```
GWL1 | edge_id | height | prev | hub_height | hub_hash | ts_ms | lane_key | peers…
hash = SHA-256(canonical form)      sig = Ed25519(edge lane key, "GWL1-SIG|" + hash)
```

- The lane key is **generated in the edge spool and never leaves the edge.** The hub knows only the public key.
  So the hub can't forge lane signatures — this is where the independence of the testimony comes from.
- The lane key **can't be changed by registration** (`LANE_KEY_LOCKED`). If it could be overwritten,
  an edge could deny past witnessing. The only way to change the key is the **rotation** below (v134).
- Signature prefixes (`GWB1-SIG|`, `GWL1-SIG|`, `GWR1-SIG|`) keep hub block, lane block, rotation record and existing `SignedDoc` signatures
  from being reused for one another.

### Lane key rotation (v134)

```
GWR1 | edge_id | at_height | old_key | new_key | ts_ms
hash = SHA-256(canonical form)      sig_old = Ed25519(old key, "GWR1-SIG|" + hash)
                                    sig_new = Ed25519(new key, "GWR1-SIG|" + hash)
```

Up to v133 the lane key was fixed forever. That was meant to prevent denying witnessing, but the price was that an edge whose key leaked
had no way to move to a new key — the stolen key kept "witnessing" in that edge's name, or independent witnesses disappeared one by one.

- **Two signatures** — the old key's signature means the rightful owner handed it over (neither the hub nor neighbors can forge it). The new key's signature means
  the new key is actually held (you can't bind someone else's key to your lane).
- **Key eras** — lane blocks at or below `at_height` are verified with the old key, those above with the new key. Past blocks are still verified with
  the key of their height, so they can't be denied. A rotation can't go below the height the hub has already received (`ROTATION_IN_PAST`),
  can't go back to a retired key, and can't take another lane's key (`LANE_KEY_IN_USE`).
- **Old key reuse** — if an old key signature appears at a height after the rotation, the hub refuses it with `ROTATED_KEY_REUSED` and records it
  as a dispute. Neighbor edges raise the same alarm. It's signed evidence that the old key leaked.
- **Propagation** — the edge sends the rotation record to the hub **before** its lane blocks (`POST /api/weave/lane/rotate`).
  It also reaches neighbors through gossip (`lane_rotations`) and the hub registry (`rotations` in `GET /api/weave/lanes`).
  Neighbors accept only rotations **signed by a key they already know** — if rotations from unknown neighbors were accepted via gossip, anyone could plant a key
  with a self-signed rotation.
- **Verifiers** — `gwverify` follows a lane's rotation chain by signatures from the first key to see whether it reaches the current key, and verifies each block
  with the key of its height. If the hub swaps out the rotation records (starting from a fake old key), the chain may look plausible but the old block
  signatures don't match, so it's exposed. If a key accepted with `--witness` is anywhere in the chain, that lane counts — because the accepted key vouched for the
  next key with its signature.
- **Interruption recovery** — the edge puts the new key in `key_pending` → writes the rotation record → switches keys → clears pending.
  Wherever it's cut off, a restart cleans up (if the record exists, finish with the new key; if not, discard the pending key).
- **Abuse limits (v135)** — rotation heights must go up **strictly**: the next rotation only after at least one lane block has been signed with the new key
  (`ROTATION_HEIGHT_NOT_INCREASING`). At most 64 rotations per lane (`TOO_MANY_ROTATIONS`). The hub rechecks the signatures of the whole chain every time it receives
  a lane block, and gossip and the registry also carry the whole chain, so without a cap a single edge could eat up the hub's CPU and
  every neighbor's bandwidth.
- Operations: stop the node, do only the rotation with `gwnode --rotate-lane-key`, then start normally (node operations document). In v134 it was a daemon flag,
  so leaving it set changed the key on every restart.

---

## 3. Finality stages

| Stage | Condition | Who vouches |
|---|---|---|
| (journal) | recorded in the ledger | the hub |
| **SEALED** | sealed and signed in a hub block | the hub (central) |
| **WOVEN** | at least a quorum of active lanes have witnessed, by signature, a hub block at that height **or above** | mutually independent edges (distributed) |

- The default quorum is ⌈2/3⌉ of active lanes. Configuration (`GW_WEAVE_QUORUM`, `POST /api/weave/policy`)
  can **only raise it** — if it could be lowered, a single admin key would make the distributed guarantee vanish.
  The store holds the authoritative policy, and changes are a multi-approval item (`weave_policy`).
- A lane that witnessed height h has in effect witnessed everything at or below h — because the block hash carries
  the entire earlier history through prev.
- With no lanes at all, WOVEN is **impossible.** This is intended. You can't call something
  "distributed finality" without witnesses.
- `gwverify` **recounts** the WOVEN height **itself** from the original lane signatures. It doesn't use the hub's value
  for the quorum either. If the hub inflates its report, it shows up as a verification failure.

### Who counts as a witness — Sybil

The hub operator is **the one who registers** edges. If it registers several fake edges and has them witness with lane keys it holds,
WOVEN by the hub's standard means nothing. Code can't block this —
"is this edge really a different party" can't be proven with signatures.

So **accepting witnesses is done by the verifying side.**

```bash
# lane public keys of independent operators I know (lane_key from GET /mesh/status, or received directly from the operator)
cat > my_witnesses.txt <<EOF
3f1c...   # edge run by bank A
9ab0...   # edge run by an audit firm
EOF
gwverify --hub hub:8080 --pin <hub-key> --witness-file my_witnesses.txt
```

If an accepted witness's lane is missing from the hub's list, it warns — the hub may have hidden that lane.
Use `--edge` to ask that edge directly and confirm.

Deciding that a payment is complete still happens immediately, before SEALED (at the ledger record). WOVEN is
a **level of assurance** that "the history up to this point can't be changed by the hub alone".
Where after-the-fact disputes are expensive, such as large settlements or institutional reconciliation, you can make it wait for WOVEN.

### Transaction inclusion proof (v56)

A block carries the **Merkle root** (`journal_root`) of the journal hashes it sealed. So a user can confirm
"my transaction is in this block the hub signed" with just a log-sized path, without the whole ledger.

| Where | What it verifies |
|---|---|
| `GET /api/weave/proof?tx=ID` (hub) | issues the proof — signed block + Merkle path + journal content |
| `GET /proof?tx=ID` (edge) | the edge verifies signature, path and content with **its own pin**, and also compares with the hub view it has seen |
| `gwverify --prove ID` | third-party verification (needs only the hub public key) |
| Browser 'Lattice' tab | computes the Merkle path in the browser (signature verification is done by the two tools above) |

- Leaf and internal node prefixes are separated (`GWML|` / `GWMN|`), and an unpaired node is promoted rather than duplicated
  (with duplication, different leaf lists can have the same root — the Bitcoin CVE-2012-2459 type).
- The journal hash canonical form is also in the public `weave.h` (`journalEntryHash`). This is so content can be compared
  without bringing in the hub server. If the two implementations disagree, the tests on the hub server side catch it.
- Combining this proof with WOVEN: independent edges witnessed the block containing my transaction,
  so for the hub to erase that transaction it would have to leave double-signing evidence.
- The block format changed from `GWB1` → `GWB2`. When the format changes the signing canonical form changes too, so the number went up.

---

## 4. How to watch the hub — double-signing evidence

An honest hub signs **exactly one** block per height, and each block's prev is the hash of the single
block below it. Two signed blocks that break this are evidence in themselves.

| Evidence | Condition |
|---|---|
| `DOUBLE_SIGN` | same height, different hash, both signed by the hub |
| `PREV_CONFLICT` | heights h and h+1 both signed by the hub but (h+1).prev ≠ h.hash |

Either way **anyone** verifies it **with just the hub public key**. Neither the hub's cooperation nor store access is needed.

### What edges do

1. Every time a hub block is received, it's compared with **the same height, the height below and the height above**.
   In whatever order they arrive (directly from the hub or through neighbor gossip), a mismatch is caught.
2. If the hub hash a neighbor lane block witnessed differs from mine (`HUB_DIVERGENCE`),
   it gets the signed original from that neighbor (`GET /mesh/hubblock?h=N`) and makes evidence from it.
3. When evidence is caught it **stops relaying immediately** (`/tx` → 503 `HUB_EQUIVOCATION_DETECTED`).
   Sending new funds to a hub that rewrote history amounts to vouching for that hub.
   It also stops making new lane blocks — the witness signature itself is a guarantee.
4. It puts the evidence in gossip and sends it to neighbors. Neighbors stop too **only if it verifies
   with their own pin**. Forged evidence can't stop an honest hub (it needs the hub's signature).
5. The evidence stays in the spool and doesn't disappear on restart. It resumes only after the operator investigates and
   clears the spool's `alarms/`.

### What the hub records

As the hub receives lane submissions it records anomalies in `weave_disputes` and publishes them
(`GET /api/weave/disputes`).

The same evidence (same type, edge and content) is recorded **only once** — because edges resubmit refused blocks every lattice cycle.
Disputes accumulate under the name of the submitting edge, up to 256 per edge. When the cap is reached it records `DISPUTE_LIMIT_REACHED` once and
writes no more new disputes for that edge (submissions are still refused). One edge filling its cap doesn't block other edges' evidence (v136).

The edge-side neighbor alarms (`peer_alarms` in `GET /mesh/status`) show up to the 64 most recent distinct ones, and the total count is `peer_alarms_total`.
Gossip has no authentication, so anyone can raise an alarm; hence the list has a cap (v136).

The unauthenticated `POST /mesh/gossip` and `GET /proof` (each request makes a call out to the hub) are limited by a token bucket **per source IP**
(gossip 10 per second, burst 40; proofs 2 per second, burst 10; beyond that 429 `RATE_LIMITED`). With a single global limit an attacker could starve even honest neighbors' gossip —
the path double-signing evidence spreads along — so it's counted per source. A single gossip message processes up to 8 pieces of evidence, and rotations only for the sending edge itself,
up to the cap (64). Before, a single 1MB request could carry hundreds of pieces of evidence and rotations and force that many signature verifications (v137). If neighbors received a rotation first while the hub was down,
the old key in the returning hub's registry is ignored without an alarm — because it's an old key of a chain confirmed by signatures.

| Dispute | Meaning |
|---|---|
| `HUB_VIEW_CONFLICT` | the hub block an edge signed as witnessed differs from the hub's current record |
| `LANE_EQUIVOCATION` | an edge signed a different block at the same lane height |
| `PEER_REF_MISMATCH` | an edge referenced a neighbor lane falsely |
| `ROTATED_KEY_REUSED` | a lane key retired by rotation signed at a later height (old key leaked) — v134 |
| `DISPUTE_LIMIT_REACHED` | this edge's disputes reached the cap (256) and further ones aren't recorded — v136 |

Even if the hub erases this record, the evidence remains on the edge side. This list is a convenience.

---

## 5. The web — edge ⇄ edge

```bash
gwnode --hub hub:8080 --key $EDGE_KEY --port 9100 \
       --peer 10.0.0.2:9100 --peer 10.0.0.3:9100
```

| Endpoint | What it does |
|---|---|
| `POST /mesh/gossip` | exchanges hub block heads, lane heads and evidence (both directions at once) |
| `GET /mesh/hubblock?h=N` | the original of a hub block I verified |
| `GET /mesh/view` | the list of hub block hashes I verified (`gwverify --edge`) |
| `GET /mesh/lanechain` | the original of my signed lane (for comparison with the hub's copy) |
| `POST /mesh/relay` | forwards a neighbor's detour relay **only over my own hub connection** |
| `GET /mesh/status` · `/mesh/alarms` | lane and neighbor status · evidence |

- **Pins and detours**: even an edge with a pin goes through neighbors or holds requests when the hub is "unreachable".
  It blocks everything only when the hub is "wrong" (a different key, signature mismatch).
- **Gossip runs independently of the hub.** Even an edge cut off from the hub receives evidence caught by neighbors —
  an edge under a partition attack is exactly that kind of edge.
- **Detour relay**: if it can't reach the hub directly, it tries going through a neighbor before holding the request.
  The neighbor doesn't pass it on to yet another neighbor — at most 2 hops, so there are no loops.
  Commits are still done by the hub, and user key verification too. Only the path changes.
  Relay credit accrues to the edge that actually delivered to the hub.
- **Gossip has no authentication.** So everything received is verified by signature, and lane cross-references include
  only neighbors whose keys are confirmed in the hub registry (`GET /api/weave/lanes`).
  The hub also refuses references to unregistered lanes (`UNKNOWN_PEER_LANE`).
- If a neighbor address is remote, `gwnode`'s plaintext transport blocking rules apply the same way
  (because a detour relay carries user keys).

---

## 6. API

Public (no authentication — the purpose is third-party verification)

| | |
|---|---|
| `GET /api/weave/head` | vertical axis head block, WOVEN height, hub key |
| `GET /api/weave/blocks?from=N&limit=M` | a range of hub blocks (up to 256) |
| `GET /api/weave/finality?height=N` | SEALED / WOVEN, list of witnessing lanes |
| `GET /api/weave/lattice?n=N` | lattice view — recent hub blocks + recent blocks per lane |
| `GET /api/weave/lanes` | lane list (including public keys) |
| `GET /api/weave/lanechain?edge=E&from=N&limit=M` | one lane's signed blocks |
| `GET /api/weave/audit` | audit of the whole range of both vertical and horizontal axes |
| `GET /api/weave/disputes` | dispute records |
| `GET /api/weave/proof?tx=ID` · `?seq=N` | transaction inclusion proof (signed block + Merkle path + journal entry). The journal entry contains account IDs and amounts, so deployments that need privacy block it at the proxy |
| `GET /api/weave/wait?after=H&timeout_ms=T` | long poll for new blocks (up to 25 seconds, 64 concurrent waiters) |
| `GET /api/weave/audit?quick=1` | incremental audit — only since the last passing point. The authoritative audit is the full one (default) |
| `GET /api/hub/leader` | leader lease status (who runs the periodic jobs) |

Edge (EDGE key): `POST /api/weave/lane/register {lane_key}`, `POST /api/weave/lane/submit {lane_block}`,
`POST /api/weave/lane/rotate {rotation}` (lane key rotation, v134)

Admin (ADMIN key): `POST /api/weave/seal {force}`,
`POST /api/weave/policy {quorum, active_window_ms, seal_interval_ms, seal_empty, proposal_id}` (multi-approval item),
`POST /api/weave/restore {blocks:[…]}`, `POST /api/weave/restore/from-edge {host,port}` (recovery section below).
Public: `GET /api/weave/policy`.

### Recovery — when the hub has lost blocks

Restoring the hub store from a backup drops the most recent blocks. Sealing again in that state
signs a **different** block at an already-witnessed height, and the edge network sees exactly that as a history
rewrite and stops. So:

1. If the vertical axis is shorter than the height the edges witnessed, the hub refuses to seal (`WEAVE_BEHIND_WITNESSES`).
2. The operator restores with a single `POST /api/weave/restore/from-edge {"host":…,"port":…}`,
   receiving the originals the edge holds. (Manually: the edge's `GET /mesh/hubblock?h=N` →
   `POST /api/weave/restore`.) The edge doesn't need to be trusted — everything goes through the verification in step 3 below.
3. The hub checks the original signature, the prev links, the hashes the edges witnessed and the ledger head,
   and inserts them as is **without signing anew**. If even one doesn't match, it refuses.

If the ledger itself couldn't be restored as far as the sealed range (`JOURNAL_RANGE_UNAVAILABLE`,
`JOURNAL_HEAD_MISMATCH`), the restore is refused — in that case it's a ledger recovery problem, not a lattice one.

---

## 7. What it blocks and what it doesn't

**Blocks**
- The hub quietly rewriting **witnessed** history — two signatures become the evidence.
- The hub showing each edge a different history (partition attack) — caught by same-height comparison in gossip.
- The hub inflating the WOVEN height — `gwverify` recomputes it from signatures (the verifier also decides the quorum).
- An admin lowering the quorum to remove the WOVEN threshold — ⌈2/3⌉ floor, multi-approval.
- The hub hiding unfavorable lane blocks — `gwverify --edge` compares with the edge's originals.
- The accident of the hub unknowingly re-signing after a backup restore — sealing refused + restoring originals.
- Tampering with the ledger after sealing — it no longer matches the block's `journal_head`.
- An edge denying its witnessing or signing two branches — the key can't be replaced by registration, `LANE_EQUIVOCATION`.
- A leaked lane key continuing to witness in that edge's name — after rotation (v134), old key signatures become `ROTATED_KEY_REUSED` evidence.

**Doesn't block (intentional or structural)**
- Rewriting the range **before it's witnessed**. After sealing, until the edges fetch it, there's no evidence if the hub changes it.
  That range is assured only up to SEALED. Since v56 edges receive and witness it immediately on sealing via long poll (`/api/weave/wait`),
  so this window has shrunk from the polling interval (5 seconds) to **round-trip time**.
  It isn't 0.
- The hub isolating **all edges at once**, showing each a different history, and also cutting every gossip path
  between edges. Gossip neighbors should be on different operators and networks.
- **Censorship** by the hub (not putting particular transactions in the ledger). The lattice guarantees the integrity of the recorded history,
  not what gets recorded.
- The hub stopping. Only the hub commits, so if the hub stops **entirely**, commits stop too (only holding, retransmission and detours work).
  With several hub processes (same PostgreSQL), edges move to another hub at request time,
  and periodic jobs are taken over by a live process through the leader lease (`leader.h`).
- **Collusion** by a majority of edge operators, and **Sybil** where the hub operator registers fake edges.
  If all witnesses belong to one organization, WOVEN means nothing. The code goes only as far as giving verifiers a means of choosing witnesses
  (`--witness`) — who is independent is a governance question.
- Rotation for an edge that has **already lost** its lane key. Rotation needs the old key's signature, so if it's lost, register again with a new edge_id.
  Also, if a thief rotates **before** the owner, they take over the lane — which is why you should rotate right away if you suspect the key leaked.
- Theft of the hub private key. The thief **can create** double signatures, but then the edge network
  stops, so quiet manipulation is still impossible. It does become a denial of service, though.

---

## 8. Verification status

The lattice tests live on the hub server side — tests that run hub and edge logic directly without sockets, and tests that run 1 hub + 3 edges using **the real gwnode code** over real TCP.
Both are actually built and run on WSL Ubuntu (g++ 15) and pass (since v127).

| Area | Contents |
|---|---|
| Data structures | canonical form determinism, number of multiple parents, identifier limits |
| Vertical axis | sealing, linking, journal ranges, signatures, refusing other keys, detecting changes after sealing, audit |
| Horizontal axis | lane registration, key locking, submission, idempotency, refusing others' lanes, refusing forgeries, cross-references |
| Finality | SEALED→WOVEN transition, quorum not met, quorum > lanes |
| Lane rules | nonexistent heights, hub view conflicts, skipped heights, edge double signing, going backwards, false references |
| Decentralized monitoring | DOUBLE_SIGN·PREV_CONFLICT evidence, stopping, propagation, refusing forged evidence, WRONG_HUB, HUB_DIVERGENCE |
| Persistence | lane key, height, hub view and evidence kept across restart |
| Contention | two sealers on the same store → one block, no fork |
| Tampering | locating tampering in hub block content, detecting ledger tampering in sealed ranges |
| Policy and recovery | quorum floor, policy persistence, refusing to seal on a lagging hub, refusing forged restores, restoring originals |
| Time | refusing future-timestamped lane and hub blocks |
| Merkle and inclusion proofs | paths at every position for 1–9 leaves, refusing tampered paths, no leaf duplication ambiguity, journal hash canonical form match, proof issuance, verification, content swapping, before sealing |
| Audit | recomputing per-block journal chains and Merkle roots, incremental audit |
| Leader and long poll | single leader, handover on expiry (term increases), immediate handover on normal shutdown, waking immediately on sealing, timeouts |
| Lane key rotation | refusing co-signature, tampering and half signatures; refusing re-rotation at the same height and exceeding the cap (v135); dispute deduplication, per-edge caps, gossip alarm caps, lagging registry (v136); per-source rate limits, per-gossip-request caps, duplicate evidence in swapped order (v137); refusing forged rotations, others' lanes, past heights and others' keys; block keys before and after rotation; old key reuse evidence and dispute records; detecting chain swapping, rollback and reordering; refusing, accepting and alarming on neighbors' gossip rotations; registry chains; edge persistence and interruption recovery; rotation over sockets, neighbor acceptance, verifying edge originals |
| **Real TCP** | WOVEN over sockets, commits via neighbors for an edge that can't reach the hub (pinned), direct edge comparison, restoring from an edge after block loss, 2-hop propagation of evidence leaked by a fake neighbor and everyone stopping |
| Browser 'Lattice' tab | **confirmed running** — rendered with the real page + a fake API, no console errors |
| Browser Merkle check | **confirmed running** — the browser (WebCrypto) judged proofs made by an independent .NET port of the C++ algorithm as matching, and refused forged proofs |
| Merkle algorithm | **confirmed running** (independent .NET implementation) — all 45 paths for 1–9 leaves match, no duplication ambiguity |

**Not yet measured**
- Sealing contention with multiple hubs on PostgreSQL (needs the same conditions as `verify-pg/`).
- Actually running `gwverify --edge / --witness` (only the code exists).
- The cost of `latticeJson` and `audit` at the scale of hundreds of lanes (they currently scan the whole range).

## Hub key rotation (v151)

The same record as lane key rotation is written under the reserved chain name `_hub`. Hub blocks up to `at_height` use the old key, those above the new key. Rotation happens inside the same lock as sealing, so rotation heights and sealing never interleave.
Verifiers (edges, gwverify) don't change their pin; they follow the chain from `GET /api/weave/hub-keys` by signatures and verify blocks at each height with that era's key. The pin can be anywhere in the chain — the new key also signs the rotation record, so it vouches for the earlier key.
The chain also spreads through gossip (v152) — even edges that can't reach the hub learn the new key. The receiving side follows it by signatures from its own pin, so it doesn't need to trust the sender.
A forked chain is `HUB_KEY_FORK` (refused and alarmed, but not stopped — so an attacker holding a retired key can't halt the network), and a rotation that conflicts with already-verified blocks is `HUB_ROTATION_BEHIND_VIEW`. Double-signing evidence is verified with each height's key even when the two blocks span a rotation.
