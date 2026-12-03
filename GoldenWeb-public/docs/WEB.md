# Web mode — a food web, not a food chain

> If existing blockchains are a **food chain** (one linked line; break one link and it's over),
> GoldenWeb web mode is a **food web**. Every node holds the whole ledger, and they're tangled together
> along many paths, so whichever node or link breaks, the rest carry on.

Code: `meshledger.h` (replicated state machine), `meshbft.h` (consensus), `meshnet.h` (transport and self-healing),
`webcommon.h` (common API — the hub-only API lives in the hub server), `wallet.cpp` (`gwwallet`), `meshbfttest.cpp` (110 checks).

```bash
# Hub: run the hub server at hub:8080 in web mode
gwnode --hub hub:8080 --key $EDGE_KEY --port 9100 --pin <hub-key> --web --web-self 10.0.0.2:9100 \
       --peer 10.0.0.3:9100 --peer 10.0.0.4:9100                    # edges (several) — --web-self is the address other nodes reach
gwwallet transfer --key alice.key --from alice --to bob --amount 12.50 --node 10.0.0.3:9100 --chain <chain-id>
```

---

## 1. What changed and how

| | Central mode (`--central`) | Web mode (default since v169) |
|---|---|---|
| Ledger | the hub alone | **every node** replicates all of it |
| Committing transactions | the hub alone | signatures of **more than 2/3** of members (BFT consensus) |
| Who decides the order | the hub | **the hub normally**; if the hub dies **an edge takes over**; when it returns, the hub again |
| If the hub dies | commits stop | the edges keep committing |
| Transfer signature | API key (verified by the hub) | **the user's own key** — neither an edge nor the hub can sign on their behalf |
| Connections | edge → hub (star) | nodes tangled together — each message received is passed to every neighbor |

"Central yet decentralized" splits like this:

- **What the center (hub) does**: normal ordering (round 0 proposal priority), and things that touch the real world
  — bank deposits and withdrawals, account key registration, node joins, GOLD issuance, fee settings, emergency reconfiguration when the quorum collapses.
  All are **hub-signed commands**, so who did what is left in the ledger.
- **What the distributed part (every node) does**: commits (2/3 signatures), keeping the ledger, verification, propagation. The hub isn't needed.
- **What the hub cannot do** (blocked by ledger rules — even if the hub key is stolen):
  - Move money in accounts that registered their own key (`hub_transfer` only for keyless custodial accounts — `BAD_KEYED_ACCOUNT`)
  - Change a registered key (`register_key` only the first time — `BAD_KEY_EXISTS`. Replacement is done by the owner with `gwwallet rotate-key`)
  - Withdraw without the owner's approval (`withdraw` on a keyed account needs the owner's signature — `gwwallet withdraw-auth`)
  - Keep leaving out a particular user's transfers (censorship resistance), or bring a banned key back into the committee

  With **multi-approval** turned on, changes to fees, burn rate and supply target (`/api/web/params`), direct GOLD issuance (`mint_gold`),
  emergency reconfiguration (`reconfig`) and pardons (`pardon`) run only with the **approved values** of a proposal approved by two or more people
  (`web_params`·`web_mint`·`web_reconfig`·`web_pardon`·`web_remove`). Deposits, withdrawals and key registration are operational work and aren't covered.

  What the hub can still do: deposits and GOLD issuance (the side that **creates** money — the boundary with the bank, so it must be audited outside the ledger),
  fee changes (capped at 50%), and running keyless custodial accounts. **A lost key cannot be recovered** — not even the hub can change it for you.
  Users who don't want that don't register a key and use a custodial account.

### Chain identifier — signatures work only on this ledger

When the genesis is created, each ledger gets a different identifier (`chain_id`), and it goes into **everything that's signed**: the body of
user and hub commands, consensus votes and proposals, and withdrawal approvals. Anything signed with the same key on another GoldenWeb ledger (a test network,
or this ledger after its genesis was remade) doesn't work here — a transfer can't be resubmitted (`BAD_CHAIN`), and votes from there can't be brought over
to frame a member here for double voting. It appears in `chain` of `GET /web/status` and `/web/balance`. `gwwallet` doesn't ask the node for the identifier —
it's set only by the value baked into the official build (`make CHAIN=`) or by `--chain`, and if the node or a proof names a different chain it refuses with `WRONG_CHAIN`
(`--trust-node-chain` uses the node's word, for development). An old genesis without an identifier works in the old format as is (no protection — make a new one).

## 2. Consensus — the hub leads, and without the hub the nodes do

Tendermint-style BFT. At each height `proposal → prevote → precommit`; when more than 2/3 precommit the same block,
it's committed. One proposer rule implements "the hub normally":

- **The round 0 proposer = the hub.** While the hub is alive, it makes every block.
- If the hub doesn't propose in time → round 1 → **an edge proposer** (everyone computes the same one from height and round).
- While the hub is absent, edges go first so every height doesn't pay a timeout,
  and every `hub_probe_every` (default 10) heights round 0 is handed back to the hub. **When the hub returns, it leads again from that height.**

## 3. What is guaranteed — precisely

No software can physically promise "never breaks" (code can't stop someone
cutting a cable). Instead it guarantees the mathematically proven best:

| Situation | Result |
|---|---|
| Fewer than 1/3 of members die or **betray** | keeps committing, never forks |
| The hub dies | the edges keep committing (the hub is just one of the members) |
| A direct link breaks | delivered as long as there's at least one way around (flooding) |
| The network splits | **only the side with 2/3 or more** keeps committing. The smaller side holds requests and stops → when it reconnects it catches up with signed certificates and the held requests are committed. **In no case does the ledger fork into two** |
| Nodes die **one at a time** | members that haven't signed for a long time are removed automatically and the quorum shrinks with them, so it keeps running |
| 1/3 or more die at once | commits stop (stopping is chosen over forking). The hub's signed emergency reconfiguration resumes with the remaining nodes |
| Ledger data | as long as **even one** node is alive, all of it remains |
| Spending the same money twice | impossible. Even if two transactions with the same nonce enter different nodes at the same time, every node accepts the same single one |
| An edge forges a transfer | impossible. Without the user's key signature it's refused in the mempool |
| The hub makes blocks leaving out only a particular user's transfers (censorship) | nodes that have held that transfer for more than 5 seconds don't vote for that proposal → the next round's edge proposer includes it and commits. The hub keeps leading |
| A member double-votes or double-proposes (betrayal) | a node that finds two different votes (or two proposals) signed for the same slot puts them in the ledger as `evidence` → that member is removed and its **key and identity** are banned (making a new key doesn't let it back). An edge can rejoin with a new key only after the hub operator pardons it (`POST /api/web/pardon`); the hub can't pardon itself |

Why the smaller side stops: if both sides kept committing, the same money would be spent on both sides and the ledger would fork.
In a system that handles money, "stopping for a while" is always better than "permanent disagreement". This isn't a design choice but
a theorem of distributed systems (CAP).

## 4. The web — a transport layer that reconnects when cut (`meshnet.h`)

- **Flooding**: a message seen for the first time goes into consensus, and **if consensus says it's "new and valid"** it's passed to
  every neighbor except the sender. Messages with bad signatures, or already known, stop at the node that received them (`/web/msg` has no
  authentication, so without this condition one piece of junk would be amplified across the whole network — measured in simulation: 500 forged votes went from
  2,569 deliveries → 564). `status`, `sync_req` and commit certificates go **only to neighbors**.
- **Neighbor-level recovery**: each node periodically resends the current round's proposal and **all** votes of the current and previous rounds
  to its neighbors. What was lost on one hop is filled in by neighbors (without re-flooding the whole network).
- **Self-healing**: every 5 seconds it asks neighbors for their neighbor lists and takes unknown nodes as neighbors (up to 16).
  A neighbor that fails 10 times in a row is dropped and a new path is used. A node that reaches out first is taken as a neighbor only if it brought
  a **new and valid** consensus message — this blocks attacks that fill the neighbor list with fake addresses.

### Building the committee and coming back

- **From 1 → 4 in one step**: with 2 or 3 members the quorum is everyone, so a single node going down stops it (fault tolerance 0).
  So the hub collects join requests and, once it can make the committee 4 members (tolerating 1 failure), adds them with **one command
  (`add_members`)**. Issuing several `add_member` in a row lets blocks slip in between and pass through the 2- or 3-member stage.
  While waiting, edges still replicate the ledger. `fault_tolerance` in `/web/status` is
  the number of simultaneous failures it can withstand right now.
- **Hub return**: if the hub is cut off for longer than `evict_after` heights, it's removed from the members. The returning hub rejoins
  by itself (hub-signed `add_member`) and, once a member, leads round 0 again (simulation section 3b).
- **Edge return**: edges also keep checking their membership and request to join again if they've been removed (once every 30 seconds).
- **Catch-up**: a lagging node receives commit certificates (block + 2/3 signatures) from anyone and verifies them itself.
  It doesn't need to trust the hub. Certificates for heights ahead are kept only if they carry valid signatures from the current committee, up to 64,
  and catch-up responses are limited to 100 certificates per second (preventing amplification and memory attacks on the unauthenticated entry point).
- **Retransmission**: votes, proposals and requests are resent periodically. Retransmissions carry a timestamp so the transport layer's
  duplicate removal doesn't swallow them.
- **Safe start**: right after starting it doesn't vote, and starts once it's confirmed to be at the front of the network (it sees a commit directly, or for 5 seconds
  there's no signed trace of a network ahead of it). This keeps a node that lost its store and came back from voting again at old heights and being banned
  for double voting. **Don't bring back a member that lost its store with the same key — join with a new key** — the one height where the network stopped
  waiting for that node is the one this mechanism can't distinguish.
- **Holding**: received requests (mempool) and results are kept on disk. They aren't lost even if the node dies and comes back.
- **Saving state**: accounts and references are each saved separately, and each block writes **only what changed** (before, the whole state was rewritten every time).
  Before writing, "everything that changes at this height" is recorded in one go, so even if it's cut off mid-write, the rest is applied on restart.
  If a store write fails even once (regardless of the store policy) that node instance stops — it never sends out a vote it couldn't save.
  If saved records **exist but can't be read** (corrupted file, read error) it doesn't start consensus — so it doesn't mistake them for "nothing" and cast
  votes different from the ones already cast. Either repair the store for that node, or empty the spool and rejoin it with a new consensus key.
  (The PostgreSQL store makes the distinction too — `exists` queries separately, and if the query fails it throws an exception.)
- **Restart replay**: before voting, the vote and **the block being voted for** are saved together. On restart it restores that block and casts the same
  vote again. Remembering only the vote and losing the block makes a hub-only committee (before 3 edges join) stall forever.
- **Store write failure**: if an exception occurs inside the consensus node, that instance stops permanently (it doesn't keep going with half-changed state).
  The hub rebuilds from the store and takes over; the edge ends the process (a supervisor restarts it).
- **Size caps**: 8KB per command, 400KB total commands per block (under the transport layer's 1MB body limit). An oversized command is
  `BAD_TOO_LARGE`, and an oversized block is invalid, so nobody votes for it. The network can't be stopped with "valid transfers" carrying large fields.
- **Resource caps**: 64 pending per signer, nonces up to 64 ahead. A request that sits unexecutable (insufficient balance, an earlier nonce not yet arrived)
  for 10 minutes becomes `DROPPED_EXPIRED` — after topping up the balance, **submit the same request again** and it's accepted. Signature verification results are
  cached so that rechecking the mempool doesn't turn into tens of thousands of Ed25519 operations per block.

### State root and light proofs — without the ledger, without trusting the node

Every block carries `app_hash` — the Merkle root of the state **before** that block is applied. A node doesn't vote for a block whose root differs from its own,
so a committed block's `app_hash` is a state signed by more than 2/3 of the committee.

- Root: leaves (`a:<account>` · `r:<reference>` · `members` · `g`) are split into 256 buckets, and each block recomputes **only the changed buckets**
  (independent of the number of accounts).
- Proof: `GET /web/proof?account=alice` → the account leaf at height H + the committee leaf + those buckets + 256 bucket hashes (about 20KB).
- Verification: leaf → bucket → root == `cert(H+1).app_hash` → quorum signatures of the proven committee. A missing account is proven missing.
  The wallet also checks that the proof is **for the account it asked about** — filtering out nodes that answer with a valid proof for another account.

```bash
gwwallet verify-balance --account alice --node 10.0.0.3:9100 --cert-node 10.0.0.4:9100 --members committee.json --chain <chain-id>
```

If the proof and the certificate come from **different nodes**, they can't deceive you unless the two collude. Even if both are genuine they may be old, so
a proof more than `--max-lag` (default 20) blocks behind the certificate node's current height is refused with `STALE_PROOF`. Pinning a known committee with `--members` ({id: public key})
additionally requires more than 1/3 of its signatures — a trust anchor that even blocks fabricating both with a fake committee.

**Learned neighbor addresses (v87)** — addresses **learned** through neighbor exchange, the `from` of `/web/msg`, or the `addr` of an edge join don't become neighbors right away.
  1. Scope check (`peerScopeOk`): a public node doesn't accept loopback or private-network addresses, and nobody accepts link-local (169.254.x — cloud metadata),
     0.x, multicast, IPv6 literals, or numeric variants (`2130706433`, `127.1`, `0x7f.0.0.1`). Private-network nodes accept up to private networks,
     loopback (single-machine testing) up to loopback. Seeds given in configuration (`--peer`) aren't filtered.
  2. They're kept as candidates (up to 64), and the neighbor-exchange thread checks them with `GET /web/status`; if they have **the same chain identifier** they become neighbors.
     Addresses that fail the check aren't asked again.
  Neighbor exchange runs on a thread separate from the consensus tick (before, one slow neighbor stopped the consensus clock for up to 3 seconds every 5 seconds).
  Limitation: you can't know what a host **name** will resolve to — requests to internal names must be blocked at the firewall.
**Central ledger paths (v89)** — when web mode is on, the genesis copies the central balances, and from then on the ledger is on the web side.
Every path that changes central balances returns `409 WEB_MODE_ACTIVE`: `/api/tx`, `/api/edge/relay`, `/api/deposit/{initiate,confirm}`,
`/api/withdraw`, `/api/admin/reverse`, `/api/clearing/{obligation,net,dvp}`, `/api/epoch/close`, `/api/gold/{transfer,pay-fee}`,
`/api/mint/fee-share`, `/api/weave/{lane/submit,seal,restore,restore/from-edge}`. Deposits, withdrawals, issuance and transfers go through `/api/web/*` and `/web/submit`.
**Operator fee payout (v90)** — computed by the ledger. Each block, `work` goes up by 1 for members whose signature is in `last_commit`,
and transfer fees accumulate in `fee_accrued`. When the hub issues a payout command with `POST /api/web/fee_payout` (multi-approval `web_payout`),
`fee_accrued × operator_share_bps` (default 50%) is split among members with a payout account in proportion to `work`, and both are reset to 0.
The hub decides **only the timing** — the amount and recipients are decided by the ledger, so it can't shrink or take the operators' share. The payout account is set at join time
by the edge registration's `owner_account` (`add_members.payouts`). The hub has no payout account, so the remainder (the hub's share) stays in `@fee_revenue`.
`work` and payout accounts are in the committee leaf, so operators can check them with a light proof. A member banned for double voting loses its accumulated share.
Distant edges (v92): precommits from edges several hundred ms away one way always arrive after the next block has been made and never make it into `last_commit` —
even on an honest network their signing record was 0. Now such votes are included in the following block's `late_commit` and recorded (verified with the
previous certificate every node holds). Simulator: an edge 300ms one way went from 0 → 99% of e1. Since v98 late votes within the last 8 heights are all accepted (700ms one way 98%, 1200ms 96%, 0 duplicate records).
Evicting distant edges (v93): a late vote for a past height is also recorded as evidence that the member is alive (at the vote's height — resending old votes doesn't make it newer),
and voters in `late_commit` also raise the ledger's activity record (`last_active`). A distant edge that votes every time isn't evicted — if the hub dies,
that edge is part of the quorum (simulator section 38). (Since v98 edges more than ~1 second away one way also get the operator share — the late-vote window is 8 heights.)
Vote omission (v91): the signing record comes from the `last_commit` chosen by the block proposer. If the owner of a precommit a node holds is left out of
last_commit for **two blocks in a row**, the node doesn't prevote that proposal → the next edge proposer includes that vote. Even if a lying hub leaves out
one edge's votes every time, that edge is recorded in at least about half the blocks (simulator: 0 → 75% of e1). It's not complete protection — it lets one omission pass.
**Recovery key (optional, v99)** — not even the hub can recover a lost user key (v69: if the hub could overwrite keys, user keys would protect
nothing). Instead the owner can set a recovery key **in advance, personally** (kept offline, or entrusted to someone they trust).
  1. `gwwallet set-recovery --key current.key --account A --recovery recovery.key --delay blocks` (minimum 1000, maximum 10 million blocks. `--recovery ""` to remove)
  2. If the key is lost, `gwwallet recover --key recovery.key --account A --new new.key` — start. After the waiting blocks have passed, **run the same command once more** — done.
  3. Meanwhile the owner can block it with the current key using `gwwallet cancel-recovery` or `rotate-key` (if the recovery key was stolen).
The hub isn't involved at any stage. The recovery key and any recovery in progress are in the account leaf (`rec`·`prec`) and visible through light proofs — owners can watch
their own account and block an unknown recovery start when they see one. Accounts without a recovery key are as before (lose it and it's gone).
Noticing (v100): `GET /web/balance` shows `recovery`, `pending_recovery` (start, height when it can complete, blocks remaining) and `warning`,
and `gwwallet verify-balance` reads any recovery in progress from the **proven** account leaf, warns, and exits with code 5 — run it periodically to monitor.
**Browser UI (v103)** — the hub's UI notices web mode (if `GET /web/status` exists). The first tab, **Web**: committed height, round,
pending commands, filtered forged signatures, committee size and the number of simultaneous failures it can withstand, who's leading (hub/edge), GOLD issued, burned, circulating, target, current burn rate, a neighbor table,
lookup of any account (including a warning about key recovery in progress), and for admins a button for the operator fee payout. The **Wallet** tab reads balances from the web ledger
(the central ledger's balances are values frozen after being copied at genesis), and sending is done as a custodial account transfer (`/api/web/transfer`). The central ledger's GOLD fee
payment and GOLD sending are hidden in web mode (paths blocked in v89).
Admin (v104): **Hub commands** in the Web tab — deposit, withdraw (accounts with their own key need the owner's approval signature), user key registration, GOLD issuance, ledger parameters (fee, operator share,
target supply, allowing GOLD transfer), and pardon. Multi-approval items get a proposal ID. In web mode the Hub tab hides the central ledger's revenue, issuance policy, settlement and deposits,
leaving only node registration and account opening (issuing API keys for custodial users).
## 5. GOLD — part of it is burned every time it's traded

Every time GOLD **enters** an account, part of the amount received (default 1%) is burned permanently.
This is the same in central mode (reward payouts, transfers, exchanges, DvP) and in web mode
(the `mint_gold` command). Issuance and burning move together, so the amount of GOLD doesn't only grow in one direction.

With a target supply turned on, if circulation is above the target it burns more and if below it burns less (effective burn rate = base × circulation/target,
capped at 20%), and once the target is reached issuance stops, so **the amount stays near the target.** Unlike the cumulative cap (`global_cap`), burning
is meant to restore room for issuance — because the purpose is "maintaining".

| | How to turn it on |
|---|---|
| Central mode | `POST /api/mint/policy {"target_supply_gold":"1000000"}` or `GW_GOLD_TARGET_SUPPLY` |
| Web mode | `POST /api/web/params {"gold_target":"1000000"}` (hub-signed `set_params` — every node applies the same rule) |

In web mode this rule is **inside the replicated ledger** (before v70 there was only a fixed 1% burn and no target).
Once the target is reached `mint_gold` is refused with `SUPPLY_AT_TARGET`, and with `EXCEEDS_TARGET_SUPPLY` if larger than the remaining room.
`gold` in `GET /web/status` shows issued, burned, circulating, target, current burn rate and issuance room.
(Amounts are handled as integers with 8 GOLD decimal places. The ledger caps every amount and total at 2^53−1 minor units — about 90 trillion USD, about 90 million GOLD. Beyond that, `BAD_AMOUNT`·`BAD_AMOUNT_OVERFLOW`.)

> Under option A (internal credits) GOLD transfers and exchanges themselves are blocked, so in practice burning happens
> at reward payout time. If the circulation policy changes, it automatically applies to transfers, exchanges and DvP as well.

**GOLD transfers in web mode (v86)** — putting `"asset":"GOLD"` in the body of `transfer`·`hub_transfer` moves GOLD.
Instead of a USD fee, the trading burn is taken before it reaches the recipient (the effective burn rate above). By default it's **off** (same as option A —
`BAD_GOLD_TRANSFER_DISABLED`). When changing the circulation policy, turn it on with `POST /api/web/params {"gold_transfer":1}` (a multi-approval item).
Wallet: `gwwallet transfer --asset GOLD …`. Before v86 the `asset` field wasn't looked at, so a transfer signed with `"asset":"GOLD"`
quietly moved **USD** — now an unknown asset is `BAD_ASSET`.

## 6. Verification — what was actually run

At first (v57–v126) the working environment had no compiler, so the C++ couldn't be built. From v127 it's actually built under WSL, and every release runs
`meshbfttest` (an in-process simulator) and, on the hub server side, tests that run the hub and edges over real TCP (hub shutdown, return, leading again).
The table below comes from earlier, when `meshledger.h` + `meshbft.h` were **ported line by line to JavaScript** and run with Node.js to verify the consensus design
(signatures are real Ed25519, hashes real SHA-256).

| Test | Result |
|---|---|
| Scenarios (`meshbfttest.cpp` sections 1–12 · 3b + 14–20: mempool limits and expiry, junk certificates and sync amplification, double-vote evidence, signing refusal, safe start, double proposals, censorship resistance, user key protection, GOLD target supply and hub command reuse, mempool retransmission, amount caps, restart after store failure, size caps, round record cleanup, incremental state saving, chain identifier) | 71/71 |
| 100 random-failure seeds — link cuts, isolation, stops, restarts (store kept/lost), 0–30% loss, double-spend attempts, 60 seconds each | **100/100** — 0 forks, 0 double spends, all converge after recovery, every request gets a result |
| The same random failures, 40 seeds, safe start on (restarted nodes withhold votes) | **40/40** |
| The same random failures, 60 seeds, censorship judgment at 0.3 seconds (does an honest hub get tripped up by misjudgment) | **60/60** |
| 1 traitor (rotating, the hub every 5th run), 40 seeds — double votes, double proposals, wrong app_hash, forged certificates, fake evidence | **40/40** — 0 honest nodes banned, traitor banned 40 times |
| A traitor that avoids double votes, 40 seeds | **40/40** — the 8 times the hub was the traitor it was banned for double proposals |
| Failures beyond the limit, 50 seeds — 2 of 5 stopped at once, 0–50% loss | **50/50 no forks** (stalling is normal) |

(As of v66 — the core is the single `tools/websim/mesh_core.js`, shared by all three tests.)

In this process **six real defects** were found and fixed in the C++ as well:

1. After emergency reconfiguration it went back to round 0 — a round it had already voted nil in, so the double-signing ban stalled it forever
2. Votes arriving one height early were thrown away → the transport layer doesn't deliver the same message again, so everyone waited on each other and stalled
3. Only its own votes were resent → if the original voter restarted and lost its votes, the basis for the lock (POL) didn't spread and rounds just went round forever
4. The mempool was kept only in memory → if the node that received a request died, that request and every nonce after it waited forever
5. (v66) Catch-up answers were the same bytes regardless of the request → a node that had thrown them away as out of the kept range asked again later, but the transport layer
   swallowed it as "already seen" and catch-up stopped (a regression caused by v62's kept-range limit — found in 2/100 random-failure runs)
6. (v66) A resubmission after expiry was the same bytes as the first submission → it never reached the proposer (a defect in v61's expiry and resubmission feature)

Controls were run too: with safe start off, a node that lost its store and came back **signs again at old heights** (evidence that can get it banned).
With it on, 0 cases.

`meshbfttest.cpp` section 13 runs the same random failure injection in C++ with 5 seeds.

You can rerun them yourself (all you need is Node.js, no compiling):

```bash
node tools/websim/mesh_sim.js                        # scenarios (43 checks, about 1 minute)
SEEDS=100 node tools/websim/mesh_fuzz.js             # 100 random-failure seeds (about 4 minutes)
SEEDS=40 SAFE_START=2000 node tools/websim/mesh_fuzz.js   # with safe start on
SEEDS=30 node tools/websim/mesh_fuzz_byz.js               # 1 traitor (double votes, double proposals, fake evidence)
SEEDS=30 MODE=stealth node tools/websim/mesh_fuzz_byz.js  # a traitor that avoids double votes and stays in the committee to harass
SEEDS=50  node tools/websim/mesh_fuzz_harsh.js       # failures beyond the limit — checks only for forks
node tools/websim/stateroot_check.js                 # state root incremental == recomputed, proofs and tampering (6/6)
```

The JS port is for design verification. It was ported to correspond line by line with the C++, but it isn't the same code,
so the correctness of the C++ itself has to be checked separately with `make check`.

## 7. Not done yet

- There's no testing across multiple physical servers (the real TCP tests so far are multiple processes on one machine).
- Integrating web mode with the lattice (Weave) — in web mode the BFT commit certificate is itself distributed witnessing, so
  the lattice is redundant. Both can be on together, but the lattice and the central anchor (`/api/anchor/*`) look at the central ledger (a frozen copy in web mode).
  For outside records of the web chain use the **web anchor** (v105): `POST /api/web/anchor` signs the announcement line (chain, height, block hash, state root) of the latest committed block
  with the hub identity key — publish it outside (public posting, timestamping service) and anyone can later compare with
  `gwwallet check-anchor --node any-node --height H --block hash [--members committee.json]` to catch a rewrite of the past
  (when committee keys leak en masse or more than 1/3 collude — the range BFT can't block). List: `GET /api/web/anchors`.
  Since v106 the hub process holding the signing lease makes them **periodically** (the same `interval_ms` as the central anchor), and if the anchor policy has an outside target (sink)
  it publishes them automatically. If publishing is delayed more than `publish_grace_ms`, it warns. In web mode no new anchors are made for the frozen central ledger.
- Even if the hub runs as multiple processes (HA), web consensus is run only by the one holding the **signing lease** (`web-signer`, `GW_WEB_SIGNER_TTL_MS` default 15 seconds).
  The rest return 503 on web paths, and when the lease passes over they rebuild the runtime from the shared store.
  A process that **took over** the lease waits one more ttl before signing — even if server clocks differ, two processes never
  sign at the same time (a lease released by a normal shutdown doesn't wait). So after force-killing the hub and starting it again, for up to ttl×2
  (default 30 seconds) the hub doesn't vote. The fence looks at both the wall clock and the monotonic clock. NTP is still recommended. While the lease is passing over (up to ttl) the hub
  doesn't vote, but the edges keep committing.
- Transport between neighbors is plain HTTP — consensus messages are all public and signed, so there's no secret to hide, and signatures stop forgery.
  If eavesdropping itself is a problem in your environment, wrap it in a TLS-terminating proxy (no code changes needed).
- Light proofs are only given for the node's **current** height (proofs for past heights need past state — which isn't kept).
