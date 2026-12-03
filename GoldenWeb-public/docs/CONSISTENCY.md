# Consistency model — what is guaranteed and what is not

When running multiple nodes there are two things you must keep apart.
Both were confirmed by measurement; earlier documents did not make this distinction.

| Guarantee | Holds? |
|---|---|
| **Double-spend prevention** — concurrent requests with the same idempotency key are processed exactly once | **Holds** (measured) |
| **Read consistency** — every node shows the same balance | Depends on configuration |

---

## Double-spend prevention — holds

Two hubs attached to the same PostgreSQL, sending concurrent HTTP requests with the same `Idempotency-Key`:

```
hub1(8080): processed normally, bob 1000.00 → 898.50
hub2(8081): {"error":"IDEMPOTENCY_IN_FLIGHT"}
```

The atomicity of `putIfAbsent` (`INSERT ... ON CONFLICT DO NOTHING`)
holds **even between two independent OS processes**.

---

## Read consistency — holds by default, breaks if you turn it off

Balances, accounts and API keys are read from an in-process cache. If the cache is not refreshed,
**each node shows a different value.** Measured:

```
read_through = false (old behavior)
  hub1(processed the transfer)  847.75
  hub2(the refused side)        898.50    ← differs

read_through = true (current default)
  hub1  898.50
  hub2  898.50    ← matches
```

API keys had the same problem. hub2 did not recognize a key issued by hub1
until it restarted. Now an unknown key is looked up again in the store.

### Multi-node writes — blocked in three layers

When two nodes update the same account at the same time, three things can break.
Each has to be blocked separately.

| Risk | Defense |
|---|---|
| A read rolls back a transfer in progress | Record version — applied only when the disk is newer |
| Two nodes' writes overwrite each other | Conditional write (CAS) + per-account distributed lock |
| Two nodes claim the same parent and the chain breaks | Journal append serialized with a store lock |

Measured — two nodes each making 25 concurrent transfers from the same account (50 total):

```
before fix: API success 50 / applied to balance 25 / chain CHAIN_BROKEN
after fix:  API success 50 / applied to balance 50 / chain CHAIN INTACT (51 journal entries)
            same values after restart (ledger replay)
```

Locks store an expiry time with them, so a node dying while holding a lock does not block forever.
If acquiring the lock fails, the request is refused with `ACCOUNT_BUSY` — it does not quietly carry on.

### Where locks are needed — the full list

| Layer | Operation | What is locked |
|---|---|---|
| Hub server | `transfer` / `reverse` | from, to, `@fee_revenue` |
| | `createAccount` | id, `@issuance` |
| | `adjustBalance` | that account (the path deposits and withdrawals use) |
| Hub server | `depositConfirm` / `depositFail` | the account being deposited to |
| | `withdrawRequest` / `withdrawSettle` / `withdrawReturn` | the withdrawing account |
| Hub server | `runNetting` | global (`__netting__`) + participating institutions' accounts |
| | `settleDvP` | both institutions' accounts |
| | `reportClientLiability` | `liab_<institution>` |
| Hub server | `setStatus` | that account |
| Hub server | `post` | global (`__journal__`) |

This table is not kept by checking it by hand. A static check on the hub server side finds
functions that touch balances without a lock.
Functions whose caller locks on their behalf are registered in an allow list **with a reason**.
If the list grows without reasons, that is the signal.

**Beware of self-deadlock**: if `ClearingHouse` locks an institution's account and then goes down
through `applyRaw` → `adjustBalance`, it tries to take the same lock again.
It must say so with `caller_locked=true`.

### Overdraft — the only defect that could not be recovered

`withdrawRequest` wrapped "check balance → deduct" only in a **process-local mutex**.
That does not stop two nodes each deciding "balance is sufficient" on their own.

```
Balance $100, 10 requests for $30 withdrawals split across two nodes
  before fix: approved $120 (happened 3 times out of 12)
              after restart the ledger confirms a balance of -$55 as the truth
  after fix:  approved $90, not negative after restart either
```

**Of all the defects found so far, this is the only one a restart did not recover.**
The others were the cache falling behind the ledger, so ledger replay fixed them,
but here the ledger itself recorded an impossible state.
All a user had to do was split requests across two nodes, so it was an **exploitable double spend**.

### Hardening per system, not per file

The lock and CAS infrastructure of v27–v29 was applied only to the three functions on the hub's transfer path,
and the institution and clearing paths were left untouched.
Those two files had **no preparation for multiple nodes at all from the start.**

| Problem | Symptom |
|---|---|
| `InstitutionRegistry::load()` reads only once at boot | hub2 doesn't see institutions and liabilities registered by hub1 until it restarts. They're left out of netting entirely |
| `reportClientLiability` overwrites the entire local cache | hub2's GOLD report erases hub1's USD report. **Reproduces 100% without any timing race** |
| No locks on netting and DvP | If two nodes run netting at the same time, the same liability is settled twice |

The second was the most dangerous. Client fund segregation monitoring is a feature whose own code comment
calls it "the core of the FTX affair", and `/api/clearing/segregation` is public,
yet the answer differed depending on which node you asked. On top of that, **it left no trace in the ledger
or the audit log, so a value once lost could not be recovered.**

Now it is lock → reread the store → **merge** → conditional write → audit log.
Read paths (`exists`, `get`, `pending`, `checkSegregation`, etc.) reread the store.

### Lock "every account touched", not "the accounts named"

At first only a transfer's `from` / `to` were locked. But every transfer adds a fee
to `@fee_revenue`, and that account was missing, so **exactly half the fees
were lost.** This account is **shared by every transaction**, not just some pair of accounts,
so it actually collides the most often.

For the same reason `reverse` and `createAccount` were checked, and they **had no locks at all.**
`createAccount` takes the initial balance out of `@issuance`.

```
transfer      → {from, to, @fee_revenue}
reverse       → {from, to, @fee_revenue}
createAccount → {id, @issuance}
```

`lockAccounts()` sorts by name and removes duplicates before taking them.
**When adding a new operation, include every account whose balance it touches.**
If even one is missing, only that account quietly loses value.

### Implementation notes (incident history)

When `read_through` was first implemented, **it created money.**
It read the disk outside the lock and overwrote memory with that value, so a transfer completed
between the read and the write was rolled back to the stale value. The ledger still balanced,
so audits didn't catch it either; it showed up only as a flaky symptom failing
once every 12–40 runs in load tests.

Now account records carry a version and are applied **only when the disk is newer**.

But that fix was **only half.** It blocked the read path, while the write path
still overwrote unconditionally. Two nodes each counted their own rev and wrote to disk,
so whichever arrived later erased the one that wrote first, and **25 of 50 transfers that had returned success
vanished from the balance.** The ledger held all 50 intact, so a restart recovered them,
but until then the API reported wrong balances.

One more thing came out while tracing it — **the ledger hash chain itself broke.**
`seq_` and `head_hash_` were process-local, so two nodes claimed the same parent.

Two lessons.
- "Fetch the latest value" easily becomes "throw away my latest value".
- **If you fixed reads, look at writes too.** The same kind of defect easily
  remains on the opposite path.

### The cost

`read_through` reads the store on every lookup. With the file store the burden is small,
but with PostgreSQL round trips increase. For a single node it can be turned off.

```cpp
engine.config.read_through = false;   // single node only
```

**Never turn it off with multiple nodes.** With two hubs behind a load balancer, users
see different balances depending on which node they are routed to.

### What is still not guaranteed

`read_through` gives **the latest value at the time of the read**. But the following do not hold.

- **Read-write atomicity**: another node can change the balance between reading it and deciding based on it.
  The actual transfer is verified again in the ledger, so it is safe, but a client-side decision
  based on the read may already be stale.
- **Snapshot isolation**: reading several accounts in a row may give values from different points in time.
- **Ordering**: there is no guarantee that two nodes see events in the same order.

For decisions that need an exact balance, use **the transfer API's response** (`from_balance`).
That value is from the moment it was actually processed.

---

## Before using the word "HA"

We have to say precisely what holds now and what does not.

**What we can say**
- Multiple nodes share the same store and work without double payment (measured)
- If one node dies, the others keep processing
- Reads agree across nodes with read_through

**What we must not say**
- "Zero downtime" — requests in progress when a node fails will fail. They need retrying
- "Strong consistency" — the three items above are not guaranteed
- "Automatic failover" — load balancer setup is separate, and DB failover is not implemented

**Not yet verified**
- Behavior when the store fails (disconnects, slow responses, partial failures)
- Three or more nodes
- Sustained load
