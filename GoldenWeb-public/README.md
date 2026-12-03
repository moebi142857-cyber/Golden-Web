# GoldenWeb — public node, wallet and verifier

This folder holds the open-source client side of GoldenWeb, a settlement network in which a hub
orders transactions and, if the hub is unreachable, the remaining member nodes keep confirming
blocks among themselves by 2/3 Byzantine-fault-tolerant voting. When the hub returns it leads again.

The hub server itself is not part of this source tree.

## Programs

| Program | What it does |
|---|---|
| `gwnode` | Edge node. Connects to a hub, keeps a copy of the ledger, takes part in consensus as a committee member, and relays users' signed requests. |
| `gwwallet` | Command-line wallet. Creates a key, shows balances and signs transfers locally; the private key never leaves your machine. |
| `gwverify` | Independent verifier. Checks the hub's signed ledger output without trusting the hub. |
| `tlsprobe` | Small tool that checks the built-in TLS client against a real server. |

## Build

Requirements: Linux, `g++` with C++17, `make`. libsodium is loaded at run time (`libsodium.so`),
so install it on machines that run the programs (for example `apt install libsodium23`).

```bash
cd src
make
```

Options:

- `make PIN=<64 hex>` — build in the hub's Ed25519 public key. `gwnode` and `gwverify` then trust
  only that hub, and the key cannot be changed with `--pin`.
- `make CHAIN=<chain ID>` — build in the chain ID. `gwwallet` then signs only for that chain and
  refuses any other `--chain`.
- `make release PIN=… CHAIN=…` — rebuild the three programs with both pins; refuses if either is missing.
- `make PG=1` — include the optional PostgreSQL storage backend (needs `libpq-dev`).

## Pinning

There is one hub per network. The programs never take a hub's word for who it is:

- `gwnode` and `gwverify` refuse to run without a hub public key, either built in or given with `--pin`.
- `gwwallet` refuses web-mode commands without a chain ID, either built in or given with `--chain`.
  A node or proof that reports a different chain is refused with `WRONG_CHAIN`.
- For local development only: `gwnode --trust-on-first-use` trusts the first hub key it sees, and
  `gwwallet --trust-node-chain` uses the chain the node reports. Both print a warning.

Use the official release binaries, or build with the pins published by the network operator.
Pinning makes these programs trust one hub; it does not stop anyone from running a separate network
of their own.

## Tests

```bash
cd src
make check
```

`meshbfttest` runs the consensus and ledger scenarios in memory: hub failure and return,
Byzantine members, membership changes, fee and burn rules, and restart safety.

A JavaScript model of the same rules lives in `tools/websim/` (needs Node.js):

```bash
cd src
make sim
```

## Documentation

- `docs/WEB.md` — web mode: how consensus, transport and the GOLD burn work, and what is guaranteed.
- `docs/WEAVE.md` — the two-dimensional ledger format and how to detect a hub that signs conflicting blocks.
- `docs/CONSISTENCY.md` — what the system guarantees and what it does not.

## License

Apache License 2.0 — see `LICENSE` and `NOTICE`.
