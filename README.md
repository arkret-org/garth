# garth

Runtime-neutral client primitives for the current Arkret authority-commit
protocol.

Garth sits above `arkret-http-client` and the protocol model crates. It exposes
governance-authority operations, a durable producer-submission engine, account
aggregate delivery with a resilient run loop and a typed host projection seam,
independent commit-stream replicas, producer message authoring,
SecurityTransaction recovery coordination, MLS installation and key-backup
restore policy, session/DPoP management, Signal/WebSocket host seams, and
durable local-store interfaces.

Producer Events do not carry predecessor links. Each Realm and each
Sidecar has its own ordered `StreamCommit` stream. Clients learn the current
governance Station from a verified authority bundle, install signed state
snapshots, and then scan a tail for every visible stream independently.

The host supplies durable MLS checkpoints, credentials and key-store access.
The engine coordinates Welcome admission, content roots and key backup. Read
Realm state through the replica accessors. Preserve the SDK machine error and
reason codes when reporting failures through application boundaries.

The SDK is a sibling path dependency at `../arkret-rust-sdk`. See
[Building a client on garth](docs/building-a-client.md) for host integration.
The capability-by-capability migration audit is in
[CAPABILITY-MIGRATION.md](CAPABILITY-MIGRATION.md).

Native library tests include HTTPS-bound Device reads. Ordinary CI tests generate
an ephemeral CA and server credentials with OpenSSL and explicitly trust that CA:

```powershell
cargo test --locked -j 4 -p garth --features native --lib
```

The tests also accept the complete certificate environment supplied by the joint
native runner. They keep certificate and hostname validation enabled in both modes:

```powershell
python -B ../cotest/scripts/run-native-rust-tests.py -- cargo test --locked -j 4 -p garth --features native --lib
```

## Layering checks

Run `cargo xtask check-layering` from the Garth root to check declared
dependencies and the native and Wasm trees with and without MLS history.
Add `--inkson-root ../inkson` to check the host adapters. This parses Rust
syntax and inspects unexpanded macro tokens without resolving types.
Run `cargo test --locked -p xtask` for regression cases.
