# Contributing

Thanks for considering a contribution.

## Quick setup

```bash
git clone https://github.com/p-vbordei/agent-id-rs
cd agent-id-rs

cargo build
cargo test
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
```

## What to know before sending a PR

1. **Conformance vectors are the contract.** Any change that affects serialization must keep the existing `vectors/*.json` tests green. If you need to change the wire format, propose it upstream in the [TS reference](https://github.com/p-vbordei/agent-id) first.

2. **Cross-port consistency.** If you change behaviour here, please open a tracking issue on the sibling port ([agent-id-py](https://github.com/p-vbordei/agent-id-py)) so it doesn't drift.

3. **Tests + lints** must pass locally before pushing. CI re-runs them on every PR.

4. **Idiomatic Rust over TS parity.** This port is allowed to use Rust-idiomatic naming (snake_case, `Result`-returning APIs, typed error enums) as long as the wire format and conformance behaviour are unchanged.

## Release process

We use semver. Bump `version` in `Cargo.toml`, update `CHANGELOG.md`, tag `vX.Y.Z`, push.
