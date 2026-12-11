# Contributing to Haris

Haris is security-sensitive software; correctness, clear threat boundaries, and honest documentation matter more than feature speed.

## Before you start

- Read [README.md](README.md), [SECURITY.md](SECURITY.md), and [docs/threat-model.md](docs/threat-model.md).
- Search existing issues and pull requests before opening a new one.
- For substantial changes, open an issue to discuss the design first.
- Never include real credentials, tokens, private keys, personal data, or production logs in issues, tests, fixtures, or pull requests.

## Development setup

You need a current stable Rust toolchain with Cargo.

```sh
rustup update stable
cargo fmt --all -- --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test --all-targets --all-features
```

Run `cargo run` to execute the current development binary. At this scaffold stage it is only a placeholder and does not enforce security policies.

## Pull requests

- Keep changes focused and reasonably small.
- Explain the problem, design, security implications, and testing performed.
- Add tests for behavior changes, especially denial paths and malformed input.
- Update documentation when guarantees, configuration, or user-visible behavior changes.
- Do not claim a security control is effective without tests and a documented threat boundary.
- Do not add dependencies without explaining why they are needed and reviewing their maintenance and security posture.
- Preserve cross-platform behavior across Linux, macOS, and Windows.
- Use Conventional Commit messages, for example `feat(policy): validate command rules` or `fix(paths): reject symlink escapes`.

## Security-sensitive changes

Changes to policy evaluation, path resolution, process execution, secret handling, audit integrity, approvals, or sandboxing require especially careful review. Include adversarial tests and document residual risks. Never weaken a default-deny decision merely to make a test pass.

## AI-assisted contributions

AI tools may be used to assist development. Contributors are responsible for reviewing generated code, understanding its behavior, running tests, and disclosing material AI assistance where appropriate. Generated output is not presumed correct or secure.
