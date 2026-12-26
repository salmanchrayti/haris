# Releasing Haris

This document describes the maintainer release procedure. A release is created only when a version is ready; pushing a version tag starts the release workflow.

## Before tagging

1. Ensure the intended release commit is on the release branch and its CI checks pass.
2. Update the `version` field in `Cargo.toml` using [Semantic Versioning](https://semver.org/).
3. Run `cargo check` so `Cargo.lock` reflects the package metadata, then commit both files.
4. Move the relevant entries from **Unreleased** in [CHANGELOG.md](../CHANGELOG.md) into a new version heading and date. Do not claim changes that are not in the release.
5. Review the README, security limitations, and platform support notes.

## Create a release

From a clean checkout of the release commit:

```sh
git tag -a vX.Y.Z -m "Haris vX.Y.Z"
git push origin vX.Y.Z
```

Replace `X.Y.Z` with the exact version in `Cargo.toml`. The release workflow rejects a tag whose version does not match the Cargo package version.

Do not create a tag until the release commit has been reviewed. The workflow is triggered by pushed tags matching `v*`; it does not run for ordinary branch pushes.

## What the workflow publishes

The workflow builds the locked release dependency graph on GitHub-hosted Linux, macOS, and Windows runners, then attaches platform archives to a GitHub Release:

- Linux: `haris-vX.Y.Z-linux-x86_64.tar.gz`
- macOS: `haris-vX.Y.Z-macos.tar.gz`
- Windows: `haris-vX.Y.Z-windows-x86_64.zip`

Each archive includes the Haris executable, README, license texts, and sandboxing documentation. The release also includes a `SHA256SUMS` file covering the platform archives.

Users should download the archive matching their operating system, verify its checksum, extract it, and place the executable in a directory on their `PATH`. Linux sandboxing additionally requires a working Bubblewrap installation; see [sandboxing.md](sandboxing.md).

## Scope and limitations

These are unsigned build archives. SHA-256 checksums detect accidental corruption when compared with a trusted copy of the checksum file; by themselves they do not authenticate the publisher or provide a signed provenance statement. Builds use the default architecture of each selected GitHub-hosted runner. This workflow does not currently publish ARM-specific Linux or Windows builds, package-manager manifests, SBOMs, or cryptographic signatures.

A release workflow succeeding means the archives were built and attached. It is not a security certification or a guarantee that Haris is safe for every workload.
