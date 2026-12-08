# Changelog

All notable changes to `awseal` are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0] - 2026-12-08

### Added
- Stable v1.0.0 release of `awseal` — Ed25519 artifact sealing and verification CLI and Python library.
- `awseal --version` CLI flag reporting the installed package version.
- Symlink-escape hardening in `awseal.digest.walk_files`: symlink files, symlink directories, and paths resolving outside the sealed root now fail closed with `SealError`, with contract test coverage.
- Version-truth contract test ensuring `awseal.__version__`, `pyproject.toml`, and `awseal --version` stay in lockstep.

### Changed
- Bumped package version from `0.1.2` to `1.0.0` for general availability.

## [0.1.2] - 2026-11-23

### Fixed
- Stabilized release/publish synchronization from monorepo (`BRP001`).

## [0.1.0] - 2026-08-22

### Added
- Initial public release of `awseal`: Ed25519 keygen, directory sealing (`sign`, `write`), map-level sealing (`sign_files`, `verify_files`), three-part verification (`signature_ok`, `content_ok`, `key_trusted`) with structural `diff`, and `--self-test`.
