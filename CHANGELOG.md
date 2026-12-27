# Changelog

All notable changes to this fork (`yvcruz@gitz17.uci.cu`) will be documented in this file.

## [0.1.0-yvcruz.2] - 2026-12-27

### Fixed
- Pinned `GOTOOLCHAIN=go1.24.8` in `buildscripts/build-fork.ps1` (matching `go.mod` toolchain and CentOS Stream 8 kernel compatibility, avoiding `go1.26.0` segfault on el8) and emitted `.sha256` checksum alongside compiled binaries.

## [0.1.0-yvcruz.1] - 2026-12-27

### Added
- Initialized fork baseline from official MinIO upstream (`7aac2a2c5b7c882e68c1ce017d8256be2feea27f`, archived 2026-04-25), upgrading 53 commits ahead of production `RELEASE.2025-07-23T15-54-02Z`.
- Added `ForkOrigin` metadata to `cmd/build-constants.go` and displayed it in `minio --version` and startup banner (`cmd/main.go`) without altering `ReleaseTag` parsing compatibility.
- Added `CONTEXT.md`, `VERSION`, `CHANGELOG.md`, and `buildscripts/build-fork.ps1` for reproducible `linux/amd64` (CentOS Stream 8) builds using `GOPROXY=https://proxy.golang.org,direct`.
- Updated `.gitignore` to ignore `minio.exe` and `build/`.

### Verified
- Verified 4-drive erasure migration from `RELEASE.2025-07-23T15-54-02Z` (`7ced9663e6a791`) to fork baseline with 100% SHA-256 object integrity and post-migration read/write/delete operations.
- Verified `TestFormatErasure` and `TestXLMeta` unit tests in `./cmd`.
