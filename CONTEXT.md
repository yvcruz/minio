# Fork Context — MinIO (`yvcruz@gitz17.uci.cu`)

## 1. Origin & Purpose
- **Origin:** Fork of the official `minio/minio` repository (archived 2026-04-25), maintained by `yvcruz@gitz17.uci.cu`.
- **Upstream Baseline:** `7aac2a2c5b7c882e68c1ce017d8256be2feea27f` (`2026-02-12T20-18-48Z`).
- **Goal:** Maintain, audit, harden, and extend MinIO with zero data loss or corruption during live/rolling upgrades from `RELEASE.2025-07-23T15-54-02Z`.

## 2. Production Target Environment
- **OS / Architecture:** CentOS Stream 8 (`linux/amd64`, `el8`, kernel 4.18).
- **Build Toolchain:** `go1.24.8` (`GOTOOLCHAIN=go1.24.8`, matching `go.mod`, required for CentOS Stream 8 compatibility).
- **Current Production Version:** `RELEASE.2025-07-23T15-54-02Z` (`commit-id=7ced9663e6a791fef9dc6be798ff24cda9c730ac`).
- **Cluster Topology:**
  - 4-node distributed cluster: `minio-0:9000`, `minio-1:9000`, `minio-2:9000`, `minio-3:9000`
  - 4 drives per node (16 drives total), 1 Pool, Erasure stripe size 16, `EC:4`
  - Capacity & data footprint at fork creation: `18 TiB` total, `3.6 TiB` used (`23.6%`), `11` buckets, `3,230,881` objects, `4,636` versions, `226` delete markers.

## 3. Non-Negotiable Engineering Rules
1. Every repository-modifying change must update: `CONTEXT.md`, `README.md`, `CHANGELOG.md`, `VERSION`, and emit an English commit message matching the repository's commit convention.
2. Preserve original repository structures, designs, components, and official S3 / inter-node RPC / storage (`format.json`, `xl.meta`) protocols.
3. No breaking changes to disk formats or rolling-upgrade compatibility across the 4-node cluster.

## 4. Roadmap
1. **Baseline & Migration (Active):** Reproducible `linux/amd64` build (`GOPROXY=https://proxy.golang.org,direct` due to deleted upstream `github.com/minio/console`), migration verification from `2025-07-23`, and staged rollout across `minio-0..minio-3`.
2. **Security Audit:** Thorough audit of dependencies (`go.mod`), S3/IAM/HTTP surfaces, and modern hardening.
3. **Custom Admin Interface:** Replace disabled/deleted `minio/console` with a tailored, hardened administrative UI meeting project standards.
4. **Seamless Read/Write Rules:** Implement configurable read/write rule mechanisms without altering official protocols or introducing vulnerabilities.
