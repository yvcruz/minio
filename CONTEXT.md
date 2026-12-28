# Fork Context — MinIO (`yvcruz@gitz17.uci.cu`)

## 1. Origin & Purpose
- **Origin:** Fork of the official `minio/minio` repository (archived 2026-04-25), maintained by `yvcruz@gitz17.uci.cu`.
- **Upstream Baseline:** `7aac2a2c5b7c882e68c1ce017d8256be2feea27f` (`2026-02-12T20-18-48Z`).
- **Goal:** Maintain, audit, harden, and extend MinIO with zero data loss or corruption during live/rolling upgrades from `RELEASE.2025-07-23T15-54-02Z`.

## 2. Production Target Environment
- **OS / Architecture:** CentOS Stream 8 (`linux/amd64`, `el8`, kernel 4.18).
- **Build Toolchain:** `go1.26.12` (`GOTOOLCHAIN=go1.26.12`, `go 1.26.0` in `go.mod`, verified on CentOS Stream 8 `el8`).
- **Current Production Version:** `RELEASE.2025-07-23T15-54-02Z` (`commit-id=7ced9663e6a791fef9dc6be798ff24cda9c730ac`).
- **Cluster Topology:**
  - 4-node distributed cluster: `minio-0:9000` .. `minio-3:9000`
  - Systemd unit: `/usr/lib/systemd/system/minio.service` (`ExecStart=/usr/local/bin/minio server $MINIO_OPTS $MINIO_VOLUMES`, `EnvironmentFile=/etc/default/minio`, `User=root`)
  - CI/CD: Dual-platform support with `.github/workflows/fork-release.yml` (GitHub CI & Releases on Node.js 24 / `v7` actions + `gh release create`) and `.gitlab-ci.yml` (GitLab CI/CD parameterized via project variables `MINIO_NODES`, `SSH_PRIVATE_KEY`, optional `HTTP_PROXY`/`NO_PROXY`), running `test` -> `build` -> `deploy` (two-phase coordinated cluster deploy + auto-rollback, required by MinIO peer binary checksum check) -> `release` -> `clean-up`.
  - 4 drives per node (16 drives total), 1 Pool, Erasure stripe size 16, `EC:4`
  - Capacity & data footprint at fork creation: `18 TiB` total, `3.6 TiB` used (`23.6%`), `11` buckets, `3,230,881` objects, `4,636` versions, `226` delete markers.

## 3. Non-Negotiable Engineering Rules
1. Every repository-modifying change must update: `CONTEXT.md`, `README.md`, `CHANGELOG.md`, `VERSION`, and emit an English commit message matching the repository's commit convention.
2. Preserve original repository structures, designs, components, and official S3 / inter-node RPC / storage (`format.json`, `xl.meta`) protocols.
3. No breaking changes to disk formats or rolling-upgrade compatibility across the 4-node cluster.

## 4. Roadmap
1. **Baseline & Migration (Active):** Reproducible `linux/amd64` build (`GOPROXY=https://proxy.golang.org,direct` due to deleted upstream `github.com/minio/console`), migration verification from `2025-07-23`, and staged rollout across `minio-0..minio-3`.
2. **Security Audit & Phase A Remediation (Completed — see `docs/SECURITY_AUDIT.md`):** `govulncheck` initially identified 79 reachable CVEs across 12 Go modules and Go stdlib. Migrated to `go1.26.12` and patched all vulnerable modules (`x/net`, `x/crypto`, `x/text`, `pkg/sftp`, `klauspost/compress`, `go-jose/v4`, `gobwas/ws`, `amqp091-go`, `paho.mqtt.golang`, `prometheus`, `otel`, `grpc`, `go-openapi/swag/yamlutils`), achieving **0 reachable vulnerabilities**.
3. **Custom Admin Interface (Implemented in `0.3.0-yvcruz.1`, refined in `0.6.12-yvcruz.1`):** Removed `github.com/minio/console` and `go-openapi/*`. Replaced with `internal/adminconsole` + `cmd/console-server.go`: separate console auth (`.minio.sys/config/console-users.json`), 3-tier RBAC (`sudo`/`admin`/`standard-user` with `sudo`-only console user management), enterprise light-theme UI with full sentence-case ES/EN i18n (`i18n.js`, defaulting to Spanish, including dynamic cluster health & policy/rule summaries), color-coded KPI overview dashboard + compact release metadata strip + unified node uptime/CPU/memory/drive telemetry, dedicated console activity & server logs view (in local browser timezone), bucket/folder/file/policy/R/W-rules sub-tabs (with in-context 4-step R/W rule wizard modal and Edit/Toggle/Delete per bucket + `DeletePrefix: true` ghost-folder cleanup), `My Account` security center, and full Root/IAM/Service-Account key + IAM policy assignment + user enable/disable management.
4. **Seamless Read/Write Rules (Implemented in `0.4.0-yvcruz.1`, extended in `0.6.0-yvcruz.1`):** Fixed upstream MinIO bypass where Bucket Policy `Deny` statements were ignored for authenticated IAM users (`cmd/auth-handler.go`, `cmd/bucket-handlers.go`). Added `internal/rwrules` + `cmd/rw-rules.go` (`.minio.sys/config/rw-rules.json`) enforced across all S3 paths (`PutObject`, `Multipart`, `CopyObject`, `PostPolicy`) and Admin Console uploads/folders, supporting `KeyRegex` + `KeyRegexMode`, `AllowedExtensions` + `ExtensionsMode` (file type & extension checkbox matrix), `UserAgents` + `UserAgentMode`, `SourceCIDRs`, `EnforceOnOwner`, and UI templates.
