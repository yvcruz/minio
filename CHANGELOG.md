# Changelog

All notable changes to this fork (`yvcruz@gitz17.uci.cu`) will be documented in this file.

## [0.6.12-yvcruz.1] - 2026-12-28

### Fixed
- **Local Timezone Formatting for Server Logs (`internal/adminconsole/ui/app.js`):** Converted UTC ISO-8601 server log timestamps (`...Z`) to the browser's local timezone via `new Date(l.time).toLocaleString()` in `loadMonitoring()`, matching the console activity table.

## [0.6.11-yvcruz.1] - 2026-12-28

### Fixed
- **Root Access Key Visibility in Active Keys Table (`internal/adminconsole/ui/app.js`):** Displayed the active `MINIO_ROOT_USER` (`globalActiveCred.AccessKey`) directly as the top row in `#all-keys-tbody` (marked `root` and `Immutable (env)` with a quick `Service accounts` button) instead of only showing it in the header badge when no service accounts exist.

## [0.6.10-yvcruz.1] - 2026-12-28

### Changed
- **Unified Node Runtime Telemetry in Cluster Overview (`internal/adminconsole/ui`):**
  - Integrated node role (`Leader`), formatted uptime (`formatUptime`), CPU count, and Go memory allocation directly into the `Cluster overview` nodes table.
  - Removed the redundant `Cluster node runtime and peer network` subsection from `Monitoring and logs`, keeping that tab focused on console activity audit and server logs.

## [0.6.9-yvcruz.1] - 2026-12-28

### Changed
- **Cluster Overview Metadata Strip (`internal/adminconsole/ui/app.js`):** Removed the redundant `Fork` version label from `#cluster-meta-strip` since it is already displayed in the sidebar under `MinIO Console`.

## [0.6.8-yvcruz.1] - 2026-12-28

### Improved
- **Cluster Overview KPI Dashboard & Compact Metadata Strip (`internal/adminconsole/ui`):**
  - Redesigned the top of `Cluster overview` into 4 color-coded KPI cards (**Cluster health**, **Erasure drives**, **Capacity used**, **Stored data**) with status badges and progress bars (green/amber/red thresholds).
  - Moved `Fork`, `Release`, `Commit`, and `Storage layer` metadata into a compact, unobtrusive status strip beneath the KPI cards so operational health takes visual priority while keeping release info visible.

## [0.6.7-yvcruz.1] - 2026-12-28

### Improved & Added
- **Guided 4-Step R/W Rule Wizard & In-Context Bucket Editing (`internal/adminconsole/ui`):**
  - Replaced the monolithic Custom R/W Rules form with a reusable 4-step modal wizard (`1. Scope & action`, `2. Files & naming`, `3. Network & users`, `4. Review & save`) accessible both from `Custom R/W rules` and directly inside `Buckets & files -> Bucket R/W rules` without navigating away from the bucket.
  - Added **Edit** action on active Custom R/W Rules (both globally and per-bucket) alongside Enable/Disable and Delete.
  - Replaced `"Reglas sin costura"` with `"Reglas R/W personalizadas"` in Spanish i18n.
  - Completed ES/EN i18n across all remaining table column headers, cluster health status badges (`Clúster saludable` / `Cluster healthy`), node states, action buttons, and dynamic plain-language policy/rule summaries (`translatePolicyText`, `describeRWRuleLocal`).

## [0.6.6-yvcruz.1] - 2026-12-28

### Fixed
- **GitHub Actions Node.js 24 Compatibility:** Upgraded `actions/checkout` and `actions/setup-go` to `v7` (native Node.js 24 runtime) and replaced `softprops/action-gh-release` with native `gh release create` in `.github/workflows/fork-release.yml` to eliminate Node.js 20 deprecation warnings.

## [0.6.5-yvcruz.1] - 2026-12-28

### Added & Changed
- **Dual-Platform Public/Private Release Readiness (GitHub & GitLab):**
  - Sanitized all internal IP addresses and private hostnames across `.gitlab-ci.yml`, `README.md`, `CONTEXT.md`, `CHANGELOG.md`, `docs/SECURITY_AUDIT.md`, UI placeholders/templates, and unit tests (using RFC 5737 documentation CIDRs `198.51.100.0/24` and `203.0.113.10`).
  - Parameterized `.gitlab-ci.yml` via GitLab CI/CD Variables (`MINIO_NODES`, `SSH_PRIVATE_KEY`, `DEPLOY_USER`, optional `HTTP_PROXY`/`HTTPS_PROXY`/`NO_PROXY`) and added a `release` job on `$CI_COMMIT_TAG` using the GitLab Releases API.
  - Added `.github/workflows/fork-release.yml` to run fork tests on push/PR and build/publish multi-platform release binaries (`linux/amd64`, `linux/arm64`, `windows/amd64` + SHA-256) on `v*` tags.
  - Expanded `README.md` with full feature documentation, build instructions, official MinIO migration guide, and GitHub/GitLab release setup.

## [0.6.4-yvcruz.1] - 2026-12-28

### Fixed
- **MinIO S3 User Enable/Disable Toggle:** Fixed `SetMinIOUserStatus` (`cmd/console-server.go`), `handleSetMinIOUserStatus` (`internal/adminconsole/server.go`), and `.iam-toggle` / IAM action handlers (`internal/adminconsole/ui/app.js`) by normalizing `enabled`/`on` vs `disabled`/`off` status checks, rejecting empty/root access keys, propagating `globalSiteReplicationSys.IAMChangeHook`, recording console activity logs, and adding `try/catch` + toast feedback so errors are never silently swallowed. Added `TestSetMinIOUserStatusEndpoint`.

## [0.6.3-yvcruz.1] - 2026-12-28

### Changed & Added
- **Streamlined Sidebar & Direct Per-Bucket R/W Rules Access:** Removed the redundant top-level `Granular Policies` sidebar item (moving IAM policy assignment into `MinIO Users & Keys`) and added a direct **`R/W Rules`** button on every bucket row in `Buckets & Files` plus **`+ Add R/W rule for this bucket`** inside `Bucket R/W Rules`.

## [0.6.2-yvcruz.1] - 2026-12-28

### Fixed
- **Strict Sentence-Case Typography:** Normalized all UI titles, section headings, navigation labels, buttons, and table headers in `internal/adminconsole/ui/i18n.js` (`es` and `en`) to sentence-case and removed `text-transform: uppercase` from `.nav-section`, `.stat-label`, and `.table th` in `styles.css`.

## [0.6.1-yvcruz.1] - 2026-12-28

### Added
- **Spanish / English Internationalization (i18n):** Added `internal/adminconsole/ui/i18n.js` (defaulting to Spanish `es` with instant `ES` / `EN` switcher persisted in `localStorage` on both the login screen and topbar), translating navigation, headings, buttons, placeholders, and section titles across `index.html` and `app.js`.

## [0.6.0-yvcruz.1] - 2026-12-28

### Added
- **File Type & Extension Checkbox Filtering (`internal/rwrules` & `internal/adminconsole`):** Added `AllowedExtensions` and `ExtensionsMode` (`require` allowlist vs `forbid` blocklist) to `rwrules.Rule` with `TestExtensionFilterRule` unit test.
- Added multi-category file type checkboxes (**Images**, **Video**, **Audio**, **Documents**, **Archives**) with per-category extension checkboxes, **Select All** / **Unselect All** toggles, and `Allow ONLY checked` / `Deny checked` mode in `Custom R/W Rules` UI.

## [0.5.3-yvcruz.1] - 2026-12-28

### Added
- **Effective Bucket Policy Plain-Language Summary:** Added `SummarizeBucketPolicy` (`internal/adminconsole/policy_plain.go`) exposed in `BucketDetail.PolicySummary` (`cmd/console-server.go`) and rendered at the top of `Buckets & Files -> Bucket Policy` to explain combined `Allow`, `Deny`, Custom R/W Rules, and IAM/Root write caveats in plain language.

## [0.5.2-yvcruz.1] - 2026-12-28

### Improved
- **Human-Readable Bucket Policy Conditions & Statement Management:** Updated `ExplainPolicyJSON` (`internal/adminconsole/policy_plain.go`) to consolidate multi-resource statements (1 row per `Statement` instead of duplicate lines) and translate `Condition` blocks (e.g., `IpAddress` / `aws:SourceIp` -> `"when source IP is in [198.51.100.0/24]"`) into clear human plain language instead of `[with conditions]`.
- Replaced static Bucket Policy list in `Buckets & Files -> Bucket Policy` with an interactive statement table supporting inline **Edit** and **Delete** per statement, plus collapsible raw JSON.

## [0.5.1-yvcruz.1] - 2026-12-28

### Added
- **User-Agent Filtering in Custom R/W Rules (`internal/rwrules`):** Added `UserAgents` (case-insensitive substring and glob `*`/`?` patterns) and `UserAgentMode` (`forbid` blocklist vs `require` allowlist) across all S3 operations (`cmd/rw-rules.go`) and Admin Console checks.
- Added `User-Agents` inputs, `User-Agent Mode`, live preview, and `Template: Block User-Agents` button to `Custom R/W Rules` UI.

## [0.5.0-yvcruz.1] - 2026-12-28

### Added
- **Regex & Folder Naming Enforcement in Custom R/W Rules (`internal/rwrules`):** Added `KeyRegex` (RE2 linear-time regex) and `KeyRegexMode` (`require` vs `forbid`) to enforce folder/key naming rules (e.g., `^(535|536)[0-9]{7}(/|$)` for 10-digit folders starting with `535` or `536` in bucket `status`) across all S3 write paths AND `internal/adminconsole` folder creation/uploads.
- Added `KeyRegex` validation, `Template: Naming Regex (535/536)` button, and live preview in the `Custom R/W Rules` UI.

## [0.4.6-yvcruz.1] - 2026-12-28

### Fixed
- **Accurate & Fast Cluster Node/Drive Telemetry:** Replaced the heavy `getServerInfo` call (which ran LDAP/logger/lambda/dataUsage checks under a 4s timeout and caused remote peers to time out and appear as 12 drives offline) with direct `getLocalServerProperty` + `globalNotificationSys.ServerInfo` (`10s` dedicated timeout, sorted by endpoint, `15s` cache) in `cmd/console-server.go`.

## [0.4.5-yvcruz.1] - 2026-12-28

### Improved
- **Enterprise Light-Theme UI & My Account Security Center:** Upgraded `internal/adminconsole/ui/*` (`styles.css`, `index.html`, `app.js`) with grouped sidebar navigation, user avatar chip, cluster & per-drive capacity progress bars, live bucket/folder search filters, and color-coded status badges/toasts.
- **Deepened `My Account` & `/api/v1/auth/me`:** Added profile & role privileges matrix, allowed bucket scope, session security posture (`HMAC-SHA256 HttpOnly`, CSRF, TLS status, session expiration), and personal recent activity log.

## [0.4.4-yvcruz.1] - 2026-12-28

### Fixed & Improved
- **Ghost Folder Deletion:** Updated `DeleteObject` in `cmd/console-server.go` to invoke `ObjectOptions{DeletePrefix: true}` (`erasureSets.deletePrefix`) after recursive object deletion so empty/ghost directory prefixes (e.g., `bresources/pv/`) are cleanly removed across drives.
- **Intuitive Guided Policies & R/W Rules UI:** Redesigned `Policies` and `Custom R/W Rules` tabs in `internal/adminconsole/ui/*` with dynamic Bucket and MinIO User dropdowns, Plain-Language previews, collapsible Advanced JSON, 1-click rule templates, and Enable/Disable toggles.

## [0.4.3-yvcruz.1] - 2026-12-28

### Fixed & Improved
- **Fast Cluster Overview & Monitoring:** Added 10s/15s TTL caching and 3s/4s timeouts for `ClusterDetails` and `loadDataUsageFromBackend` in `cmd/console-server.go`, and split `loadOverview()` so `ForkVersion`, `ReleaseTag`, and bucket counts render immediately while node/drive telemetry loads asynchronously.
- **Recursive Folder Deletion:** Fixed `DeleteObject` in `cmd/console-server.go` for virtual folder prefixes (`strings.HasSuffix(key, "/")`) so deleting a folder removes all nested objects under the prefix instead of failing with `Object not found`.
- **Server Logs & Console Activity:** Fixed empty log rows in `GetServerLogs` by extracting `li.Entry.Error.Message` / `li.Entry.API.Name` and skipping empty entries, and recorded bucket/policy/object/rule mutations in `ConsoleActivity`.
- **Intuitive Bucket Policy Navigation:** Added `Files & Folders` | `Bucket Policy` | `Bucket R/W Rules` sub-tabs inside the bucket view (plus direct `Policy` button in the bucket list) with Plain-Language statements and a visual statement builder (`Allow`/`Deny`, `Read`/`Write`/`All`, prefix, IP CIDR).

## [0.4.2-yvcruz.1] - 2026-12-28

### Added & Fixed
- Fixed `madmin.ServerProperties.Disks` and `getAggregatedBackgroundHealState` in `cmd/console-server.go`.
- Added **All Active Access Keys** (`GET /api/v1/iam/keys`) in `MinIO Users & Keys`, listing the Root Access Key and all Service Accounts across all users (`globalIAMSys.ListAllAccessKeys`), with quick Root Service Account creation/revocation.
- Added **Monitoring & Logs** tab (`GET /api/v1/monitoring`) displaying per-node CPU/Go memory/uptime/peer network status, buffered MinIO server logs (`globalConsoleSys`), and recent console sessions/activity.

## [0.4.1-yvcruz.1] - 2026-12-28

### Added
- Extended `internal/adminconsole` Cluster Overview with per-node status, drive paths/usage, total capacity, object/version/delete-marker counts, and background healing state (`GET /api/v1/cluster/details`).
- Added per-bucket inspector and Bucket Policy explorer inside Buckets & Files (`GET /api/v1/buckets/{bucket}/details`, `PUT/DELETE /api/v1/buckets/{bucket}/policy`) showing versioning, object lock, quota, Plain-Language Bucket Policy & matching Custom R/W Rules, inline Bucket Policy JSON editor, and one-click "Protect Current Folder (Deny Write)" integration.

## [0.4.0-yvcruz.1] - 2026-12-28

### Added & Fixed
- **Closed upstream Bucket Policy `Deny` bypass:** Enforced `PolicySys.IsExplicitlyDenied` on authenticated non-owner requests across `authorizeRequest`, `checkRequestAuthTypeWithACL` (`cmd/auth-handler.go`), and `PostPolicyBucketHandler` (`cmd/bucket-handlers.go`) so explicit Bucket Policy `Deny` statements (e.g., `DenyWrite_dd`, `DenyBlockedIPs`) cannot be bypassed by IAM users or POST/multipart uploads.
- **Seamless Custom Read/Write Rules Engine (`internal/rwrules`, `cmd/rw-rules.go`):** Persisted in `.minio.sys/config/rw-rules.json`, supporting `allow`/`deny` rules by operation (`read`, `write`, `delete`, `list`), bucket, prefix/folder, principals, source CIDRs, and `enforceOnOwner` (even blocking root credentials when enabled) without modifying official S3 protocols.
- Added **Custom R/W Rules** management tab and Plain-Language summary to `internal/adminconsole`.

## [0.3.0-yvcruz.1] - 2026-12-28

### Added & Changed
- Removed `github.com/minio/console` and `github.com/go-openapi/*` dependencies from `go.mod` and `cmd/` (`api-router.go`, `common-main.go`, `globals.go`).
- Added custom hardened `internal/adminconsole` package and `cmd/console-server.go` adapter with:
  - Separate console authentication store (`.minio.sys/config/console-users.json`, bcrypt + HMAC-SHA256 `HttpOnly`/`SameSite=Strict` cookies + CSRF protection + login rate-limiting).
  - Three-tier role hierarchy (`sudo` > `admin` > `standard-user`), restricting console user/role management exclusively to `sudo`.
  - Clean light-theme embedded web UI (`internal/adminconsole/ui/*`) with Cluster Overview, Buckets/Folders/Subfolders/Files browser, MinIO S3 Users & Service Account Access Keys, and Dual-Mode Granular Policy Editor (Plain-Language reader/builder + Traditional IAM JSON).

## [0.2.0-yvcruz.1] - 2026-12-28

### Security & Runtime
- Migrated `go.mod`, `.gitlab-ci.yml`, `buildscripts/build-fork.sh`, and `buildscripts/build-fork.ps1` to `go 1.26.0` / `GOTOOLCHAIN=go1.26.12` (closing 41 reachable Go stdlib CVEs).
- Upgraded 12 vulnerable third-party modules (`golang.org/x/net@v0.64.0`, `golang.org/x/crypto@v0.60.0`, `golang.org/x/text@v0.44.0`, `github.com/pkg/sftp@v1.13.13`, `github.com/klauspost/compress@v1.20.2`, `github.com/go-jose/go-jose/v4@v4.1.4`, `github.com/gobwas/ws@v1.5.0`, `github.com/rabbitmq/amqp091-go@v1.14.0`, `github.com/eclipse/paho.mqtt.golang@v1.5.1`, `github.com/prometheus/prometheus@v0.311.3`, `go.opentelemetry.io/otel/sdk@v1.47.0`, `go.opentelemetry.io/otel/trace@v1.47.0`, `google.golang.org/grpc@v1.83.1`, and `github.com/go-openapi/swag/yamlutils@v0.27.1`).
- Verified `govulncheck -tags kqueue ./...` reports **0 reachable vulnerabilities** (down from 79).

## [0.1.0-yvcruz.6] - 2026-12-27

### Added
- Injected `ForkVersion` (`MAJOR.MINOR.PATCH-release` from `VERSION`) via `buildscripts/gen-ldflags.go` into `cmd/build-constants.go` and `cmd/main.go` (`minio --version` and startup banner).
- Added `docs/SECURITY_AUDIT.md` with full `govulncheck` security audit findings (79 reachable CVEs across 12 modules and Go stdlib) and remediation roadmap.

## [0.1.0-yvcruz.5] - 2026-12-27

### Fixed
- Configured HTTP/HTTPS proxy and `NO_PROXY` support via CI/CD variables in `.gitlab-ci.yml` so Go toolchain/module downloads from `proxy.golang.org` succeed from isolated runner networks.

## [0.1.0-yvcruz.4] - 2026-12-27

### Fixed
- Updated `buildscripts/deploy-node.sh` and `.gitlab-ci.yml` to use a coordinated two-phase cluster deploy (stage/verify/swap binary on all 4 nodes first, then restart all peers together and verify `/minio/health/ready`, with full cluster rollback on failure), respecting MinIO's distributed peer binary checksum check (`cmd/bootstrap-peer-server.go`).

## [0.1.0-yvcruz.3] - 2026-12-27

### Added
- Added `.gitlab-ci.yml` pipeline with `test`, `build`, `deploy` (coordinated cluster deploy across configured `MINIO_NODES` with `resource_group: minio-prod-cluster`), and `clean-up` (`when: always`) stages for a dedicated GitLab Runner.
- Added `buildscripts/build-fork.sh` for Linux/CI reproducible builds (`go1.24.8`, `CGO_ENABLED=0`, SHA-256 generation).
- Added `buildscripts/deploy-node.sh` with SHA-256 verification, `--version` pre-flight check, timestamped binary backup, SELinux `restorecon`, `systemd` restart, health-check wait, and automatic rollback on failure.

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
