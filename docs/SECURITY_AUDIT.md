# Security Audit Report — MinIO Fork (`yvcruz@gitz17.uci.cu`)

**Date:** 2026-12-28  
**Audited & Remediated Baseline:** `0.2.0-yvcruz.1` (`go 1.26.0` / `go1.26.12`)  
**Tooling:** `govulncheck` (Go vulnerability database) + targeted code surface review (`cmd/`, `internal/http/`)

---

## 1. Executive Summary

Initial `govulncheck -tags kqueue ./...` identified **79 reachable vulnerabilities** across **12 third-party Go modules** and the **Go standard library**.  
After Phase A remediation (migrating to `go1.26.12` and upgrading all affected modules + `github.com/go-openapi/swag/yamlutils@v0.27.1`), `govulncheck -tags kqueue ./...` reports **0 reachable vulnerabilities** (`No vulnerabilities found`).

---

## 2. Go Standard Library Findings (41 reachable CVEs)

Scanning against `go1.26` showed 41 reachable vulnerabilities fixed in **`go1.26.12`** (and older `go1.24.x` releases are missing these patches as well):
- `net/http` & `net/http/httputil` (`handlers.Forwarder.ServeHTTP`, `internal/http/transports.go`, `cmd/erasure-encode.go`) — HTTP/2 trailer CPU DoS (`GO-2026-7052`), IDNA CPU consumption (`GO-2026-7051`), HTTPS proxy HTTP/2 pooling (`GO-2026-7049`), request/header smuggling & DoS (`GO-2026-7037`, `GO-2026-6859`, `GO-2026-6617`..`GO-2026-6603`).
- `crypto/tls` & `crypto/x509` — fixed in `go1.26.1`–`go1.26.10`.
- `mime/multipart`, `html/template`, `encoding/xml`, `encoding/asn1`, `net/url`, `net/textproto`, `archive/tar` — fixed in `go1.26.1`–`go1.26.12`.

**Action:** Once `go1.26` runtime compatibility is verified on CentOS Stream 8 (`s89`), upgrade toolchain and `go.mod` to **`go1.26.12+`**.

---

## 3. Third-Party Module Findings (12 reachable modules)

| Module | Current | Fixed In | Primary Risk / Reachable Area |
| :--- | :--- | :--- | :--- |
| `golang.org/x/net` | `v0.39.0` | `v0.64.0` | HTTP/2 DoS, IDNA, header handling (`internal/http/transports.go`) |
| `golang.org/x/crypto` | `v0.37.0` | `v0.56.0` | SSH/SFTP unbounded memory (`cmd/sftp-server.go`, `GO-2025-4134`, `GO-2026-5013..5020`) |
| `golang.org/x/text` | `v0.24.0` | `v0.39.0` | Text/IDNA processing |
| `github.com/pkg/sftp` | `v1.13.9` | `v1.13.13` | Data race server crash via pipelined OPEN/READ/WRITE (`cmd/sftp-server.go`, `GO-2026-7077`) |
| `github.com/klauspost/compress` | `v1.18.0` | `v1.20.2` | Compression/decompression DoS (`GO-2026-6865`) |
| `github.com/go-jose/go-jose/v4` | `v4.1.0` | `v4.1.4` | OIDC/JWT validation (`GO-2026-4945`) |
| `github.com/gobwas/ws` | `v1.4.0` | `v1.5.0` | WebSocket handling (`GO-2026-6940`) |
| `github.com/rabbitmq/amqp091-go` | `v1.10.0` | `v1.14.0` | AMQP event target (`GO-2026-6496..6700`) |
| `github.com/eclipse/paho.mqtt.golang` | `v1.5.0` | `v1.5.1` | MQTT event target (`internal/event/target/mqtt.go`, `GO-2025-4173`) |
| `github.com/prometheus/prometheus` | `v0.303.0` | `v0.311.3` | Metrics/Prometheus integration (`GO-2026-5264..5710`) |
| `go.opentelemetry.io/otel/sdk` & `trace` | `v1.35.0` | `v1.47.0` | Telemetry SDK (`GO-2026-6505`, `GO-2026-6974`) |
| `google.golang.org/grpc` | `v1.72.0` | `v1.83.1` | gRPC transport |

---

## 4. Architectural & Attack-Surface Findings

1. **`github.com/minio/console` (`v1.7.7-0.20250905210349-2017f33b26e1`):**
   - Deleted upstream on GitHub; pulls in `go-openapi/*`, `minio/websocket`, `unrolled/secure`, `minio/mc`.
   - **Action (Step 3):** Remove `github.com/minio/console` from `go.mod` and `cmd/` and replace with a minimal, hardened custom admin interface.
2. **Optional Subsystems (`SFTP`, `MQTT`, `AMQP`, `Metrics v3`):**
   - Keep unused event targets and SFTP disabled in `/etc/default/minio` until dependency upgrades are applied and tested.

---

## 5. Recommended Remediation Order

1. **Phase A (Dependency & Toolchain Patching — Completed in `0.2.0-yvcruz.1`):** Upgraded `go.mod` to `go 1.26.0` / `toolchain go1.26.12` and patched all 12 vulnerable modules + `github.com/go-openapi/swag/yamlutils@v0.27.1`; `govulncheck` verified **0 reachable vulnerabilities**.
2. **Phase B (Console Removal & Custom Admin UI — Completed in `0.3.0-yvcruz.1`):** Removed `github.com/minio/console` and `go-openapi/*`; replaced with `internal/adminconsole` featuring separate console credentials, `sudo`/`admin`/`standard-user` RBAC, `HttpOnly`/`SameSite=Strict` HMAC sessions, CSRF tokens, login throttling, and strict CSP headers.
3. **Phase C (Seamless Read/Write Rules):** Add policy/rule hooks with strict input validation, zero trust on headers, and no regressions to S3 or peer RPC protocols.
