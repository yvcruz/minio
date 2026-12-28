> [!IMPORTANT]
> **FORK NOTICE (`yvcruz@gitz17.uci.cu`):**
> This repository is an actively maintained fork of the official MinIO repository (archived on 2026-04-25), maintained by `yvcruz@gitz17.uci.cu`. Current fork version: see [VERSION](VERSION).
>
> - **Architecture & Roadmap:** [CONTEXT.md](CONTEXT.md)
> - **Security Audit & CVE Remediation:** [docs/SECURITY_AUDIT.md](docs/SECURITY_AUDIT.md)
> - **Release History:** [CHANGELOG.md](CHANGELOG.md)

## Fork Highlights & New Features

1. **Security Hardening (`go1.26.12`, 0 Reachable CVEs):**
   - Migrated toolchain to `go1.26.12` and patched all 12 vulnerable third-party Go modules identified by `govulncheck` (0 reachable vulnerabilities remaining).
   - Removed the deprecated `github.com/minio/console` and `go-openapi/*` dependencies.
2. **Built-in Hardened Admin Console (`internal/adminconsole`):**
   - **Separate Console Authentication & 3-Tier RBAC:** Dedicated console accounts (`.minio.sys/config/console-users.json`) with `sudo`, `admin`, and `standard-user` roles (`sudo`-only console account management).
   - **Modern Light UI & ES/EN i18n:** Sentence-case enterprise interface defaulting to Spanish (`es`) with an instant `ES` / `EN` switcher persisted in `localStorage`.
   - **Cluster Telemetry & Logs:** Color-coded KPI cards (cluster health, erasure drives, capacity used, stored objects), unified node uptime/CPU/memory/drive table with a compact release/commit strip, plus a dedicated view for console sessions, activity audit log, and local-timezone server logs.
   - **Buckets, Files & Ghost-Folder Cleanup:** Full object browser with upload/download/delete, including `DeletePrefix` cleanup for empty directory markers.
   - **IAM & Access Keys Management:** Manage MinIO S3 users (create, enable/disable, delete, attach IAM policies), active Root key visibility (`MINIO_ROOT_USER`), and per-user service accounts.
   - **4-Step R/W Rule Wizard & In-Context Bucket Editing:** Guided wizard for creating and editing R/W rules either globally or directly inside a bucket's `R/W rules` tab without losing context.
3. **Custom Seamless Read/Write Rules (`internal/rwrules`) & Explicit `Deny` Fix:**
   - Fixed upstream MinIO behavior where Bucket Policy `Deny` statements could be bypassed by authenticated IAM requests (`cmd/auth-handler.go`, `cmd/bucket-handlers.go`).
   - Added `.minio.sys/config/rw-rules.json` rules enforced across all S3 paths (`PutObject`, `Multipart`, `CopyObject`, `PostPolicy`) and Admin Console operations, supporting:
     - **RE2 Folder/Key Naming Regex** (`require` / `forbid`)
     - **File-Type & Extension Checkboxes** (Images, Video, Audio, Documents, Archives — allowlist or blocklist)
     - **User-Agent Filtering** (`forbid` / `require` with substring & glob matching)
     - **Source IP / CIDR Blocking** and optional **Enforce on Root/Owner** toggle.

## Building from Source

Requires Go `1.26.12` (or `GOTOOLCHAIN=go1.26.12`) and `GOPROXY=https://proxy.golang.org,direct`:

- **Linux / macOS:**
  ```bash
  ./buildscripts/build-fork.sh linux amd64 build
  ```
- **Windows (PowerShell):**
  ```powershell
  pwsh -File buildscripts/build-fork.ps1 -TargetOS linux -TargetArch amd64
  ```

Run the fork test suite before deploying:
```bash
go test -count=1 ./internal/rwrules/... ./internal/adminconsole/...
go test -tags kqueue -run "TestFormatErasure|TestXLMeta|TestBucketPolicyExplicitDenyForAuthenticatedUsers" ./cmd
```

## Upgrading / Migrating from Official MinIO

This fork preserves 100% compatibility with official MinIO disk formats (`format.json`, `xl.meta`), S3 APIs, and inter-node RPC protocols, enabling safe upgrades from `RELEASE.2025-07-23T15-54-02Z` and `RELEASE.2026-02-12T20-18-48Z`:

1. **Back up the current binary** on every node before swapping:
   ```bash
   cp -a /usr/local/bin/minio /usr/local/bin/minio.bak.$(date +%Y%m%d%H%M%S)
   ```
2. **Coordinated Two-Phase Cluster Swap (Important):**
   MinIO distributed bootstrap checks that all peer nodes run the exact same binary checksum (`cmd/bootstrap-peer-server.go`). On multi-node clusters, stage and swap `/usr/local/bin/minio` on **all** nodes first, then restart `systemctl restart minio` across all nodes together (automated by [buildscripts/deploy-node.sh](buildscripts/deploy-node.sh)).
3. **Enable the Built-in Admin Console:**
   In `/etc/default/minio` (or environment variables on all nodes), ensure:
   ```bash
   MINIO_BROWSER="on"
   MINIO_OPTS="--console-address :9001"
   # Optional initial bootstrap sudo credentials (logged on first start if omitted):
   # MINIO_CONSOLE_SUDO_USER="sudo"
   # MINIO_CONSOLE_SUDO_PASSWORD="YourStrongPassword"
   ```
4. **Rollback:** If any issue occurs, restore `/usr/local/bin/minio.bak.<timestamp>` on all nodes and restart `minio`.

## CI/CD & Releases (GitHub & GitLab)

- **GitHub (`.github/workflows/fork-release.yml`):** Automatically runs tests on pushes/PRs (Node.js 24 native actions) and builds/publishes `linux/amd64`, `linux/arm64`, and `windows/amd64` binaries with `.sha256` checksums via `gh release create` whenever a `v*` tag is pushed.
- **GitLab (`.gitlab-ci.yml`):** Runs `test` -> `build` -> `deploy` -> `release` -> `clean-up`. Environment-specific settings are kept out of the repository and configured via **GitLab CI/CD Variables**:
  - `MINIO_NODES`: Space-separated list of target cluster hostnames/IPs (if unset, `deploy` is skipped safely).
  - `SSH_PRIVATE_KEY`: Protected/masked SSH private key for `DEPLOY_USER` (defaults to `root`).
  - `HTTP_PROXY` / `HTTPS_PROXY` / `NO_PROXY`: Optional proxy settings for isolated internal runners.

> [!NOTE]
> **THIS REPOSITORY IS NO LONGER MAINTAINED.**
>
> **Alternatives:**
> - **[AIStor Free](https://min.io/download)** — Full-featured, standalone edition for community use (free license)
> - **[AIStor Enterprise](https://min.io/pricing)** — Distributed edition with commercial support

---

# MinIO Quickstart Guide

[![Slack](https://slack.min.io/slack?type=svg)](https://slack.min.io) [![Docker Pulls](https://img.shields.io/docker/pulls/minio/minio.svg?maxAge=604800)](https://hub.docker.com/r/minio/minio/) [![license](https://img.shields.io/badge/license-AGPL%20V3-blue)](https://github.com/minio/minio/blob/master/LICENSE)

[![MinIO](https://raw.githubusercontent.com/minio/minio/master/.github/logo.svg?sanitize=true)](https://min.io)

MinIO is a high-performance, S3-compatible object storage solution released under the GNU AGPL v3.0 license.
Designed for speed and scalability, it powers AI/ML, analytics, and data-intensive workloads with industry-leading performance.

- S3 API Compatible – Seamless integration with existing S3 tools
- Built for AI & Analytics – Optimized for large-scale data pipelines
- High Performance – Ideal for demanding storage workloads.

This README provides instructions for building MinIO from source and deploying onto baremetal hardware.
Use the [MinIO Documentation](https://github.com/minio/docs) project to build and host a local copy of the documentation.

## MinIO is Open Source Software

We designed MinIO as Open Source software for the Open Source software community. We encourage the community to remix, redesign, and reshare MinIO under the terms of the AGPLv3 license.

All usage of MinIO in your application stack requires validation against AGPLv3 obligations, which include but are not limited to the release of modified code to the community from which you have benefited. Any commercial/proprietary usage of the AGPLv3 software, including repackaging or reselling services/features, is done at your own risk.

The AGPLv3 provides no obligation by any party to support, maintain, or warranty the original or any modified work.
All support is provided on a best-effort basis through Github and our [Slack](https://slack.min.io) channel, and any member of the community is welcome to contribute and assist others in their usage of the software.

MinIO [AIStor](https://www.min.io/product/aistor) includes enterprise-grade support and licensing for workloads which require commercial or proprietary usage and production-level SLA/SLO-backed support. For more information, [reach out for a quote](https://min.io/pricing).

## Source-Only Distribution

**Important:** The MinIO community edition is now distributed as source code only. We will no longer provide pre-compiled binary releases for the community version.

### Installing Latest MinIO Community Edition

To use MinIO community edition, you have two options:

1. **Install from source** using `go install github.com/minio/minio@latest` (recommended)
2. **Build a Docker image** from the provided Dockerfile

See the sections below for detailed instructions on each method.

### Legacy Binary Releases

Historical pre-compiled binary releases remain available for reference but are no longer maintained:

- GitHub Releases: https://github.com/minio/minio/releases
- Direct downloads: https://dl.min.io/server/minio/release/

**These legacy binaries will not receive updates.** We strongly recommend using source builds for access to the latest features, bug fixes, and security updates.

## Install from Source

Use the following commands to compile and run a standalone MinIO server from source.
If you do not have a working Golang environment, please follow [How to install Golang](https://golang.org/doc/install). Minimum version required is [go1.24](https://golang.org/dl/#stable)

```sh
go install github.com/minio/minio@latest
```

You can alternatively run `go build` and use the `GOOS` and `GOARCH` environment variables to control the OS and architecture target.
For example:

```
env GOOS=linux GOARCH=arm64 go build
```

Start MinIO by running `minio server PATH` where `PATH` is any empty folder on your local filesystem.

The MinIO deployment starts using default root credentials `minioadmin:minioadmin`.
You can test the deployment using the MinIO Console, an embedded web-based object browser built into MinIO Server.
Point a web browser running on the host machine to <http://127.0.0.1:9000> and log in with the root credentials.
You can use the Browser to create buckets, upload objects, and browse the contents of the MinIO server.

You can also connect using any S3-compatible tool, such as the MinIO Client `mc` commandline tool:

```sh
mc alias set local http://localhost:9000 minioadmin minioadmin
mc admin info local
```

See [Test using MinIO Client `mc`](#test-using-minio-client-mc) for more information on using the `mc` commandline tool.
For application developers, see <https://docs.min.io/enterprise/aistor-object-store/developers/sdk/> to view MinIO SDKs for supported languages.

> Custom seamless read/write rules (RE2 folder/key naming regex, file-type & extension checkbox filtering, User-Agent blocklist/allowlist, and CIDR blocking) and explicit Bucket Policy `Deny` enforcement for authenticated requests are documented in [CONTEXT.md](CONTEXT.md) and managed via the built-in Admin Console (`Custom R/W Rules`).

> [!NOTE]
> Production environments using compiled-from-source MinIO binaries do so at their own risk.
> The AGPLv3 license provides no warranties nor liabilities for any such usage.

## Build Docker Image

You can use the `docker build .` command to build a Docker image on your local host machine.
You must first [build MinIO](#install-from-source) and ensure the `minio` binary exists in the project root.

The following command builds the Docker image using the default `Dockerfile` in the root project directory with the repository and image tag `myminio:minio`

```sh
docker build -t myminio:minio .
```

Use `docker image ls` to confirm the image exists in your local repository.
You can run the server using standard Docker invocation:

```sh
docker run -p 9000:9000 -p 9001:9001 myminio:minio server /tmp/minio --console-address :9001
```

Complete documentation for building Docker containers, managing custom images, or loading images into orchestration platforms is out of scope for this documentation.
You can modify the `Dockerfile` and `dockerscripts/docker-entrypoint.sh` as-needed to reflect your specific image requirements.

See the [MinIO Container](https://docs.min.io/community/minio-object-store/operations/deployments/baremetal-deploy-minio-as-a-container.html#deploy-minio-container) documentation for more guidance on running MinIO within a Container image.

## Install using Helm Charts

There are two paths for installing MinIO onto Kubernetes infrastructure:

- Use the [MinIO Operator](https://github.com/minio/operator)
- Use the community-maintained [Helm charts](https://github.com/minio/minio/tree/master/helm/minio)

See the [MinIO Documentation](https://docs.min.io/community/minio-object-store/operations/deployments/kubernetes.html) for guidance on deploying using the Operator.
The Community Helm chart has instructions in the folder-level README.

## Test MinIO Connectivity

### Test using MinIO Console

MinIO Server comes with an embedded web based object browser.
Point your web browser to <http://127.0.0.1:9000> to ensure your server has started successfully.

> Custom seamless read/write rules (RE2 folder/key naming regex, file-type & extension checkbox filtering, User-Agent blocklist/allowlist, and CIDR blocking) and explicit Bucket Policy `Deny` enforcement for authenticated requests are documented in [CONTEXT.md](CONTEXT.md) and managed via the built-in Admin Console (`Custom R/W Rules`).

> [!NOTE]
> MinIO runs console on random port by default, if you wish to choose a specific port use `--console-address` to pick a specific interface and port.

### Test using MinIO Client `mc`

`mc` provides a modern alternative to UNIX commands like ls, cat, cp, mirror, diff etc. It supports filesystems and Amazon S3 compatible cloud storage services.

The following commands set a local alias, validate the server information, create a bucket, copy data to that bucket, and list the contents of the bucket.

```sh
mc alias set local http://localhost:9000 minioadmin minioadmin
mc admin info
mc mb data
mc cp ~/Downloads/mydata data/
mc ls data/
```

Follow the MinIO Client [Quickstart Guide](https://docs.min.io/community/minio-object-store/reference/minio-mc.html#quickstart) for further instructions.

## Explore Further

- [The MinIO documentation website](https://docs.min.io/community/minio-object-store/index.html)
- [MinIO Erasure Code Overview](https://docs.min.io/community/minio-object-store/operations/concepts/erasure-coding.html)
- [Use `mc` with MinIO Server](https://docs.min.io/community/minio-object-store/reference/minio-mc.html)
- [Use `minio-go` SDK with MinIO Server](https://docs.min.io/enterprise/aistor-object-store/developers/sdk/go/)

## Contribute to MinIO Project

Please follow MinIO [Contributor's Guide](https://github.com/minio/minio/blob/master/CONTRIBUTING.md) for guidance on making new contributions to the repository.

## License

- MinIO source is licensed under the [GNU AGPLv3](https://github.com/minio/minio/blob/master/LICENSE).
- MinIO [documentation](https://github.com/minio/minio/tree/master/docs) is licensed under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/).
- [License Compliance](https://github.com/minio/minio/blob/master/COMPLIANCE.md)
