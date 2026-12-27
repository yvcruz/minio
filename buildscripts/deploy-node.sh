#!/usr/bin/env bash
set -euo pipefail

# Coordinated two-phase deploy for a distributed MinIO cluster.
# MinIO distributed bootstrap verifies that all peer nodes run the exact same
# binary checksum, so all nodes must have the binary staged before restarting.
#
# Usage: deploy-node.sh <local_binary> <expected_sha256> <host1> [host2 ...]

LOCAL_BIN="${1:?missing local binary path}"
EXPECTED_SHA256="${2:?missing expected sha256}"
shift 2
HOSTS=("$@")

if [ "${#HOSTS[@]}" -eq 0 ]; then
  echo "ERROR: at least one target host is required" >&2
  exit 1
fi

DEPLOY_USER="${DEPLOY_USER:-root}"
SSH_PORT="${SSH_PORT:-22}"
MINIO_PORT="${MINIO_PORT:-9000}"
HEALTH_TIMEOUT="${HEALTH_TIMEOUT:-120}"
REMOTE_TMP="/tmp/minio-linux-amd64.new"
REMOTE_TARGET="/usr/local/bin/minio"
BACKUP_TAG="$(date +%Y%m%d%H%M%S)"

SSH_OPTS=(-p "${SSH_PORT}" -o BatchMode=yes -o StrictHostKeyChecking=accept-new -o ConnectTimeout=15)
SCP_OPTS=(-P "${SSH_PORT}" -o BatchMode=yes -o StrictHostKeyChecking=accept-new -o ConnectTimeout=15)

SWAPPED_HOSTS=()

rollback_all() {
  echo "=== ROLLBACK: Restoring previous binary (${BACKUP_TAG}) on swapped nodes ===" >&2
  for host in "${SWAPPED_HOSTS[@]}"; do
    ssh "${SSH_OPTS[@]}" "${DEPLOY_USER}@${host}" bash -s -- "${REMOTE_TARGET}" "${BACKUP_TAG}" <<'EOF' || true
set -euo pipefail
REMOTE_TARGET="$1"
BACKUP_TAG="$2"
SUDO=""
if [ "$(id -u)" -ne 0 ]; then SUDO="sudo"; fi
BACKUP_FILE="${REMOTE_TARGET}.bak.${BACKUP_TAG}"
if [ -f "${BACKUP_FILE}" ]; then
  ${SUDO} cp -af "${BACKUP_FILE}" "${REMOTE_TARGET}.rollback"
  ${SUDO} restorecon -v "${REMOTE_TARGET}.rollback" 2>/dev/null || true
  ${SUDO} mv -f "${REMOTE_TARGET}.rollback" "${REMOTE_TARGET}"
  ${SUDO} systemctl restart minio || true
fi
EOF
  done
}

# Phase 1: Upload, verify SHA-256, verify --version, backup, and swap binary on all nodes.
for host in "${HOSTS[@]}"; do
  echo "=== [${host}] Phase 1: Uploading and verifying binary ==="
  scp "${SCP_OPTS[@]}" "${LOCAL_BIN}" "${DEPLOY_USER}@${host}:${REMOTE_TMP}"

  if ! ssh "${SSH_OPTS[@]}" "${DEPLOY_USER}@${host}" bash -s -- "${REMOTE_TMP}" "${EXPECTED_SHA256}" "${REMOTE_TARGET}" "${BACKUP_TAG}" <<'EOF'
set -euo pipefail
REMOTE_TMP="$1"
EXPECTED_SHA256="$2"
REMOTE_TARGET="$3"
BACKUP_TAG="$4"

SUDO=""
if [ "$(id -u)" -ne 0 ]; then SUDO="sudo"; fi

ACTUAL_SHA256="$(sha256sum "${REMOTE_TMP}" | awk '{print $1}')"
if [ "${ACTUAL_SHA256}" != "${EXPECTED_SHA256}" ]; then
  echo "ERROR: SHA-256 mismatch on $(hostname): got ${ACTUAL_SHA256}, want ${EXPECTED_SHA256}" >&2
  rm -f "${REMOTE_TMP}"
  exit 1
fi

chmod +x "${REMOTE_TMP}"
"${REMOTE_TMP}" --version

BACKUP_FILE="${REMOTE_TARGET}.bak.${BACKUP_TAG}"
if [ -f "${REMOTE_TARGET}" ]; then
  ${SUDO} cp -a "${REMOTE_TARGET}" "${BACKUP_FILE}"
  ls -1t "${REMOTE_TARGET}.bak."* 2>/dev/null | tail -n +4 | xargs -r ${SUDO} rm -f || true
fi

${SUDO} install -m 0755 "${REMOTE_TMP}" "${REMOTE_TARGET}.new"
${SUDO} restorecon -v "${REMOTE_TARGET}.new" 2>/dev/null || true
${SUDO} mv -f "${REMOTE_TARGET}.new" "${REMOTE_TARGET}"
rm -f "${REMOTE_TMP}"
EOF
  then
    echo "ERROR: Phase 1 failed on ${host}; rolling back already-swapped nodes." >&2
    rollback_all
    exit 1
  fi
  SWAPPED_HOSTS+=("${host}")
done

# Phase 2: Coordinated restart across all nodes so peer binary checksums match.
echo "=== Phase 2: Restarting minio service across all ${#HOSTS[@]} nodes ==="
PIDS=()
for host in "${HOSTS[@]}"; do
  ssh "${SSH_OPTS[@]}" "${DEPLOY_USER}@${host}" bash -s <<'EOF' &
set -euo pipefail
SUDO=""
if [ "$(id -u)" -ne 0 ]; then SUDO="sudo"; fi
${SUDO} systemctl restart minio
EOF
  PIDS+=("$!")
done

RESTART_FAILED=0
for pid in "${PIDS[@]}"; do
  if ! wait "${pid}"; then
    RESTART_FAILED=1
  fi
done

if [ "${RESTART_FAILED}" -ne 0 ]; then
  echo "ERROR: One or more nodes failed to restart minio." >&2
  rollback_all
  exit 1
fi

# Phase 3: Verify cluster readiness on all nodes.
echo "=== Phase 3: Verifying /minio/health/ready on all nodes ==="
for host in "${HOSTS[@]}"; do
  READY=0
  for i in $(seq 1 "${HEALTH_TIMEOUT}"); do
    if ssh "${SSH_OPTS[@]}" "${DEPLOY_USER}@${host}" "systemctl is-active --quiet minio && curl -fsS --max-time 2 http://127.0.0.1:${MINIO_PORT}/minio/health/ready >/dev/null 2>&1"; then
      echo "[${host}] Ready after ${i}s."
      READY=1
      break
    fi
    sleep 1
  done
  if [ "${READY}" -ne 1 ]; then
    echo "ERROR: [${host}] did not become ready within ${HEALTH_TIMEOUT}s." >&2
    ssh "${SSH_OPTS[@]}" "${DEPLOY_USER}@${host}" "journalctl -u minio -n 40 --no-pager" >&2 || true
    rollback_all
    exit 1
  fi
done

echo "=== Cluster deploy completed successfully across all ${#HOSTS[@]} nodes ==="
