#!/usr/bin/env bash
set -euo pipefail

TARGET_OS="${1:-linux}"
TARGET_ARCH="${2:-amd64}"
OUT_DIR="${3:-build}"

mkdir -p "${OUT_DIR}"

export GOPROXY="${GOPROXY:-https://proxy.golang.org,direct}"
export GOTOOLCHAIN="${GOTOOLCHAIN:-go1.26.12}"
export CGO_ENABLED=0
export MINIO_RELEASE="${MINIO_RELEASE:-RELEASE}"

# Generate ldflags on host OS before setting cross-compilation GOOS/GOARCH.
LDFLAGS="$(go run buildscripts/gen-ldflags.go)"

EXT=""
if [ "${TARGET_OS}" = "windows" ]; then
  EXT=".exe"
fi

OUT_FILE="${OUT_DIR}/minio-${TARGET_OS}-${TARGET_ARCH}${EXT}"
rm -f "${OUT_FILE}" "${OUT_FILE}.sha256"

echo "Building ${OUT_FILE} (GOOS=${TARGET_OS}, GOARCH=${TARGET_ARCH}, GOTOOLCHAIN=${GOTOOLCHAIN})..."
GOOS="${TARGET_OS}" GOARCH="${TARGET_ARCH}" go build -tags kqueue -trimpath -ldflags "${LDFLAGS}" -o "${OUT_FILE}" .

sha256sum "${OUT_FILE}" > "${OUT_FILE}.sha256"
echo "Built ${OUT_FILE} successfully:"
cat "${OUT_FILE}.sha256"
