#!/usr/bin/env bash
set -euo pipefail

VERSION="dev"
CLI_ONLY="false"

for arg in "$@"; do
  case "$arg" in
    --cli-only)
      CLI_ONLY="true"
      ;;
    *)
      VERSION="$arg"
      ;;
  esac
done

OS="$(go env GOOS)"
ARCH="$(go env GOARCH)"
OUT_DIR="dist/${OS}-${ARCH}"
mkdir -p "${OUT_DIR}"

echo "=== Running Go tests ==="
go test ./...

echo "=== Building pure-Go CLI ${OUT_DIR}/miniacs-cli (${OS}/${ARCH}) ==="
CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=${VERSION}" -o "${OUT_DIR}/miniacs-cli" ./cmd/miniacs-cli

SUM_TARGETS=("miniacs-cli")

if [ "${CLI_ONLY}" != "true" ]; then
  echo "=== Building desktop GUI+CLI ${OUT_DIR}/MiniACS (${OS}/${ARCH}) ==="
  CGO_ENABLED=1 go build -trimpath -ldflags "-s -w -X main.version=${VERSION}" -o "${OUT_DIR}/MiniACS" .
  SUM_TARGETS=("MiniACS" "miniacs-cli")
fi

echo "=== Writing ${OUT_DIR}/SHA256SUMS.txt ==="
(
  cd "${OUT_DIR}"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "${SUM_TARGETS[@]}" > SHA256SUMS.txt
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "${SUM_TARGETS[@]}" > SHA256SUMS.txt
  fi
)

echo "Done! Artifacts written to ${OUT_DIR}/"
