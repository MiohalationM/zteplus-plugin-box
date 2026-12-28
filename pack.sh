#!/usr/bin/env bash
# Deterministically builds, packs, and dual-verifies the official zteplus-box .rpkg runtime.
set -euo pipefail
umask 077

export GOTOOLCHAIN=local GOTELEMETRY=off

PLUGIN_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="${ZTEPLUS_ROOT:-$(cd "${PLUGIN_DIR}/../../zteplus" && pwd)}"
PLUGINS_DIR="${ZTEPLUS_PLUGINS_DIR:-$(cd "${PLUGIN_DIR}/.." && pwd)}"
VERIFY_PY="${REPO_ROOT}/tools/verify_rpkg.py"
BUILD_BOX_PY="${REPO_ROOT}/tools/multicall_box/build_box.py"
SIGN_KEY="${RPKG_KEY:-${RPKG_SIGN_KEY:-}}"
PUB_KEY="${RPKG_PUB:-${RPKG_PUB_KEY:-}}"
PYTHON="$(command -v python3)"
VERSION="$("${PYTHON}" -I -c 'import json,sys; print(json.load(open(sys.argv[1]))["version"])' "${PLUGIN_DIR}/manifest.json")"
APPLETS="${ZTEPLUS_BOX_APPLETS:-all}"
ONLINE_GO="${ZTEPLUS_BOX_ONLINE_GO:-1}"

OUT_PKG="${1:-${PLUGIN_DIR}/zteplus-box-${VERSION}-arm64.rpkg}"
command -v xz >/dev/null 2>&1 || { echo "pack.sh: xz is required" >&2; exit 1; }

SCRATCH="$(mktemp -d)"
trap 'rm -rf -- "${SCRATCH}"' EXIT

echo "[1/4] Building rpkg CLI..."
(
  cd "${REPO_ROOT}/src/zteplus"
  GOPROXY=off GOSUMDB=off go build -trimpath -buildvcs=false -o "${SCRATCH}/rpkg" ./cmd/rpkg
)

echo "[2/4] Building 9-in-1 + universal runtime linux/arm64 zteplus-box (${APPLETS})..."
BUILD_ARGS=(
  "${BUILD_BOX_PY}"
  --plugins-dir "${PLUGINS_DIR}"
  --applets "${APPLETS}"
  --arch arm64
  --out "${SCRATCH}/zteplus-box"
  --xz
)
if [[ "${ONLINE_GO}" == "1" ]]; then
  BUILD_ARGS+=(--online-go)
fi
"${PYTHON}" -B "${BUILD_ARGS[@]}"

echo "[3/4] Packing deterministic runtime .rpkg archive..."
mkdir -p "$(dirname "${OUT_PKG}")"
PACK_ARGS=(
  pack
  -manifest "${PLUGIN_DIR}/manifest.json"
  -format tar
  -asset "bin/zteplus-box.xz=${SCRATCH}/zteplus-box.xz"
  -asset "README.md=${PLUGIN_DIR}/README.md"
  -out "${OUT_PKG}"
)
if [[ -f "${REPO_ROOT}/THIRD_PARTY_NOTICES.md" ]]; then
  PACK_ARGS+=(-asset "THIRD_PARTY_LICENSES.txt=${REPO_ROOT}/THIRD_PARTY_NOTICES.md")
fi
if [[ -n "${SIGN_KEY}" ]]; then
  PACK_ARGS+=(-key "${SIGN_KEY}")
fi
"${SCRATCH}/rpkg" "${PACK_ARGS[@]}" > "${SCRATCH}/packed.json"

echo "[4/4] Dual-verifying with Go rpkg and Python verify_rpkg.py..."
GO_VERIFY=(verify -in "${OUT_PKG}")
PY_VERIFY=("${VERIFY_PY}" --in "${OUT_PKG}")
if [[ -n "${PUB_KEY}" ]]; then
  GO_VERIFY+=(-pub "${PUB_KEY}")
  PY_VERIFY+=(--pub "${PUB_KEY}")
fi
"${SCRATCH}/rpkg" "${GO_VERIFY[@]}" > "${SCRATCH}/go-verified.json"
cmp "${SCRATCH}/packed.json" "${SCRATCH}/go-verified.json"
env -i HOME="${SCRATCH}" PATH='' "${PYTHON}" -I -B -S "${PY_VERIFY[@]}" > "${SCRATCH}/py-verified.json"

PKG_BYTES="$(wc -c < "${OUT_PKG}" | tr -d ' ')"
RAW_BYTES="$(wc -c < "${SCRATCH}/zteplus-box" | tr -d ' ')"
XZ_BYTES="$(wc -c < "${SCRATCH}/zteplus-box.xz" | tr -d ' ')"
echo "Packed [runtime] ${OUT_PKG} (${PKG_BYTES} B; raw=${RAW_BYTES} B, xz=${XZ_BYTES} B) — Go & Python verified."
shasum -a 256 "${OUT_PKG}"
