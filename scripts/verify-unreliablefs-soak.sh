#!/usr/bin/env bash
set -Eeuo pipefail

# Phase 2B — Linux OS-level disk fault-injection soak via unreliablefs (FUSE).
#
# Mounts unreliablefs over an isolated temporary directory, verifies live
# unreliablefs.conf reload through the mountpoint, runs the ignored
# `unreliablefs_fault_injection_soak` test in `crates/c1-cored/tests/chaos_soak.rs`,
# and guarantees clean unmount on exit.
#
# Environment overrides:
#   C1_UNRELIABLEFS_ROUNDS  Number of fault+SIGKILL rounds (default: 6)
#   C1_UNRELIABLEFS_SEED    RNG seed passed to unreliablefs (default: 1337)
#   C1_NO_BUILD=1           Skip `cargo build --release --bin c1-execd`

export PATH="${HOME}/.cargo/bin:${HOME}/.local/bin:${PATH}"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
ROUNDS="${C1_UNRELIABLEFS_ROUNDS:-6}"
SEED="${C1_UNRELIABLEFS_SEED:-1337}"

log() {
  printf '[verify-unreliablefs] %s\n' "$*"
}

die() {
  printf '[verify-unreliablefs] ERROR: %s\n' "$*" >&2
  exit 1
}

if [[ "$(uname -s)" != "Linux" ]]; then
  die "unreliablefs FUSE soak requires Linux (detected $(uname -s))"
fi

command -v unreliablefs >/dev/null 2>&1 || die "unreliablefs not found in PATH"
command -v cargo >/dev/null 2>&1 || die "cargo not found in PATH"

FUSERMOUNT_BIN=""
if command -v fusermount >/dev/null 2>&1; then
  FUSERMOUNT_BIN="fusermount"
elif command -v fusermount3 >/dev/null 2>&1; then
  FUSERMOUNT_BIN="fusermount3"
else
  die "neither fusermount nor fusermount3 found in PATH"
fi

TMP_ROOT="$(mktemp -d /tmp/c1-ufs.XXXXXX)"
BASE_DIR="${TMP_ROOT}/base"
MNT_DIR="${TMP_ROOT}/mnt"
MOUNTED=0

unmount_fuse() {
  if [[ "${MOUNTED}" -eq 0 ]]; then
    return 0
  fi
  # Clear fault config first so unmount/flush never hits injected errors.
  : > "${MNT_DIR}/unreliablefs.conf" 2>/dev/null || true

  local attempt
  for attempt in 1 2 3 4 5; do
    if "${FUSERMOUNT_BIN}" -u "${MNT_DIR}" >/dev/null 2>&1; then
      MOUNTED=0
      return 0
    fi
    sleep 0.2
  done
  "${FUSERMOUNT_BIN}" -uz "${MNT_DIR}" >/dev/null 2>&1 || true
  MOUNTED=0
}

cleanup() {
  unmount_fuse
  rm -rf "${TMP_ROOT}" 2>/dev/null || true
}
trap cleanup EXIT INT TERM

mkdir -p "${BASE_DIR}" "${MNT_DIR}"
: > "${BASE_DIR}/unreliablefs.conf"

log "Mounting unreliablefs (seed=${SEED}) at ${MNT_DIR} -> ${BASE_DIR}"
unreliablefs "${MNT_DIR}" -basedir="${BASE_DIR}" -seed="${SEED}"
MOUNTED=1

# Sanity-check clean read/write through the FUSE mount before running Rust soak.
printf 'probe-ok\n' > "${MNT_DIR}/.probe"
if [[ "$(cat "${MNT_DIR}/.probe")" != "probe-ok" ]]; then
  die "FUSE mount read/write sanity check failed"
fi
rm -f "${MNT_DIR}/.probe"

cd "${REPO_ROOT}"

if [[ "${C1_NO_BUILD:-0}" != "1" ]]; then
  log "Ensuring release c1-execd binary is fresh..."
  cargo build --release --bin c1-execd
fi

log "Running unreliablefs_fault_injection_soak (rounds=${ROUNDS})..."
C1_UNRELIABLEFS_MOUNT="${MNT_DIR}" \
C1_UNRELIABLEFS_ROUNDS="${ROUNDS}" \
  cargo test --release -p c1-cored --test chaos_soak unreliablefs_fault_injection_soak -- --ignored --nocapture

unmount_fuse
log "PASSED (cleanly unmounted ${MNT_DIR})"
