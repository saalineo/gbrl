#!/usr/bin/env bash
set -euo pipefail

# Creates a dedicated low-privilege macOS sandbox user (_gbrl_sandbox) with
# no login shell, no home Keychain/SSH access, and workspace-only permissions.

SANDBOX_USER="${SANDBOX_USER:-_gbrl_sandbox}"
WORKSPACE="${1:-}"

if [[ "$(uname -s)" != "Darwin" ]]; then
  echo "error: this script must be run on macOS" >&2
  exit 1
fi

if [[ "${EUID}" -ne 0 ]]; then
  echo "error: run with sudo" >&2
  exit 1
fi

if ! id -u "${SANDBOX_USER}" >/dev/null 2>&1; then
  # Find an unused UID in the 400-499 system-service range.
  NEXT_UID=450
  while dscl . -list /Users UniqueID | awk '{print $2}' | grep -qx "${NEXT_UID}"; do
    NEXT_UID=$((NEXT_UID + 1))
  done

  dscl . -create "/Users/${SANDBOX_USER}"
  dscl . -create "/Users/${SANDBOX_USER}" UserShell /usr/bin/false
  dscl . -create "/Users/${SANDBOX_USER}" RealName "GBRL Sandbox User"
  dscl . -create "/Users/${SANDBOX_USER}" UniqueID "${NEXT_UID}"
  dscl . -create "/Users/${SANDBOX_USER}" PrimaryGroupID 20
  dscl . -create "/Users/${SANDBOX_USER}" NFSHomeDirectory /var/empty
  echo "Created dedicated sandbox user ${SANDBOX_USER} (uid=${NEXT_UID})"
else
  echo "Sandbox user ${SANDBOX_USER} already exists"
fi

if [[ -n "${WORKSPACE}" ]]; then
  mkdir -p "${WORKSPACE}"
  chmod +a "user:${SANDBOX_USER} allow list,add_file,search,add_subdirectory,delete_child,readattr,writeattr,readextattr,writeextattr,readsecurity" "${WORKSPACE}"
  echo "Granted workspace ACLs on ${WORKSPACE} to ${SANDBOX_USER}"
fi
