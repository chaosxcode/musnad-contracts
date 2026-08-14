#!/usr/bin/env bash
# Storage-layout drift guard for the upgradeable registries (ADR-0072).
#
# The registry proxies are live; a change that moves an existing storage slot
# would collide with deployed state on the next upgrade. This script compares
# each registry's current layout against the committed golden snapshot in
# storage-layout/. Any drift fails CI so an intentional layout change must be
# reviewed and the golden regenerated on purpose.
#
# The raw `forge inspect` output is piped through normalize-storage-layout.py
# first; read that file for why. In short: raw AST ids renumber on any edit and
# made this guard cry wolf, and the raw `storage` array alone cannot see a
# struct member being added or reordered behind a mapping.
#
# This guard is the human-readable half. The authoritative upgrade-safety check
# is the OpenZeppelin upgrades validator, `./script/validate-upgrades.sh`.
#
#   ./script/check-storage-layout.sh            # verify (CI + local gate)
#   ./script/check-storage-layout.sh --update   # regenerate the golden snapshots
set -euo pipefail
cd "$(dirname "$0")/.."

# "&lt;golden file stem&gt;|&lt;fully qualified contract&gt;".
#
# The *RolesV2 transitional implementations are here because they are what four
# live proxies actually run (all three on Base Sepolia, plus Sepolia's
# CscaRegistry), so they are a real upgrade edge and not just source. Drop them
# once the 0.7.2 ceremony retires them everywhere and deployments/*.json says so.
CONTRACTS=(
  "IdentityRegistry|src/IdentityRegistry.sol:IdentityRegistry"
  "RevocationRegistry|src/RevocationRegistry.sol:RevocationRegistry"
  "CscaRegistry|src/CscaRegistry.sol:CscaRegistry"
  "IdentityRegistryRolesV2|src/migrations/RegistryRolesV2.sol:IdentityRegistryRolesV2"
  "RevocationRegistryRolesV2|src/migrations/RegistryRolesV2.sol:RevocationRegistryRolesV2"
  "CscaRegistryRolesV2|src/migrations/RegistryRolesV2.sol:CscaRegistryRolesV2"
)
DIR=storage-layout
mkdir -p "$DIR"

# Fail loudly on a compile error. Without the explicit check, forge's failure
# feeds empty stdin to the normalizer and the operator gets a JSON traceback
# instead of the solc error that actually caused it.
layout() {
  local raw
  if ! raw="$(forge inspect "$1" storageLayout --json)"; then
    echo "forge inspect failed for $1 (see the compiler error above)" >&2
    return 1
  fi
  printf '%s' "$raw" | python3 script/normalize-storage-layout.py
}

if [ "${1:-}" = "--update" ]; then
  for entry in "${CONTRACTS[@]}"; do
    layout "${entry#*|}" > "$DIR/${entry%%|*}.json"
  done
  echo "Regenerated $DIR/*.json"
  exit 0
fi

status=0
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
for entry in "${CONTRACTS[@]}"; do
  name="${entry%%|*}"
  layout "${entry#*|}" > "$tmp/$name.json"
  if [ ! -f "$DIR/$name.json" ]; then
    echo "MISSING GOLDEN: $DIR/$name.json does not exist"
    echo "  If this contract is newly guarded, run: make storage-layout"
    status=1
    continue
  fi
  if ! diff -u "$DIR/$name.json" "$tmp/$name.json"; then
    echo "STORAGE LAYOUT DRIFT: $name differs from $DIR/$name.json"
    echo "  If this change is intentional, review it, then run: make storage-layout"
    status=1
  fi
done
[ "$status" -eq 0 ] && echo "storage layout OK (no drift, ${#CONTRACTS[@]} contracts)"
exit "$status"
