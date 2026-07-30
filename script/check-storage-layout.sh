#!/usr/bin/env bash
# Storage-layout drift guard for the upgradeable registries (ADR-0072).
#
# The registry proxies are live; a change that moves an existing storage slot
# would collide with deployed state on the next upgrade. This script compares
# each registry's current layout against the committed golden snapshot in
# storage-layout/. Any drift fails CI so an intentional layout change must be
# reviewed and the golden regenerated on purpose.
#
#   ./script/check-storage-layout.sh            # verify (CI + local gate)
#   ./script/check-storage-layout.sh --update   # regenerate the golden snapshots
set -euo pipefail
cd "$(dirname "$0")/.."

CONTRACTS=(IdentityRegistry RevocationRegistry CscaRegistry)
DIR=storage-layout
mkdir -p "$DIR"

layout() {
  forge inspect "src/$1.sol:$1" storageLayout --json \
    | python3 -c "import sys,json; print(json.dumps(json.load(sys.stdin)['storage'], indent=2))"
}

if [ "${1:-}" = "--update" ]; then
  for c in "${CONTRACTS[@]}"; do layout "$c" > "$DIR/$c.json"; done
  echo "Regenerated $DIR/*.json"
  exit 0
fi

status=0
tmp="$(mktemp -d)"
for c in "${CONTRACTS[@]}"; do
  layout "$c" > "$tmp/$c.json"
  if ! diff -u "$DIR/$c.json" "$tmp/$c.json"; then
    echo "STORAGE LAYOUT DRIFT: $c differs from $DIR/$c.json"
    echo "  If this change is intentional, review it, then run: make storage-layout"
    status=1
  fi
done
rm -rf "$tmp"
[ "$status" -eq 0 ] && echo "storage layout OK (no drift)"
exit "$status"
