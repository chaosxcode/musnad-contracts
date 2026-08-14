#!/usr/bin/env bash
# Vendored-dependency integrity guard.
#
# Four dependency trees are vendored as plain directories rather than submodules,
# because Foundry 1.7.1 does not apply contextual remappings under lib/ and the
# Tokeny stack needs OZ v4 while the Musnad core needs v5. lib/VENDORED.md records
# which upstream commits they came from and states that the only modification is
# an import-prefix rewrite.
#
# Nothing checked any of that. The trees carry no git history, so the provenance
# claim was unverifiable from inside the repository and a single edited byte would
# have gone unnoticed. This records a content manifest so the claim is at least
# tamper-evident: it does not prove the trees match upstream (that needs a
# re-clone and diff, which VENDORED.md documents), it proves they have not
# drifted since they were vetted.
#
#   ./script/check-vendored.sh            # verify
#   ./script/check-vendored.sh --update   # re-record (after an INTENTIONAL change)
set -euo pipefail
cd "$(dirname "$0")/.."

MANIFEST=lib/VENDORED.sha256
TREES=(lib/oz-v4 lib/oz-v4-upgradeable lib/onchain-id lib/erc3643)

for tree in "${TREES[@]}"; do
  if [ ! -d "$tree" ]; then
    echo "missing vendored tree: $tree" >&2
    exit 1
  fi
done

# macOS ships `shasum`, most Linux images ship `sha256sum`. Both print
# "<hash>  <path>", so the manifest is identical either way.
if command -v sha256sum >/dev/null 2>&1; then
  SHA=(sha256sum)
elif command -v shasum >/dev/null 2>&1; then
  SHA=(shasum -a 256)
else
  echo "neither sha256sum nor shasum is available" >&2
  exit 1
fi

# Sorted with LC_ALL=C so the manifest is stable across machines and locales.
collect() {
  find "${TREES[@]}" -type f ! -name '.DS_Store' -print0 \
    | LC_ALL=C sort -z \
    | xargs -0 "${SHA[@]}"
}

if [ "${1:-}" = "--update" ]; then
  collect > "$MANIFEST"
  echo "Recorded $(wc -l < "$MANIFEST" | tr -d ' ') file hashes in $MANIFEST"
  exit 0
fi

if [ ! -f "$MANIFEST" ]; then
  echo "missing $MANIFEST; run: make vendored-manifest" >&2
  exit 1
fi

tmp="$(mktemp)"
trap 'rm -f "$tmp"' EXIT
collect > "$tmp"

if diff -u "$MANIFEST" "$tmp" > /dev/null; then
  echo "vendored trees OK ($(wc -l < "$MANIFEST" | tr -d ' ') files across ${#TREES[@]} trees)"
else
  echo "VENDORED TREE DRIFT: a vendored dependency changed."
  diff -u "$MANIFEST" "$tmp" | head -40
  echo
  echo "  These trees are pinned upstream copies (see lib/VENDORED.md). A change"
  echo "  here is either an unrecorded local patch or a re-vendor."
  echo "  If intentional, update lib/VENDORED.md too, then run: make vendored-manifest"
  exit 1
fi
