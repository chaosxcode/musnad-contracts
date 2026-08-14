#!/usr/bin/env bash
# OpenZeppelin upgrades validator (ADR-0072 listed this as a future add).
#
# This is the AUTHORITATIVE upgrade-safety gate. ./script/check-storage-layout.sh
# is the human-readable diff that sits next to it, but the golden diff only sees
# a contract's own declared slots: it is blind to every ERC-7201 namespace, to
# __gap misuse, and to base-class reordering. This validator is what mechanically
# proves the premise MusnadAdminUpgradeable rests on, namely that the admin base
# adds no sequential storage because every OZ module it inherits is namespaced.
#
# Two gates:
#
#   1. Unsafe-pattern validation, no reference. Catches constructors with side
#      effects, selfdestruct, unsafe delegatecall, missing _disableInitializers,
#      __gap misuse, immutable misuse, namespaced-storage violations.
#
#   2. Storage compatibility against what is actually deployed, using a committed
#      reference build-info. Skipped with a warning when the reference is absent,
#      because a fresh clone should not fail before it has one.
#
# Offline: the validator itself makes zero network calls. `npm ci --ignore-scripts`
# needs the registry once; after that this runs air-gapped. Always use the local
# node_modules binary, never npx, so the check cannot reach out at gate time.
#
#   ./script/validate-upgrades.sh              # both gates
#   ./script/validate-upgrades.sh --update-ref # refresh the gate-2 reference
set -euo pipefail
cd "$(dirname "$0")/.."

BIN=node_modules/.bin/openzeppelin-upgrades-core
REF_DIR=reference-build-info

# Findings attributed to vendored dependency source are excluded; findings in our
# own src/ are not, and the constructor rule was verified to still fire there.
#
# This exists for one specific case. OpenZeppelin marked `ReentrancyGuard`
# `@custom:stateless` in v5.5 precisely so upgradeable contracts could inherit it,
# and deleted `ReentrancyGuardUpgradeable` accordingly. upgrades-core 1.46.0 has
# no notion of `@custom:stateless` (the string does not appear anywhere in its
# dist), so it reports the inherited constructor as an error against a file in
# lib/ that we do not control and cannot annotate. A contract-level waiver on our
# side does NOT suppress it, because the finding is attributed to the parent's
# own node.
#
# The alternative, `--unsafeAllow constructor`, is a blanket waiver that would
# also stop checking OUR constructors. This is the narrower instrument.
EXCLUDE_VENDORED=(--exclude "lib/**")

# "&lt;label&gt;|&lt;fully qualified contract&gt;". Mirrors check-storage-layout.sh.
CONTRACTS=(
  "IdentityRegistry|src/IdentityRegistry.sol:IdentityRegistry"
  "RevocationRegistry|src/RevocationRegistry.sol:RevocationRegistry"
  "CscaRegistry|src/CscaRegistry.sol:CscaRegistry"
  "IdentityRegistryRolesV2|src/migrations/RegistryRolesV2.sol:IdentityRegistryRolesV2"
  "RevocationRegistryRolesV2|src/migrations/RegistryRolesV2.sol:RevocationRegistryRolesV2"
  "CscaRegistryRolesV2|src/migrations/RegistryRolesV2.sol:CscaRegistryRolesV2"
)

if [ ! -x "$BIN" ]; then
  echo "missing $BIN. Run: npm ci --ignore-scripts" >&2
  exit 1
fi

# A stale build-info alongside a fresh one makes every --contract lookup ambiguous
# ("This may be caused by old copies of build info files"), so always start clean.
# forge writes one build-info per solc version; this tree uses three.
echo "==> rebuilding build-info from scratch"
rm -rf out/build-info
forge build --force >/dev/null

# Keep only the build-info files that actually contain a guarded contract, and
# store them gzipped. forge emits one per solc version and the whole set is ~59 MB
# uncompressed; the registries all pin 0.8.24, so one file at ~2.4 MB gzipped is
# the entire reference. This tree is published (ADR-0073), so the size matters.
select_and_compress_ref() {
  rm -rf "$REF_DIR"
  mkdir -p "$REF_DIR"
  local kept=0
  for f in out/build-info/*.json; do
    if python3 - "$f" "${CONTRACTS[@]}" <<'PY'
import json, sys
data = json.load(open(sys.argv[1]))
contracts = {e.split("|", 1)[1] for e in sys.argv[2:]}
compiled = data.get("output", {}).get("contracts", {})
present = {f"{path}:{name}" for path, names in compiled.items() for name in names}
sys.exit(0 if contracts & present else 1)
PY
    then
      gzip -9 -c "$f" > "$REF_DIR/$(basename "$f").gz"
      kept=$((kept + 1))
    fi
  done
  echo "$kept"
}

# The validator wants a directory of plain .json, so inflate into a temp dir.
inflate_ref() {
  local dest="$1"
  mkdir -p "$dest"
  for f in "$REF_DIR"/*.json.gz; do
    gunzip -c "$f" > "$dest/$(basename "${f%.gz}")"
  done
}

if [ "${1:-}" = "--update-ref" ]; then
  kept="$(select_and_compress_ref)"
  echo "Refreshed $REF_DIR from the current tree ($kept build-info file(s))."
  echo "IMPORTANT: this must be generated from the PREVIOUSLY DEPLOYED revision,"
  echo "not from HEAD, or gate 2 degrades into comparing a tree with itself."
  exit 0
fi

status=0

echo "==> gate 1: unsafe-pattern validation"
for entry in "${CONTRACTS[@]}"; do
  label="${entry%%|*}"
  printf '    %-28s ' "$label"
  if out="$("$BIN" validate out/build-info --contract "${entry#*|}" "${EXCLUDE_VENDORED[@]}" 2>&1)"; then
    echo "ok"
  else
    echo "FAILED"
    printf '%s\n' "$out" | sed 's/^/        /'
    status=1
  fi
done

if [ -z "$(ls -A "$REF_DIR" 2>/dev/null)" ]; then
  echo "==> gate 2: SKIPPED, no $REF_DIR"
  echo "    Generate it from the previously deployed revision, then commit it:"
  echo "      ./script/validate-upgrades.sh --update-ref"
else
  echo "==> gate 2: storage compatibility vs $REF_DIR"
  # The --reference argument is "&lt;build-info dir BASENAME&gt;:&lt;fully qualified name&gt;",
  # so the inflated directory has to literally be named `ref`. With a random
  # mktemp name every lookup silently misses and gate 2 passes without comparing
  # anything.
  ref_tmp="$(mktemp -d)"
  trap 'rm -rf "$ref_tmp"' EXIT
  inflate_ref "$ref_tmp/ref"
  matched=0
  for entry in "${CONTRACTS[@]}"; do
    label="${entry%%|*}"
    fq="${entry#*|}"
    printf '    %-28s ' "$label"
    if out="$("$BIN" validate out/build-info \
        --contract "$fq" \
        --referenceBuildInfoDirs "$ref_tmp/ref" \
        --reference "ref:$fq" "${EXCLUDE_VENDORED[@]}" 2>&1)"; then
      echo "ok"
      matched=$((matched + 1))
    else
      # A contract that does not exist in the reference is new, not incompatible.
      if printf '%s' "$out" | grep -qi "could not find.*ref:"; then
        echo "new (absent from reference)"
      else
        echo "FAILED"
        printf '%s\n' "$out" | sed 's/^/        /'
        status=1
      fi
    fi
  done
  # If nothing resolved, the reference is misconfigured and gate 2 compared
  # nothing at all. That must fail loudly rather than read as a pass.
  if [ "$matched" -eq 0 ]; then
    echo "    gate 2 matched no contracts against the reference: it is not actually comparing."
    echo "    Check that $REF_DIR holds the build-info for these contracts."
    status=1
  fi
fi

[ "$status" -eq 0 ] && echo "upgrade validation OK"
exit "$status"
