#!/usr/bin/env bash
# Reproducible-bytecode guard.
#
# ADR-0073 publishes this tree so a third party can "compare a deployed
# implementation against the source". That claim needs the build to be
# reproducible, and nothing here enforced it: no solc pin, a floating
# foundry-toolchain in CI, and no record of what the bytecode should hash to.
#
# check-solc-pins.sh nails down WHICH compilers a tree resolves to. This nails
# down what they produce: a keccak256 of each deployable's creation bytecode,
# diffed against a committed golden. Together they turn reproducibility from an
# aspiration into a gate.
#
# Deliberately creation bytecode, not deployed: it is what a deployer actually
# broadcasts, and it is what the issuer console's pinned artifacts carry.
#
# TWO HASHES PER CONTRACT, and only one of them gates. This matters and it was
# learned from a CI failure.
#
#   codegen      keccak of the creation bytecode with the trailing solc metadata
#                CBOR REMOVED. This is what "did the compiled output change"
#                means, and it is portable. GATED: a difference fails.
#   withMetadata keccak of the full creation bytecode, metadata included.
#                INFORMATIONAL: a difference is reported and does NOT fail.
#
# The first cut gated on withMetadata and failed on CI for all ten contracts at
# once while passing locally. solc appends a CBOR blob holding the IPFS hash of
# the metadata JSON, which covers source paths, content and settings, so the full
# hash is only reproducible when the build ENVIRONMENT matches too. Gating on it
# asserts something this guard cannot guarantee across machines. Gating on codegen
# asserts exactly what the ADR-0073 claim needs: that the instructions a deployer
# broadcasts came from this source.
#
# The metadata note firing on CI is EXPECTED and is not something to chase: the
# runner is a different environment, so a run there legitimately reports "same
# instructions, different metadata". It is worth seeing rather than suppressing,
# because that sentence is exactly the reproducibility claim being made.
#
# What is given up by not gating the full hash: a comment-only edit no longer
# moves the golden, and a deployment built in a different environment verifies on
# a block explorer as a "partial match" rather than a full one. Both are recorded
# here rather than silently accepted, which is why withMetadata is still computed
# and still diffed loudly.
#
#   ./script/check-bytecode-hashes.sh            # verify
#   ./script/check-bytecode-hashes.sh --update   # re-record (after an INTENTIONAL change)
set -euo pipefail
cd "$(dirname "$0")/.."

GOLDEN=bytecode-hashes.json

# Everything a deploy script can put on chain. Mocks are excluded (test faucet
# tokens, never mainnet) as they are from the audit scope.
CONTRACTS=(
  "IdentityRegistry|src/IdentityRegistry.sol:IdentityRegistry"
  "RevocationRegistry|src/RevocationRegistry.sol:RevocationRegistry"
  "CscaRegistry|src/CscaRegistry.sol:CscaRegistry"
  "LightweightVerifier|src/LightweightVerifier.sol:LightweightVerifier"
  "PoolAccessRegistry|src/PoolAccessRegistry.sol:PoolAccessRegistry"
  "OnchainIdAccessGate|src/OnchainIdAccessGate.sol:OnchainIdAccessGate"
  "MusnadAccessHook|src/MusnadAccessHook.sol:MusnadAccessHook"
  "IdentityRegistryRolesV2|src/migrations/RegistryRolesV2.sol:IdentityRegistryRolesV2"
  "RevocationRegistryRolesV2|src/migrations/RegistryRolesV2.sol:RevocationRegistryRolesV2"
  "CscaRegistryRolesV2|src/migrations/RegistryRolesV2.sol:CscaRegistryRolesV2"
)

# Echoes "<codegen-hash> <full-hash> <metadata-bytes>" for one FQN.
hashes_of() {
  local code
  code="$(forge inspect "$1" bytecode 2>/dev/null)"
  if [ -z "$code" ] || [ "$code" = "0x" ]; then
    # Loud, not silent: an ambiguous or renamed contract must not be recorded as
    # an absent entry that then "matches" on the next run.
    echo "forge inspect produced no creation bytecode for $1" >&2
    return 1
  fi
  # Strip the trailing CBOR: the last two bytes are its big-endian length.
  local stripped
  stripped="$(printf '%s' "$code" | python3 -c '
import sys
hexstr = sys.stdin.read().strip()
raw = bytes.fromhex(hexstr[2:] if hexstr.startswith("0x") else hexstr)
n = int.from_bytes(raw[-2:], "big")
# A blob claiming to be longer than the bytecode is not metadata; leave it alone
# and let the full hash carry the signal rather than silently truncating.
body = raw[:-(n + 2)] if 0 < n + 2 <= len(raw) else raw
print("0x" + body.hex(), len(raw) - len(body))
')"
  local body="${stripped%% *}" metalen="${stripped##* }"
  echo "$(cast keccak "$body") $(cast keccak "$code") $metalen"
}

collect() {
  printf '{\n'
  printf '  "_note": "codegen = metadata-stripped creation bytecode (GATED). withMetadata = full creation bytecode (informational; environment-dependent). See the header of script/check-bytecode-hashes.sh.",\n'
  local first=1 codegen="" withmeta=""
  for entry in "${CONTRACTS[@]}"; do
    local name="${entry%%|*}" fq="${entry#*|}" out
    out="$(hashes_of "$fq")"
    local cg="${out%% *}" rest="${out#* }"
    local fh="${rest%% *}"
    [ "$first" -eq 1 ] || { codegen="$codegen,\n"; withmeta="$withmeta,\n"; }
    first=0
    codegen="$codegen    \"$name\": \"$cg\""
    withmeta="$withmeta    \"$name\": \"$fh\""
  done
  printf '  "codegen": {\n'; printf "$codegen"; printf '\n  },\n'
  printf '  "withMetadata": {\n'; printf "$withmeta"; printf '\n  }\n'
  printf '}\n'
}

if [ "${1:-}" = "--update" ]; then
  collect > "$GOLDEN"
  echo "Recorded ${#CONTRACTS[@]} creation-bytecode hashes in $GOLDEN"
  exit 0
fi

if [ ! -f "$GOLDEN" ]; then
  echo "missing $GOLDEN; run: make bytecode-hashes" >&2
  exit 1
fi

tmp="$(mktemp)"
trap 'rm -f "$tmp"' EXIT
collect > "$tmp"

# Compare the two sections separately: codegen decides the exit status, metadata
# is reported. A single `diff` of the whole file cannot express that.
python3 - "$GOLDEN" "$tmp" <<'PYCMP'
import json, sys

golden, fresh = (json.load(open(p)) for p in sys.argv[1:3])

def section(doc, key, path):
    if key not in doc:
        print(f"FAIL: {path} has no \"{key}\" section.")
        print("  The golden predates the codegen/withMetadata split; re-record it")
        print("  with `make bytecode-hashes` after reviewing the diff.")
        sys.exit(1)
    return doc[key]

gc, fc = section(golden, "codegen", sys.argv[1]), section(fresh, "codegen", "this build")
gm, fm = golden.get("withMetadata", {}), fresh.get("withMetadata", {})

# --- gated: the instructions themselves ------------------------------------
missing = sorted(set(gc) ^ set(fc))
drift = sorted(k for k in set(gc) & set(fc) if gc[k] != fc[k])
if missing or drift:
    print("BYTECODE DRIFT (codegen): the compiled instructions no longer match the golden.")
    for k in missing:
        print(f"  {k}: {'absent from this build' if k in gc else 'not in the golden'}")
    for k in drift:
        print(f"  {k}\n    golden {gc[k]}\n    build  {fc[k]}")
    print()
    print("  A source, compiler, optimizer or evm_version change moves these.")
    print("  If intentional, review it, then run: make bytecode-hashes")
    print("  Then re-sync the issuer console's pinned artifact copy")
    print("  (sync-contract-artifacts, in the backend that serves the console).")
    sys.exit(1)

print(f"bytecode codegen OK ({len(fc)} contracts)")

# --- informational: metadata, which depends on the build environment -------
meta_drift = sorted(k for k in set(gm) & set(fm) if gm[k] != fm[k])
if meta_drift:
    print(f"note: {len(meta_drift)} of {len(fm)} full-bytecode hashes differ from the golden,")
    print("      while the codegen above matches. That is the solc metadata CBOR, which")
    print("      covers source paths and settings and so depends on the build environment.")
    print("      Not a failure. A deployment built here verifies on an explorer as a")
    print("      partial match rather than a full one; see this script's header.")
    print("      To adopt this environment's values: make bytecode-hashes")
PYCMP
