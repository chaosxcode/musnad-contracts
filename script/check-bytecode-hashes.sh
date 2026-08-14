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

hash_of() {
  local code
  code="$(forge inspect "$1" bytecode 2>/dev/null)"
  if [ -z "$code" ] || [ "$code" = "0x" ]; then
    echo "forge inspect produced no creation bytecode for $1" >&2
    return 1
  fi
  cast keccak "$code"
}

collect() {
  printf '{\n'
  local first=1
  for entry in "${CONTRACTS[@]}"; do
    local name="${entry%%|*}" fq="${entry#*|}" h
    h="$(hash_of "$fq")"
    [ "$first" -eq 1 ] || printf ',\n'
    first=0
    printf '  "%s": "%s"' "$name" "$h"
  done
  printf '\n}\n'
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

if diff -u "$GOLDEN" "$tmp"; then
  echo "bytecode hashes OK (${#CONTRACTS[@]} contracts)"
else
  echo
  echo "BYTECODE DRIFT: the compiled output no longer matches $GOLDEN."
  echo "  Any source, compiler, optimizer or evm_version change moves these."
  echo "  If intentional, review it, then run: make bytecode-hashes"
  echo "  Then re-sync the issuer console's pinned artifact copy"
  echo "  (sync-contract-artifacts, in the backend that serves the console)."
  exit 1
fi
