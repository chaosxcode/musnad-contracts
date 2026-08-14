#!/usr/bin/env bash
# Compiler-set guard.
#
# foundry.toml pins no `solc` on purpose: the Musnad core pins an exact 0.8.24
# while uniswap-hooks BaseHook requires ^0.8.26 and the vendored Tokeny stack
# pins 0.8.17, so Foundry auto-selects per compilation unit. The cost of that is
# that the toolchain silently decides which compilers a tree gets, and CI's
# foundry-toolchain action floats. An auditor cloning the published repository
# (ADR-0073) could therefore compile with different compilers than we did and
# get different bytecode, with nothing anywhere saying so.
#
# This does not pin solc. It records the resolved set in solc-pins.json and fails
# when a build resolves to anything outside it, which is the property that
# actually matters for reproducibility.
#
#   ./script/check-solc-pins.sh            # verify
#   ./script/check-solc-pins.sh --update   # re-record the current set
set -euo pipefail
cd "$(dirname "$0")/.."

PINS=solc-pins.json

if [ ! -d out ]; then
  echo "no out/ directory; run: forge build" >&2
  exit 1
fi

python3 - "$PINS" "${1:-}" <<'PY'
import glob, json, sys

pins_path, mode = sys.argv[1], sys.argv[2]

seen = {}
for path in glob.glob("out/**/*.json", recursive=True):
    if "/build-info/" in path:
        continue
    try:
        with open(path) as fh:
            data = json.load(fh)
    except (ValueError, OSError):
        continue
    version = (data.get("metadata") or {}).get("compiler", {}).get("version")
    if version:
        seen[version] = seen.get(version, 0) + 1

if not seen:
    print("no compiler metadata found in out/; run: forge build", file=sys.stderr)
    sys.exit(1)

with open(pins_path) as fh:
    pins = json.load(fh)

if mode == "--update":
    pins["allowed"] = sorted(seen)
    with open(pins_path, "w") as fh:
        json.dump(pins, fh, indent=2)
        fh.write("\n")
    print(f"Recorded {len(seen)} compiler(s) in {pins_path}:")
    for version in sorted(seen):
        print(f"  {version}  ({seen[version]} artifacts)")
    sys.exit(0)

allowed = set(pins["allowed"])
unexpected = sorted(set(seen) - allowed)
missing = sorted(allowed - set(seen))

for version in sorted(seen):
    mark = "ok " if version in allowed else "NEW"
    print(f"  {mark} {version}  ({seen[version]} artifacts)")

status = 0
if unexpected:
    print("\nUNEXPECTED COMPILER: this build resolved to a compiler not in solc-pins.json:")
    for version in unexpected:
        print(f"  {version}")
    print("Bytecode from this tree will not match the recorded build.")
    print("If the change is intentional, review it, then run: make solc-pins")
    status = 1
if missing:
    # Not fatal on its own: a pin can go unused if the sources that needed it are
    # gone. Still worth saying, because a silently unused pin rots.
    print("\nRecorded but unused (stale pin?):")
    for version in missing:
        print(f"  {version}")

if status == 0:
    print("solc set OK")
sys.exit(status)
PY
