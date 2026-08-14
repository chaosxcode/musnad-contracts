#!/usr/bin/env bash
# Coverage floor for src/.
#
# Coverage was reported but never gated, so it was decoration: a change could
# delete a test and nothing failed.
#
# This gates on `src/` only, and deliberately not on the summary's Total row.
# Total mixes in `script/` and the vendored `lib/` trees and sits around 58%,
# so gating on it would mostly measure deploy-script coverage and would move for
# reasons that have nothing to do with the contracts under audit. `src/` itself
# is far higher, and it is what AUDIT.md puts in scope.
#
# `src/mocks/` is excluded for the same reason AUDIT.md excludes it: test faucet
# tokens that never reach mainnet.
#
# Do NOT add `--ir-minimum`. It is the usual "stack too deep" workaround but here
# it is the cause: the IR pipeline cannot compile the vendored T-REX proxy, which
# is what kept this step red from the ADR-0072 merge onward.
#
#   ./script/check-coverage.sh          # gate at the recorded floor
#   ./script/check-coverage.sh --show   # print the per-file table and the total
set -euo pipefail
cd "$(dirname "$0")/.."

# Set from the measured number minus a couple of points of headroom, so ordinary
# refactoring does not trip it but deleting a suite does.
FLOOR=${COVERAGE_FLOOR:-97}

summary="$(mktemp)"
trap 'rm -f "$summary"' EXIT
forge coverage --report summary > "$summary" 2>/dev/null

# The summary goes via a file, not a pipe: a heredoc-supplied python program
# takes over stdin, so piping the table in as well silently feeds it nothing.
python3 - "$FLOOR" "${1:-}" "$summary" <<'PY'
import re, sys

floor = float(sys.argv[1])
show = sys.argv[2] == "--show"

covered = total = 0
rows = []
for line in open(sys.argv[3]):
    if not line.startswith("| src/"):
        continue
    path = line.split("|")[1].strip()
    if path.startswith("src/mocks/"):
        continue
    m = re.search(r"\((\d+)/(\d+)\)", line)
    if not m:
        continue
    c, t = int(m.group(1)), int(m.group(2))
    covered += c
    total += t
    rows.append((path, c, t))

if not total:
    print("no src/ rows in the coverage summary; did `forge coverage` fail?", file=sys.stderr)
    sys.exit(1)

pct = 100.0 * covered / total
if show:
    for path, c, t in sorted(rows, key=lambda r: r[1] / r[2] if r[2] else 1):
        print(f"  {100.0 * c / t:6.2f}%  {c:4}/{t:<4}  {path}")
    print()

print(f"src/ line coverage: {pct:.2f}% ({covered}/{total}), floor {floor:.0f}%")
if pct + 1e-9 < floor:
    print(f"COVERAGE BELOW FLOOR: {pct:.2f}% < {floor:.0f}%")
    print("  Add tests, or lower the floor deliberately with a reason.")
    sys.exit(1)
PY
