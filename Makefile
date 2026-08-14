# Smart-contracts workflow targets for Phase 0.
#
# First-time setup:
#   make setup           # forge install dependencies
#
# Develop:
#   make build           # compile contracts
#   make test            # run forge test
#   make gas             # forge snapshot (writes .gas-snapshot)
#   make coverage        # forge coverage report
#
# Local Anvil deploy (chain id 31337):
#   make deploy-anvil    # requires `anvil` running on http://127.0.0.1:8545
#
# Sepolia deploy (Phase 0 credibility demo):
#   PRIVATE_KEY=0x... \
#   SEPOLIA_RPC_URL=https://... \
#   ETHERSCAN_API_KEY=... \
#   make deploy-sepolia
#
# After Sepolia deploy, commit deployments/11155111.json to the repo so the
# verifier-server and issuer-backend can resolve addresses on next bring-up.

.PHONY: setup build test gas coverage clean deploy-anvil deploy-sepolia register-issuer-sepolia verify-sepolia lint slither invariant storage-check storage-layout solc-check solc-pins bytecode-check bytecode-hashes vendored-check vendored-manifest coverage-check upgrade-check upgrade-ref ci

setup:
	forge install --no-git --shallow \
		foundry-rs/forge-std@v1.9.4 \
		OpenZeppelin/openzeppelin-contracts@v5.6.1

build:
	forge build

test:
	forge test -vv

gas:
	forge snapshot

coverage:
	forge coverage --report summary

# Coverage gated on src/ only. The summary's Total row mixes in script/ and the
# vendored lib/ trees and sits near 58%, so gating on it would mostly measure
# deploy-script coverage.
coverage-check:
	./script/check-coverage.sh --show

clean:
	forge clean
	rm -rf cache out broadcast

# Anvil default key 0xac09... (10 ETH funded). Suitable ONLY for local dev.
deploy-anvil:
	PRIVATE_KEY=0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80 \
		forge script script/Deploy.s.sol:Deploy \
			--rpc-url http://127.0.0.1:8545 \
			--broadcast

# PILOT-ONLY (Phase 0): unaudited single-EOA Sepolia deploy. Replaced by the
# audited multisig deploy ceremony in M3 proper per ADR-0019.
deploy-sepolia:
	@if [ -z "$$PRIVATE_KEY" ] || [ -z "$$SEPOLIA_RPC_URL" ]; then \
		echo "Set PRIVATE_KEY and SEPOLIA_RPC_URL env vars."; exit 1; \
	fi
	forge script script/Deploy.s.sol:Deploy \
		--rpc-url $$SEPOLIA_RPC_URL \
		--broadcast \
		--verify \
		--etherscan-api-key $$ETHERSCAN_API_KEY \
		-vvv
	@echo
	@echo "→ Sepolia deploy complete. Commit deployments/11155111.json to the repo."
	@echo "  cat deployments/11155111.json"

# One-shot post-deploy: register the Phase 0 pilot issuer DID against the
# IdentityRegistry. Required env vars listed at the top of
# script/RegisterIssuer.s.sol.
register-issuer-sepolia:
	@for v in PRIVATE_KEY SEPOLIA_RPC_URL IDENTITY_REGISTRY ISSUER_DID \
	          ML_DSA_PUBKEY ML_KEM_PUBKEY CHAIN_OPERATOR; do \
		eval val=\$$$$v; \
		if [ -z "$$val" ]; then echo "Set $$v env var."; exit 1; fi; \
	done
	forge script script/RegisterIssuer.s.sol:RegisterIssuer \
		--rpc-url $$SEPOLIA_RPC_URL \
		--broadcast \
		-vvv

# ── Security / audit-readiness targets (ADR-0072) ──

# Solidity linter (npm i -g solhint). Config: .solhint.json
lint:
	npx --yes solhint 'src/**/*.sol'

# Static analysis (pip install slither-analyzer). Config: slither.config.json
slither:
	slither .

# Run only the invariant suite.
invariant:
	forge test --match-contract InvariantsTest -vv

# Verify registry storage layout has not drifted from the golden snapshots.
storage-check:
	./script/check-storage-layout.sh

# Regenerate the golden storage-layout snapshots (after an INTENTIONAL change).
storage-layout:
	./script/check-storage-layout.sh --update

# Reproducibility: which compilers this tree resolves to, and what they produce.
# foundry.toml pins no solc on purpose (three incompatible pragma families), so
# without these an auditor cannot reproduce our bytecode from the published repo.
solc-check:
	./script/check-solc-pins.sh

solc-pins:
	./script/check-solc-pins.sh --update

bytecode-check:
	./script/check-bytecode-hashes.sh

bytecode-hashes:
	./script/check-bytecode-hashes.sh --update

# Tamper-evidence for the four vendored dependency trees, which carry no git
# history and so could not previously be checked against lib/VENDORED.md at all.
vendored-check:
	./script/check-vendored.sh

vendored-manifest:
	./script/check-vendored.sh --update

# OpenZeppelin upgrades validator: the authoritative upgrade-safety gate.
# storage-check is the readable diff beside it, but it only sees a contract's own
# declared slots and is blind to ERC-7201 namespaces and base-class reordering.
upgrade-check:
	npm ci --ignore-scripts
	./script/validate-upgrades.sh

# Regenerate the gate-2 reference. Run this from the PREVIOUSLY DEPLOYED revision
# at the start of a release, never from HEAD mid-release, or gate 2 turns into a
# comparison of a tree with itself.
upgrade-ref:
	./script/validate-upgrades.sh --update-ref

# Local gate mirroring the CI forge job. `coverage-check` is last because it is
# by far the slowest step (a full instrumented rebuild), so everything cheap fails
# first. slither and solhint run as separate CI jobs; run them locally by hand.
ci: build test storage-check solc-check bytecode-check vendored-check upgrade-check coverage-check
	@echo "forge gate passed. Also run: make slither lint (tools installed)."
