# Musnad smart contracts: audit scope and threat model

This is the single entry point for an external security review (e.g. OpenZeppelin). The project is a
self-contained Foundry workspace (`smart-contracts/`); build with `forge build`, test with `forge test`.
The security model is defined in ADR-0072 (internal design doc, not published).

## Scope

**In scope** (`src/`, 7 contracts + interfaces + 2 admin bases + migration impls):

| Contract | Purpose | Upgradeable | Admin model |
|---|---|---|---|
| `IdentityRegistry` | Issuer DID registry: ML-DSA-65 + ML-KEM-768 pubkeys, chain-operator, epoch history | UUPS | roles (below) |
| `RevocationRegistry` | Per-issuer Merkle root + per-credential revocation | UUPS | roles; writes `onlyIssuer` |
| `CscaRegistry` | Append-only ICAO CSCA anchor set (passport PA) | UUPS | roles |
| `LightweightVerifier` | Single-call composite validity check for on-chain consumers | No | none (stateless, no funds) |
| `PoolAccessRegistry` | Pilot access gate: verifier-granted per-address swap expiry | No | roles |
| `OnchainIdAccessGate` | ERC-3643 `isVerified` wrapper behind `IPoolAccessGate` | No | none (stateless, no funds) |
| `MusnadAccessHook` | Uniswap v4 `beforeSwap` gate (tx.origin, EOA-only) | No | immutable `rescuer` |
| `base/MusnadAdminUpgradeable` | Shared roles + pause + rescue + UUPS auth (registries) | abstract | — |
| `base/MusnadAdmin` | Non-upgradeable analog (pool registry) | abstract | — |
| `base/RoleMigration`, `migrations/RegistryRolesV2` | One-time live-proxy role migration | — | — |

**Out of scope:** `src/mocks/` (test faucet tokens, never mainnet), `script/` (deploy/ops), `test/`, `lib/`
(pinned dependencies).

## Dependencies (pinned)

OpenZeppelin Contracts + Contracts-Upgradeable v5.0.2; forge-std v1.9.4; Uniswap v4-core / v4-periphery /
uniswap-hooks (for the hook); `@erc3643` + `@onchain-id` + OZ v4 (for the ONCHAINID gate). solc **0.8.24**
(pinned) for the Musnad core; **^0.8.26** for the Uniswap-hook stack (uniswap-hooks `BaseHook` requires it);
`evm_version = cancun`. See `.gitmodules` and `remappings.txt`.

## Access-control / ownership model (ADR-0072)

Registries use OZ `AccessControl` with separation of duties:

- `DEFAULT_ADMIN_ROLE` - role management + `rescueERC20`/`rescueETH`. Production: multisig (or the timelock).
- `UPGRADER_ROLE` - authorizes UUPS upgrades. Production: an OZ `TimelockController` (delayed + observable).
- `PAUSER_ROLE` - pause/unpause. Deliberately a **separate, faster** key so incident response is not gated
  behind the upgrade delay.
- `REGISTRAR_ROLE` - routine registry writes (issuer registration/rotation, CSCA anchoring).

`PoolAccessRegistry` uses `DEFAULT_ADMIN_ROLE` + `PAUSER_ROLE` + `GRANTER_ROLE` (the verifier key that grants
swap access). `RevocationRegistry` write path stays issuer-gated (`onlyIssuer` = the chain-operator recorded in
`IdentityRegistry`); roles govern only upgrade/pause/rescue there.

Deployed addresses per chain are in `deployments/<chainId>.json`. Bootstrap deploys grant all roles to the
deployer; `script/HandoffRoles.s.sol` splits duties to the timelock/pauser/registrar and revokes the bootstrap
admin.

## Pause semantics

Pause halts administrative writes only. **Safety writes remain callable while paused** -
`RevocationRegistry.revoke`, `IdentityRegistry.deactivateIssuer`, and `PoolAccessRegistry.revoke` - and views
never pause. A pause therefore cannot strand credential verification or block killing a compromised
credential/issuer.

## Rescue rationale

No contract is designed to custody value (none have `receive`/`payable`/`fallback`). `rescueERC20`/`rescueETH`
exist solely to return assets mistakenly sent to a contract address (the incident class that motivated this
work), are `DEFAULT_ADMIN`-gated, reentrancy-guarded, and `SafeERC20`. The stateless verifier/gate intentionally
have no admin and no rescue (no custody, and adding a key would reduce trust-minimization).

## Upgradeability + live migration

UUPS (ERC-1967). The admin base adds **no sequential storage** (all OZ modules are ERC-7201 namespaced), so the
already-deployed Ownable2Step proxies migrate onto the role model without moving state. The one-shot
`RoleMigration.migrateToRoles` grants roles to the pre-existing owner (read from the legacy Ownable slot);
it is front-run-safe and fresh-proxy-safe. Existing issued credentials are unaffected (off-chain ML-DSA
artifacts; stable proxy addresses; unchanged storage + read ABI + issuer write path). Guards:
`storage-layout/` golden snapshots + `make storage-check`, `test/Roles.t.sol` (migration logic), and
`test/ForkContinuity.t.sol` (Sepolia-fork credential-continuity, the gate before any live migration).

## Threat model / trust assumptions

- **Verifier key (`GRANTER_ROLE`, OpenBao-held):** can grant/revoke pool access; compromise allows unauthorized
  swap access until rotated. Grants are expiry-bounded.
- **Chain-operator key (per issuer):** can update roots / revoke for its own DID only.
- **Off-chain proof-of-personhood + ML-DSA verification:** on-chain contracts do not verify ML-DSA; they anchor
  trust roots and revocation. The verifier server performs signature/credential checks off-chain.
- **RPC availability:** consumers reading the registries degrade to "unknown" when RPC is unreachable (handled
  off-chain).
- **Admin/timelock/multisig:** governs upgrades, pause, rescue, and role grants.

## Known / accepted design caveats

- `MusnadAccessHook` gates on `tx.origin` (EOA-only, pilot). Documented in the hook: production would route
  swaps through a compliant router or verify a verifier-signed attestation in `hookData`.
- Registries are append-only (no deletes); `RevocationRegistry.isRootRecent` scans at most `MAX_RECENT_SCAN`
  (100) epochs, older history via an off-chain indexer.
- `OnchainIdAccessGate.isAllowed` is fail-safe: a reverting registry returns `false`, never bricks `beforeSwap`.
- Stateless `LightweightVerifier` / `OnchainIdAccessGate` have no admin and no rescue by design.

## Invariants (see `test/Invariants.t.sol`)

- A registry never accrues ETH (no `receive`/`payable`).
- Registration is append-only (a registered issuer stays registered); the key epoch is monotonic (>= 1).

## How to run

```
forge build
forge test                 # unit + fuzz + invariants (89 unit + invariants; 1 fork test skips w/o RPC)
make storage-check         # storage-layout drift guard
make slither               # static analysis (pip install slither-analyzer)
make lint                  # solhint (npm i -g solhint)
forge coverage --report summary   # or: make coverage
```

The Sepolia-fork continuity test runs only with `SEPOLIA_RPC_URL` + `IDENTITY_REGISTRY` + `CONTINUITY_DID` set.
CI runs exactly the above on every push and pull request: build, test, storage-check, coverage and
slither (fails on High), with solhint informational pending triage. The workflow is
`.github/workflows/ci-contracts.yml` in the development repository and
`.github/workflows/ci.yml` in the published `musnad-contracts` repository; the steps are the same.

Do not add `--ir-minimum` to the coverage command. It is the usual workaround for "stack too deep"
during coverage instrumentation, but here the IR pipeline is what fails, on the vendored T-REX proxy
(`Cannot swap Variable expr_8 with Slot RET[convert_contract_IProxy_to_address]`). Plain
`forge coverage` compiles and reports fine.
