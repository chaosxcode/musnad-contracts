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
| `MusnadAccessHook` | Uniswap v4 `beforeSwap` gate; identity is the settling party (ADR-0081) | No | roles + pause + rescue |
| `base/MusnadAdminUpgradeable` | Shared roles + pause + rescue + UUPS auth (registries) | abstract | — |
| `base/MusnadAdmin` | Non-upgradeable analog (pool registry) | abstract | — |
| `base/RoleMigration`, `migrations/RegistryRolesV2` | One-time live-proxy role migration | — | — |

**Out of scope:** `src/mocks/` (test faucet tokens, never mainnet), `script/` (deploy/ops), `test/`, `lib/`
(pinned dependencies).

## Dependencies (pinned)

OpenZeppelin Contracts + Contracts-Upgradeable v5.6.1; forge-std v1.9.4; Uniswap v4-core / v4-periphery /
uniswap-hooks (for the hook); `@erc3643` + `@onchain-id` + OZ v4 (for the ONCHAINID gate).
`evm_version = cancun`. See `.gitmodules` and `remappings.txt`.

### Compilers

Three, because no single version satisfies the tree, and **every pragma under our control is exact**:

| solc | What it compiles |
|---|---|
| `0.8.24+commit.e11b9ed9` | the Musnad core: registries, admin bases, migrations, interfaces |
| `0.8.26+commit.8a97fa7a` | `MusnadAccessHook` + `OnchainIdAccessGate` (and `MusnadAdmin` compiled into the hook's unit), whose `BaseHook` dependency needs 0.8.26 |
| `0.8.17+commit.8df45f5f` | the vendored ONCHAINID / ERC-3643 (Tokeny) stack, 83 files at exact 0.8.17 |

`solc-pins.json` records that set and `make solc-check` enforces it. Read that file's
`upgradePosture` before proposing a bump; the summary is:

- **The pragmas, not `foundry.toml`, are what make this reproducible.** Seven roots previously
  carried `^0.8.26`. Foundry resolves a caret by preferring an already-INSTALLED solc and only
  downloading the newest when none satisfies, so the compiler was chosen by whatever sat in a
  developer's `~/.svm` cache: 0.8.26 on a laptop that had it, **0.8.35 on a clean CI runner**.
  Same commit, different bytecode, and the only thing that failed was `make solc-check`.
- **0.8.36 is the intended target** and the only 0.8.x release with an empty entry in Solidity's
  `bugs_by_version.json`. It is not adoptable yet: Foundry's newest stable (v1.7.1, 2026-05-08)
  predates it and its svm cannot resolve `=0.8.36`.
- **Do not "upgrade" to 0.8.35.** For this tree it is a safety downgrade: it adds
  `InheritanceOrderReversalOnStorageEndWarning` (Medium, *possibly leading to miscompilation*,
  triggered by a storage base location close to the end of storage) which 0.8.26 does not carry,
  and these contracts use ERC-7201 namespaced storage whose base slots are hashed values near the
  top of the storage space. It fixes only `LostStorageArrayWriteOnSlotOverflow` (Low).
- **What the current set carries.** `UnsoundSpillInMutualRecursion` (Medium) has conditions
  `{viaIR: true}` and this tree never enables via-IR, so it cannot trigger.
  `LostStorageArrayWriteOnSlotOverflow` (Low) needs an array straddling the end of storage.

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
`storage-layout/` golden snapshots + `make storage-check`, the OpenZeppelin upgrades validator
(`make upgrade-check`, authoritative), `test/Roles.t.sol` (migration logic, offline and
deterministic), and `test/ForkContinuity.t.sol` (continuity against a fork of the LIVE proxies,
the hard gate before any live upgrade; it covers the rollback leg too).

A caution about that last one, since it is exactly the failure mode this review kept finding.
An earlier version of it upgraded the live Sepolia proxy to a `*RolesV2` implementation and
called `migrateToRoles`, and this document called it the gate before any live migration. Its
premise had expired: the ADR-0072 hardened **redeploy** replaced that Ownable2Step proxy with a
freshly initialized one, so the live proxy now has an empty legacy Ownable slot and
`_initialized == 1`, and `migrateToRoles` against it reverts `ZeroAddress`. The test would have
failed had anyone run it, and nobody did, because it skips without env. It now asserts what the
fork actually is, and it has been run against live Sepolia and Base Sepolia.

## What the live deployments actually run

ADR-0073 records that "live bytecode differs from a fresh build only inside the UUPS
`__self` immutable slots". That is true of the three Sepolia core contracts and **is not a
statement about every live address**. An auditor who diffs everything in `deployments/`
against a fresh build of this tree will find three deliberate divergences:

1. **Base Sepolia's three implementations are `*RolesV2`**, not the canonical registries.
   The proxies were hardened in place by `MigrateToRoles`, so the proxy addresses never
   moved and only the implementations did (`deployments/84532.json`).
2. **Sepolia's `CscaRegistry` implementation is `CscaRegistryRolesV2`** for the same reason.
3. **The live `MusnadAccessHook` predates `rescueERC20`** and does not carry it. Its address
   is CREATE2 salt-mined and is not being re-mined, so the source here is ahead of the chain
   by design.

So four live proxies currently run the transitional `*RolesV2` implementations. Those are
therefore in scope, not merely historical, and the storage-layout golden and the upgrades
validator both cover them.

Beware one address: Base Sepolia's live `identityRegistry` proxy shares its address with
Sepolia's **retired** `lightweightVerifier`. Same deployer, same nonce, different chains.
Both `deployments/*.json` records say so; never resolve that address without a chain id.

## Governance risks that are accepted, not solved

- **Separation of duties is nominal today.** No contract calls `_setRoleAdmin`, so every
  role's admin is `DEFAULT_ADMIN_ROLE` by OpenZeppelin's default. In the configuration this
  document describes as the production goal (multisig holds admin, a `TimelockController`
  holds `UPGRADER_ROLE`), the multisig can simply `grantRole(UPGRADER_ROLE, itself)` and
  upgrade immediately, **bypassing the timelock**. ADR-0072's "upgrades are delayed and
  observable" is therefore unenforced by the contracts.

  Deliberately not fixed here. The fix is to make `UPGRADER_ROLE` self-administered, and
  doing that while a single EOA holds every role on every proxy would convert one lost key
  into permanently un-upgradeable proxies. It belongs to the timelock ceremony, as its first
  step, not before one exists.
- **A sole admin can brick governance.** `DEFAULT_ADMIN_ROLE` can `renounceRole` itself
  (inherited OpenZeppelin behaviour), and today one EOA,
  `0x1B19828f5CAC60e062A0b79C372F65d07D28B919`, holds all four roles on all six proxies.
  There is no second key anywhere. `script/HandoffRoles.s.sol` exists to split duties and has
  not been run.

## Threat model / trust assumptions

- **Verifier key (`GRANTER_ROLE`, OpenBao-held):** can grant/revoke pool access; compromise allows unauthorized
  swap access until rotated. Grants are expiry-bounded.
- **Chain-operator key (per issuer):** can update roots / revoke for its own DID only.
- **Off-chain proof-of-personhood + ML-DSA verification:** on-chain contracts do not verify ML-DSA; they anchor
  trust roots and revocation. The verifier server performs signature/credential checks off-chain.
- **RPC availability:** consumers reading the registries degrade to "unknown" when RPC is unreachable (handled
  off-chain).
- **Admin/timelock/multisig:** governs upgrades, pause, rescue, and role grants.

## Known defects retained for the pilot

- **`MusnadAccessHook`'s `tx.origin` gate is FIXED in source (ADR-0081), and the fix is not yet
  deployed.** The defect had two directions, both of which were pinned as tests that asserted the
  wrong behaviour on purpose; those tests are now flipped and assert the fix:
  - **False negative, fixed.** Under ERC-4337 and EIP-7702 flows `tx.origin` was the bundler or
    relayer, so a credentialed holder was denied. Nothing reads `tx.origin` any more.
  - **False positive, fixed.** `tx.origin` authorised the whole call tree, so any contract a granted
    holder called could swap for itself. Identity is now `sender`, the party that settles the
    deltas, so such a contract is rejected by name.

  Identity is the settling party, either directly (`gate.isAllowed(sender)`) or via an allowlisted
  compliant router that names its user in `hookData`. **The EIP-712 attestation design that a
  previous revision of this document recorded was rejected**, because `beforeSwap` cannot observe
  who receives a swap: a signed attestation in public calldata proves eligibility and authorisation
  but not that the attested party is the one whose funds move. ADR-0081 has the full reasoning.

  **What an auditor should still check.** The residual trust is the router allowlist: the protocol
  gives the hook no way to verify a router's claim about its caller, so an allowlisted router can
  admit anyone. It is `ROUTER_ADMIN_ROLE`-gated and removable while paused. Note that the router
  path is the NORMAL one rather than a fallback, because a router is the settling party for anyone
  not swapping through their own account, so that trust is on the hot path for retail rather than
  at the edge. **No compliant router exists yet**, so the pool is not usable by retail users until
  one is written; see ADR-0081.

  **How the model is verified.** `test/MusnadAccessHookIntegration.t.sol` runs real swaps against a
  real `PoolManager` through v4's own router. It exists because every other hook test supplies
  `sender` by hand and therefore assumes the premise the whole design rests on;
  `test_the_router_is_the_sender` grants only the router and the swap succeeds, which can only
  happen if `sender` is the settling party.

  **Deployment status.** The live pilot hook still runs the `tx.origin` build at its old address and
  also predates `rescueERC20`. The hook's address encodes its permission flags, so shipping this
  means re-mining a CREATE2 salt, deploying, allowlisting the router, and re-pointing the pool.

## Known / accepted design caveats

- Registries are append-only (no deletes); `RevocationRegistry.isRootRecent` scans at most `MAX_RECENT_SCAN`
  (100) epochs, older history via an off-chain indexer. The worst case is caller-reachable:
  `LightweightVerifier.isCredentialValid` forwards a caller-supplied window into it, so an on-chain
  consumer can drive it to ~100 iterations of two cold SLOADs.
- `CscaRegistry.anchorCscaBatch` loops over calldata with no cap. It is `REGISTRAR_ROLE`-gated and
  atomic, so an over-large batch reverts wholesale and grieves nobody, and duplicates are skipped so a
  batch is re-runnable. The full ICAO masterlist does not fit in one block: chunk it.
- `OnchainIdAccessGate.isAllowed` is fail-safe: a reverting registry returns `false`, never bricks `beforeSwap`.
- Stateless `LightweightVerifier` / `OnchainIdAccessGate` have no admin and no rescue by design.

## Invariants (see `test/Invariants.t.sol`)

- **ETH is never stranded.** A registry's balance equals exactly what was force-fed via `selfdestruct`
  minus what was rescued, so no unaccounted ingress exists and everything that lands is recoverable.
  This replaces an earlier `invariant_no_eth_accrues`, which asserted `balance == 0` while no handler
  ever attempted a delivery, and so could not fail. The handler now exercises the one ingress that
  works and the two that must not (a plain send, and a payable `upgradeToAndCall`).
- Registration is append-only (a registered issuer stays registered); the key epoch is monotonic (>= 1).

## How to run

```
forge build
forge test                 # unit + invariants (128 pass; 4 fork tests skip without RPC env; 132 total)
make storage-check         # storage-layout drift guard (readable diff)
make upgrade-check         # OpenZeppelin upgrades validator (authoritative)
make solc-check            # the resolved compiler set matches solc-pins.json
make bytecode-check        # creation bytecode matches bytecode-hashes.json
make vendored-check        # the four vendored trees are unmodified
make coverage-check        # src/ line coverage against the floor
make slither               # static analysis (pip install slither-analyzer)
make lint                  # solhint (npm i -g solhint)
make ci                    # everything above except slither/solhint
```

**Two bytecode hashes, and only one gates.** `bytecode-hashes.json` records a `codegen`
hash (creation bytecode with the trailing solc metadata CBOR removed) and a `withMetadata`
hash (the full creation bytecode). The gate is `codegen`; `withMetadata` differences are
reported and do not fail. The reason is not a convenience: the metadata CBOR holds the IPFS
hash of the metadata JSON, which covers source paths and compiler settings, so the full hash
is reproducible only when the build ENVIRONMENT matches as well. Gating on it asserted
something this repository cannot guarantee for a third party, and it failed on CI for all ten
contracts at once while passing locally. Gating on `codegen` asserts what the claim below
actually needs: the instructions a deployer broadcasts came from this source. The cost, stated
so nobody is surprised by it, is that a build made elsewhere verifies on a block explorer as a
*partial* match rather than a full one, and a comment-only edit no longer moves the golden.

`make solc-check` and `make bytecode-check` are what make this repository's central
claim checkable. `foundry.toml` pins no `solc`, because the Musnad core pins an exact
0.8.24 while the hook stack requires ^0.8.26 and the vendored Tokeny stack pins 0.8.17,
so Foundry selects per compilation unit. Without a record of what a build resolves to
and what it produces, a reader could compile this source and get different bytecode from
the deployed implementations with nothing anywhere saying so. `solc-pins.json` records
the compiler set; `bytecode-hashes.json` records a keccak of each deployable's creation
bytecode.

`make storage-check` and `make upgrade-check` answer different questions and both are gates.
The storage golden is the human-readable diff, but it only sees a contract's own declared
slots: it cannot see an ERC-7201 namespace or a base-class reordering. The upgrades validator
is what mechanically proves the premise `MusnadAdminUpgradeable` rests on, namely that the
admin base adds no sequential storage because every OpenZeppelin module it inherits is
namespaced. Gate 2 additionally checks storage compatibility against a committed
`reference-build-info/` snapshot of the previously deployed revision.

The Sepolia-fork continuity test runs only with `SEPOLIA_RPC_URL` + `IDENTITY_REGISTRY` + `CONTINUITY_DID` set.
CI runs exactly the above on every push and pull request: build, test, storage-check,
the compiler/bytecode/vendored reproducibility guards, upgrade-check, coverage gated on
`src/`, and slither (fails on Medium and above). Solhint is a gate on errors; its warnings
are reported but not gated, and clearing them is a separate mechanical sweep. The workflow is
`.github/workflows/ci-contracts.yml` in the development repository and
`.github/workflows/ci.yml` in the published `musnad-contracts` repository; the steps are the same.

Do not add `--ir-minimum` to the coverage command. It is the usual workaround for "stack too deep"
during coverage instrumentation, but here the IR pipeline is what fails, on the vendored T-REX proxy
(`Cannot swap Variable expr_8 with Slot RET[convert_contract_IProxy_to_address]`). Plain
`forge coverage` compiles and reports fine.
