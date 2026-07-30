# Musnad contracts

The on-chain half of Musnad: the registries a Musnad credential is verified
against, published so anyone can read, build, test and audit them without asking
for access.

Every credential Maknoon holds is checked against these contracts by the wallet
itself, over a public RPC, with no issuer or verifier server in the loop. That
only means something if you can see what the wallet is checking. Hence this repo.

## What is here

| contract | role |
|---|---|
| `IdentityRegistry` | which issuer DIDs are registered + active, and their ML-DSA public keys |
| `RevocationRegistry` | per-issuer credential revocations and the current batch Merkle root |
| `CscaRegistry` | ICAO 9303 Country Signing CA trust anchors, for passport provenance |
| `LightweightVerifier` | stateless read helper over the two registries |
| `OnchainIdAccessGate` | reads an ERC-3643 identity registry to answer "may this address trade?" |
| `MusnadAccessHook` | Uniswap v4 hook gating a pool on that answer |
| `PoolAccessRegistry` | operator-curated list of credential-gated pools |

The registries are UUPS-upgradeable behind ERC-1967 proxies. Admin, pause and
rescue live in `src/base/MusnadAdminUpgradeable.sol`: roles are split
(`UPGRADER_ROLE`, `PAUSER_ROLE`, `REGISTRAR_ROLE`) rather than a single owner, and
`_authorizeUpgrade` is gated on `UPGRADER_ROLE`.

`deployments/` records the live addresses per chain, including retired ones and
why they were retired. `storage-layout/` holds the committed layout snapshots the
CI drift guard compares against, because a reordered slot in an upgradeable
contract is a fund-loss bug.

## Build + test

```
git submodule update --init --recursive
forge build
forge test -vv
make storage-check      # upgradeable-layout drift guard
```

CI runs all of the above plus `slither` (fails on High/Medium) and `solhint`
(informational) on every push and pull request. Nothing is published from here.

## Licensing: read this before vendoring

The Musnad contracts in `src/` are **MIT**. The repository is dual Apache-2.0 /
MIT.

Two vendored directories are **GPL-3.0** — `lib/onchain-id` and `lib/erc3643`
(Tokeny ONCHAINID / ERC-3643) — checked in as plain directories with their
OpenZeppelin import prefixes rewritten so OZ 4.8.3 coexists with OZ 5.x. No
contract logic was changed; `lib/VENDORED.md` records the upstream commits and
the exact modification.

Two files import them and are GPL-3.0 accordingly (their SPDX headers say so):
`script/DeployOnchainIdStack.s.sol` and `test/OnchainIdStackHarness.sol`. Both are
tooling. **No contract in `src/` imports GPL code** — `OnchainIdAccessGate` reads
the ERC-3643 registry through its own minimal interface — so the deployed Musnad
contracts are MIT. See `NOTICE` for the full dependency breakdown, including
Uniswap v4-core's BUSL-1.1 portions.

## Reporting a problem

Security issues: see `SECURITY.md`. Please do not open a public issue for a
vulnerability in a deployed contract.

## Provenance

This repository is generated one-way from an upstream repository, which is the source
of truth. Pull requests are read as reports rather than merged directly: a change
is applied upstream and flows back here on the next publish, so the two never
diverge. Commits are signed; the automated sync commits are signed by a bot key
and so render as unverified by design.
