# Vendored dependencies (ONCHAINID / ERC-3643 stack)

The credential-gated UniswapV4 pool gates on **Tokeny ONCHAINID + ERC-3643**. Those contracts are
pinned to Solidity `0.8.17` and OpenZeppelin `4.8.3`, which cannot share a compilation unit with the
Musnad core (OZ 5.x) unless remappings are scoped per dependency. Foundry 1.7.1 does not apply
contextual remappings to files under `lib/`, so these four dependencies are **vendored** (checked in
as plain directories, not git submodules) rather than referenced as submodules:

| Directory | Source | Commit | License |
|-----------|--------|--------|---------|
| `lib/onchain-id` | github.com/onchain-id/solidity | `2db08420b82f355ca2d73fca2feed25f12e78c14` | GPL-3.0 |
| `lib/erc3643` | github.com/ERC-3643/ERC-3643 | `dab1660fe594e17e83d691137ba67272534732ac` | GPL-3.0 |
| `lib/oz-v4` | github.com/OpenZeppelin/openzeppelin-contracts | `v4.8.3` (`0a25c1940ca220686588c4af3ec526f725fe2582`) | MIT |
| `lib/oz-v4-upgradeable` | github.com/OpenZeppelin/openzeppelin-contracts-upgradeable | `v4.8.3` (`58fa0f81c4036f1a3b616fdffad2fd27e5d5ce21`) | MIT |

## The one modification (onchain-id + erc3643)

Every OpenZeppelin import in the Tokeny contracts was rewritten from the shared `@openzeppelin/...`
alias to a dedicated one, so OZ 4.8.3 (for these) coexists with OZ 5.x (Musnad core + uniswap-hooks)
without a contextual remapping:

- `@openzeppelin/contracts/`             ->  `@oz4/`     (remapped to `lib/oz-v4/contracts/`)
- `@openzeppelin/contracts-upgradeable/` ->  `@ozup4/`   (remapped to `lib/oz-v4-upgradeable/contracts/`)

No contract logic was changed; only import path prefixes. `lib/oz-v4` and `lib/oz-v4-upgradeable`
are pristine v4.8.3. See `remappings.txt` for the aliases and `test/OnchainIdStackHarness.sol` for
how the stack is stood up.

## Re-vendoring / updating

To bump a dependency: re-clone the target commit, re-apply the OZ-alias rewrite to onchain-id +
erc3643 (`@openzeppelin/contracts-upgradeable/`->`@ozup4/`, then `@openzeppelin/contracts/`->`@oz4/`),
and remove the nested `.git`. If Foundry is upgraded to a version that scopes contextual remappings
to `lib/` files, these can revert to pristine submodules with per-context remappings instead.
