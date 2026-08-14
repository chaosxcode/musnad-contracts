// SPDX-License-Identifier: MIT
pragma solidity >=0.8.24 <0.8.27; // shared by the 0.8.24 registry and the ^0.8.26 hook

/// @title IPoolAccessGate
/// @notice Minimal read interface a Uniswap v4 `beforeSwap` hook queries to decide
///         whether `msg.sender` may swap in a credential-gated pool.
/// @dev    Specification: the UniswapV4 credential-gated pool ADR. Two implementations
///         sit behind this interface: `PoolAccessRegistry` (verifier-written, one SLOAD)
///         and, optionally, an ONCHAINID / ERC-3643 `OnchainIdAccessGate`. `isAllowed`
///         MUST be a cheap view: the hook calls it inside `beforeSwap`, so budget a single
///         storage read and never revert (return false instead).
interface IPoolAccessGate {
    /// @notice True iff `account` currently satisfies the pool's access policy
    ///         (a verified, non-sanctioned passport-backed holder who proved control
    ///         of this EVM address).
    /// @param account the swapper (`msg.sender` as seen by the hook).
    function isAllowed(address account) external view returns (bool);
}
