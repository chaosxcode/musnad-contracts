// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26; // uniswap-hooks BaseHook requires ^0.8.26

import {BaseHook} from "@openzeppelin/uniswap-hooks/src/base/BaseHook.sol";
import {Hooks} from "@uniswap/v4-core/src/libraries/Hooks.sol";
import {IPoolManager} from "@uniswap/v4-core/src/interfaces/IPoolManager.sol";
import {PoolKey} from "@uniswap/v4-core/src/types/PoolKey.sol";
import {SwapParams} from "@uniswap/v4-core/src/types/PoolOperation.sol";
import {BeforeSwapDelta, BeforeSwapDeltaLibrary} from "@uniswap/v4-core/src/types/BeforeSwapDelta.sol";
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {SafeERC20} from "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";
import {IPoolAccessGate} from "./interfaces/IPoolAccessGate.sol";

/// @title MusnadAccessHook
/// @notice A Uniswap v4 `beforeSwap` hook that permits a swap only when the swapper is an
///         allowed address in an [IPoolAccessGate] (a verified, non-sanctioned passport-backed
///         holder who proved control of that EVM address). Any other swap reverts.
/// @dev    Specification: the UniswapV4 credential-gated pool ADR.
///
///         Identity source (important): in v4 the `sender` passed to `beforeSwap` is the
///         ROUTER that called `PoolManager.swap` (PoolSwapTest / Universal Router), not the end
///         user, and `hookData` is caller-controlled. Neither is a trustworthy identity. For the
///         retail pilot we therefore gate on `tx.origin`: the EOA that signed the swap is the
///         address the verifier granted. This is intentionally EOA-only. Caveats, documented in
///         the ADR: `tx.origin` gating does not support smart-contract / account-abstraction
///         wallets, and carries the usual `tx.origin` considerations. A production build would
///         instead route swaps through a compliant router that authenticates the user, or verify
///         a verifier-signed access attestation carried in `hookData`.
///
///         `onlyPoolManager` is enforced by `BaseHook`'s external `beforeSwap` wrapper (the Cork
///         Protocol lesson). The deployed address must carry the `BEFORE_SWAP_FLAG` bit, which
///         `BaseHook`'s constructor validates, so the hook is deployed at a CREATE2-mined salt.
contract MusnadAccessHook is BaseHook {
    using SafeERC20 for IERC20;

    /// @notice The access gate consulted on every swap.
    IPoolAccessGate public immutable gate;

    /// @notice The address permitted to rescue tokens mistakenly sent here. Set to
    ///         the deployer; a production deploy should run from the ops multisig
    ///         (ADR-0072). The hook never custodies pool funds, so this is a
    ///         belt-and-suspenders recovery for misdirected transfers only.
    address public immutable rescuer;

    /// @notice Thrown (reverting the swap) when the swapper is not an allowed address.
    error NotAllowed(address account);
    /// @notice Thrown when a non-rescuer calls `rescueERC20`.
    error NotRescuer();

    /// @notice Emitted when ERC-20 tokens are rescued off this hook.
    event TokenRescued(address indexed token, address indexed to, uint256 amount);

    constructor(IPoolManager _poolManager, IPoolAccessGate _gate) BaseHook(_poolManager) {
        gate = _gate;
        rescuer = msg.sender;
    }

    /// @notice Return ERC-20 `token` mistakenly sent to this hook to `to`. Rescuer only.
    /// @dev The hook holds no funds by design (beforeSwap-only, no custody), so this
    ///      exists solely to recover misdirected transfers. It is NOT wired into the
    ///      already-deployed pilot hook (whose address is CREATE2 salt-mined); it ships
    ///      in source for the next hook deploy (ADR-0072).
    function rescueERC20(IERC20 token, address to, uint256 amount) external {
        if (msg.sender != rescuer) revert NotRescuer();
        token.safeTransfer(to, amount);
        emit TokenRescued(address(token), to, amount);
    }

    /// @inheritdoc BaseHook
    function getHookPermissions() public pure override returns (Hooks.Permissions memory) {
        return Hooks.Permissions({
            beforeInitialize: false,
            afterInitialize: false,
            beforeAddLiquidity: false,
            afterAddLiquidity: false,
            beforeRemoveLiquidity: false,
            afterRemoveLiquidity: false,
            beforeSwap: true,
            afterSwap: false,
            beforeDonate: false,
            afterDonate: false,
            beforeSwapReturnDelta: false,
            afterSwapReturnDelta: false,
            afterAddLiquidityReturnDelta: false,
            afterRemoveLiquidityReturnDelta: false
        });
    }

    /// @dev Reverts the swap unless the signing EOA is currently allowed. Returns a zero
    ///      BeforeSwapDelta + zero fee override (this hook only gates; it does not alter pricing).
    function _beforeSwap(address, PoolKey calldata, SwapParams calldata, bytes calldata)
        internal
        view
        override
        returns (bytes4, BeforeSwapDelta, uint24)
    {
        // tx.origin gating is the DOCUMENTED pilot design (EOA-only); see the contract
        // NatSpec + AUDIT.md accepted caveats. Reviewed and intentional.
        // slither-disable-next-line tx-origin
        if (!gate.isAllowed(tx.origin)) revert NotAllowed(tx.origin);
        return (BaseHook.beforeSwap.selector, BeforeSwapDeltaLibrary.ZERO_DELTA, 0);
    }
}
