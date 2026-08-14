// SPDX-License-Identifier: MIT
// Bounded, not exact: this base is now shared between the 0.8.24 registry unit
// (PoolAccessRegistry) and the 0.8.26 hook unit (MusnadAccessHook, whose
// BaseHook dependency forces 0.8.26). An exact pin here would make one of those
// two units unsatisfiable. The upper bound is what stops the range floating, so
// each unit still resolves deterministically.
pragma solidity >=0.8.24 <0.8.27;

import {AccessControl} from "@openzeppelin/contracts/access/AccessControl.sol";
import {Pausable} from "@openzeppelin/contracts/utils/Pausable.sol";
import {ReentrancyGuard} from "@openzeppelin/contracts/utils/ReentrancyGuard.sol";
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {SafeERC20} from "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";

/// @title MusnadAdmin
/// @notice Non-upgradeable analog of [MusnadAdminUpgradeable] (ADR-0072) for the
///         pilot access contracts: a PAUSER role + emergency pause and an
///         admin-gated ERC-20 / ETH rescue. Same rescue rationale: these
///         contracts do not custody value; rescue only returns tokens / ETH
///         mistakenly sent to the contract address. DEFAULT_ADMIN-gated and
///         reentrancy-guarded.
abstract contract MusnadAdmin is AccessControl, Pausable, ReentrancyGuard {
    using SafeERC20 for IERC20;

    /// @notice Role permitted to pause and unpause. Held by a faster
    ///         incident-response key than DEFAULT_ADMIN, so a pause is not gated
    ///         behind whatever governance controls upgrades.
    bytes32 public constant PAUSER_ROLE = keccak256("PAUSER_ROLE");

    /// @notice Emitted when misdirected ERC-20 tokens are returned.
    /// @param token The ERC-20 contract, indexed.
    /// @param to Recipient of the rescue, indexed.
    /// @param amount Amount transferred.
    event TokenRescued(address indexed token, address indexed to, uint256 amount);

    /// @notice Emitted when misdirected ETH is returned.
    /// @param to Recipient of the rescue, indexed.
    /// @param amount Wei transferred.
    event EthRescued(address indexed to, uint256 amount);

    error ZeroAddress();
    error EthRescueFailed();

    /// @notice Pause administrative writes (break-glass). Safety writes on the
    ///         derived contract stay callable while paused.
    function pause() external onlyRole(PAUSER_ROLE) {
        _pause();
    }

    /// @notice Resume administrative writes.
    function unpause() external onlyRole(PAUSER_ROLE) {
        _unpause();
    }

    /// @notice Return ERC-20 `token` mistakenly sent to this contract to `to`.
    /// @dev DEFAULT_ADMIN_ROLE and `nonReentrant`. Not blocked by pause: recovering
    ///      misdirected funds is not an administrative write on registry state.
    /// @param token The ERC-20 to return.
    /// @param to Recipient. Chosen by the caller because the party owed misdirected
    ///        funds is unknowable at deploy time. Must be non-zero (`ZeroAddress`).
    /// @param amount Amount to transfer. Not checked against the balance; the
    ///        transfer reverts on its own if it exceeds it.
    function rescueERC20(IERC20 token, address to, uint256 amount)
        external
        onlyRole(DEFAULT_ADMIN_ROLE)
        nonReentrant
    {
        if (to == address(0)) revert ZeroAddress();
        token.safeTransfer(to, amount);
        emit TokenRescued(address(token), to, amount);
    }

    /// @notice Return ETH mistakenly sent to this contract to `to`.
    /// @dev DEFAULT_ADMIN_ROLE and `nonReentrant`. No function here is payable, so
    ///      ETH can only arrive by `selfdestruct` or as a block-reward recipient.
    /// @param to Recipient. Must be non-zero (`ZeroAddress`).
    /// @param amount Wei to send. Reverts `EthRescueFailed` if the recipient
    ///        rejects it or runs out of gas.
    function rescueETH(address to, uint256 amount)
        external
        onlyRole(DEFAULT_ADMIN_ROLE)
        nonReentrant
    {
        if (to == address(0)) revert ZeroAddress();
        // The destination is chosen by DEFAULT_ADMIN (role-gated + nonReentrant); this
        // is a rescue of misdirected ETH, not a user-controlled value flow. Reviewed.
        // slither-disable-next-line arbitrary-send-eth
        (bool ok, ) = payable(to).call{value: amount}("");
        if (!ok) revert EthRescueFailed();
        emit EthRescued(to, amount);
    }
}
