// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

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

    bytes32 public constant PAUSER_ROLE = keccak256("PAUSER_ROLE");

    event TokenRescued(address indexed token, address indexed to, uint256 amount);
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
