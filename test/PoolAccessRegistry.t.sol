// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {Test} from "forge-std/Test.sol";

import {IAccessControl} from "@openzeppelin/contracts/access/IAccessControl.sol";
import {Pausable} from "@openzeppelin/contracts/utils/Pausable.sol";
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";

import {PoolAccessRegistry} from "../src/PoolAccessRegistry.sol";
import {MusnadAdmin} from "../src/base/MusnadAdmin.sol";
import {MockAUDD} from "../src/mocks/MockERC20Token.sol";

/// @dev PoolAccessRegistry on the ADR-0072 role model: GRANTER (verifier) grants,
///      DEFAULT_ADMIN manages roles / pause / rescue, grants pause but revocation
///      stays live (safety write), and misdirected ERC-20 is admin-rescuable.
contract PoolAccessRegistryTest is Test {
    PoolAccessRegistry internal reg;

    address internal admin = address(0xA11CE);
    address internal granter = address(0xB0B); // the verifier server key
    address internal stranger = address(0xDEAD);
    address internal user = address(0x1234);
    address internal dest = address(0xBEEF);

    bytes32 internal granterRole;
    bytes32 internal adminRole;

    function setUp() public {
        vm.warp(1_000_000); // non-zero base time so past expiries are expressible
        reg = new PoolAccessRegistry(admin, granter);
        // Cache role ids so `expectRevert` args don't make an external call that
        // would consume a pending prank.
        granterRole = reg.GRANTER_ROLE();
        adminRole = reg.DEFAULT_ADMIN_ROLE();
    }

    function test_grant_allows_until_expiry() public {
        uint64 expiry = uint64(block.timestamp + 1 hours);
        vm.prank(granter);
        reg.grant(user, expiry);

        assertTrue(reg.isAllowed(user));
        assertEq(reg.expiryOf(user), expiry);

        vm.warp(expiry);
        assertFalse(reg.isAllowed(user)); // strict greater-than
    }

    function test_unknown_address_is_denied() public view {
        assertFalse(reg.isAllowed(stranger));
    }

    function test_only_granter_can_grant() public {
        vm.prank(stranger);
        vm.expectRevert(
            abi.encodeWithSelector(IAccessControl.AccessControlUnauthorizedAccount.selector, stranger, granterRole)
        );
        reg.grant(user, uint64(block.timestamp + 1 hours));
    }

    function test_grant_in_past_reverts() public {
        vm.prank(granter);
        vm.expectRevert(PoolAccessRegistry.ExpiryInPast.selector);
        reg.grant(user, uint64(block.timestamp));
    }

    function test_granter_can_revoke() public {
        vm.startPrank(granter);
        reg.grant(user, uint64(block.timestamp + 1 hours));
        assertTrue(reg.isAllowed(user));
        reg.revoke(user);
        vm.stopPrank();
        assertFalse(reg.isAllowed(user));
    }

    function test_admin_can_emergency_revoke() public {
        vm.prank(granter);
        reg.grant(user, uint64(block.timestamp + 1 hours));
        vm.prank(admin);
        reg.revoke(user);
        assertFalse(reg.isAllowed(user));
    }

    function test_stranger_cannot_revoke() public {
        vm.prank(granter);
        reg.grant(user, uint64(block.timestamp + 1 hours));
        vm.prank(stranger);
        vm.expectRevert(PoolAccessRegistry.NotAuthorized.selector);
        reg.revoke(user);
    }

    function test_admin_rotates_granter_via_roles() public {
        address newGranter = address(0xCAFE);
        vm.startPrank(admin);
        reg.revokeRole(granterRole, granter);
        reg.grantRole(granterRole, newGranter);
        vm.stopPrank();

        // Old granter can no longer grant.
        vm.prank(granter);
        vm.expectRevert(
            abi.encodeWithSelector(IAccessControl.AccessControlUnauthorizedAccount.selector, granter, granterRole)
        );
        reg.grant(user, uint64(block.timestamp + 1 hours));

        // New granter can.
        vm.prank(newGranter);
        reg.grant(user, uint64(block.timestamp + 1 hours));
        assertTrue(reg.isAllowed(user));
    }

    function test_non_admin_cannot_rotate_granter() public {
        vm.prank(stranger);
        vm.expectRevert(
            abi.encodeWithSelector(IAccessControl.AccessControlUnauthorizedAccount.selector, stranger, adminRole)
        );
        reg.grantRole(granterRole, address(0xCAFE));
    }

    // ───────────── Pause semantics ─────────────

    function test_grant_blocked_when_paused_but_revoke_stays_live() public {
        vm.prank(granter);
        reg.grant(user, uint64(block.timestamp + 1 hours));

        vm.prank(admin);
        reg.pause();

        // grant is administrative: blocked while paused.
        vm.prank(granter);
        vm.expectRevert(Pausable.EnforcedPause.selector);
        reg.grant(address(0x5678), uint64(block.timestamp + 1 hours));

        // revoke is a safety write: still works while paused.
        vm.prank(granter);
        reg.revoke(user);
        assertFalse(reg.isAllowed(user));
    }

    // ───────────── Rescue ─────────────

    function test_rescueERC20_admin_only() public {
        MockAUDD token = new MockAUDD();
        token.mint(address(reg), 5_000);

        vm.prank(stranger);
        vm.expectRevert(
            abi.encodeWithSelector(IAccessControl.AccessControlUnauthorizedAccount.selector, stranger, adminRole)
        );
        reg.rescueERC20(IERC20(address(token)), dest, 5_000);

        vm.prank(admin);
        reg.rescueERC20(IERC20(address(token)), dest, 5_000);
        assertEq(token.balanceOf(dest), 5_000);
        assertEq(token.balanceOf(address(reg)), 0);
    }
}
