// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {Test} from "forge-std/Test.sol";

import {IAccessControl} from "@openzeppelin/contracts/access/IAccessControl.sol";
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";

import {IdentityRegistry} from "../src/IdentityRegistry.sol";
import {RevocationRegistry} from "../src/RevocationRegistry.sol";
import {CscaRegistry} from "../src/CscaRegistry.sol";
import {MusnadAdminUpgradeable} from "../src/base/MusnadAdminUpgradeable.sol";
import {MusnadAdmin} from "../src/base/MusnadAdmin.sol";
import {PoolAccessRegistry} from "../src/PoolAccessRegistry.sol";
import {MockAUDD} from "../src/mocks/MockERC20Token.sol";
import {Helpers} from "./Helpers.sol";

/// @dev Proves the ADR-0072 rescue safety valve on every upgradeable registry:
///      ERC-20 / ETH mistakenly sent to a registry address is recoverable ONLY
///      by DEFAULT_ADMIN. This is the exact fund-trap class that motivated the
///      hardening (native stablecoin sent to a contract with no rescue path).
contract RescueTest is Test {
    address internal admin = address(0xA11CE);
    address internal stranger = address(0xDEAD);
    address internal dest = address(0xBEEF);

    IdentityRegistry internal idReg;
    RevocationRegistry internal revReg;
    CscaRegistry internal csca;
    MockAUDD internal token;

    function setUp() public {
        idReg = Helpers.deployIdentityRegistry(admin);
        revReg = Helpers.deployRevocationRegistry(admin, address(idReg));
        csca = Helpers.deployCscaRegistry(admin);
        token = new MockAUDD();
    }

    // ───────────── ERC-20 rescue ─────────────

    function test_rescueERC20_returns_tokens_to_admin_chosen_dest() public {
        // Simulate the incident: tokens land at the registry's own address.
        token.mint(address(idReg), 14_461_320_000); // 14,461.32 AUDD (6 dp)
        assertEq(token.balanceOf(address(idReg)), 14_461_320_000);

        vm.expectEmit(true, true, false, true, address(idReg));
        emit MusnadAdminUpgradeable.TokenRescued(address(token), dest, 14_461_320_000);

        vm.prank(admin);
        idReg.rescueERC20(IERC20(address(token)), dest, 14_461_320_000);

        assertEq(token.balanceOf(address(idReg)), 0);
        assertEq(token.balanceOf(dest), 14_461_320_000);
    }

    function test_rescueERC20_reverts_for_non_admin() public {
        token.mint(address(idReg), 1_000);
        bytes32 adminRole = idReg.DEFAULT_ADMIN_ROLE();
        vm.prank(stranger);
        vm.expectRevert(
            abi.encodeWithSelector(IAccessControl.AccessControlUnauthorizedAccount.selector, stranger, adminRole)
        );
        idReg.rescueERC20(IERC20(address(token)), dest, 1_000);
        // Funds untouched.
        assertEq(token.balanceOf(address(idReg)), 1_000);
    }

    function test_rescueERC20_reverts_on_zero_dest() public {
        token.mint(address(idReg), 1_000);
        vm.prank(admin);
        vm.expectRevert(MusnadAdminUpgradeable.ZeroAddress.selector);
        idReg.rescueERC20(IERC20(address(token)), address(0), 1_000);
    }

    function test_rescue_works_on_revocation_and_csca_registries() public {
        token.mint(address(revReg), 500);
        token.mint(address(csca), 700);

        vm.prank(admin);
        revReg.rescueERC20(IERC20(address(token)), dest, 500);
        vm.prank(admin);
        csca.rescueERC20(IERC20(address(token)), dest, 700);

        assertEq(token.balanceOf(dest), 1_200);
        assertEq(token.balanceOf(address(revReg)), 0);
        assertEq(token.balanceOf(address(csca)), 0);
    }

    // ───────────── ETH rescue ─────────────

    function test_rescueETH_returns_eth_to_dest() public {
        // Registries have no receive()/payable path; force a balance the way a
        // selfdestruct/coinbase would, then prove admin can sweep it out.
        vm.deal(address(idReg), 1 ether);
        uint256 before = dest.balance;

        vm.expectEmit(true, false, false, true, address(idReg));
        emit MusnadAdminUpgradeable.EthRescued(dest, 1 ether);

        vm.prank(admin);
        idReg.rescueETH(dest, 1 ether);

        assertEq(address(idReg).balance, 0);
        assertEq(dest.balance, before + 1 ether);
    }

    function test_rescueETH_reverts_for_non_admin() public {
        vm.deal(address(idReg), 1 ether);
        bytes32 adminRole = idReg.DEFAULT_ADMIN_ROLE();
        vm.prank(stranger);
        vm.expectRevert(
            abi.encodeWithSelector(IAccessControl.AccessControlUnauthorizedAccount.selector, stranger, adminRole)
        );
        idReg.rescueETH(dest, 1 ether);
        assertEq(address(idReg).balance, 1 ether);
    }

    // ───────────── The NON-upgradeable base ─────────────
    //
    // `MusnadAdmin` carries a second, near-identical copy of this safety valve for
    // `PoolAccessRegistry`. Only the upgradeable copy above was tested: the
    // non-upgradeable one sat at 46% line and 0% branch coverage, so the rescue
    // that exists precisely to recover a fund-trap had never been shown to work on
    // the contract a verifier key writes to. Same guarantees, same tests.

    function _poolRegistry() internal returns (PoolAccessRegistry reg) {
        reg = new PoolAccessRegistry(admin, admin);
    }

    function test_pool_registry_rescueERC20_returns_tokens() public {
        PoolAccessRegistry reg = _poolRegistry();
        token.mint(address(reg), 5_000);

        vm.prank(admin);
        reg.rescueERC20(IERC20(address(token)), dest, 5_000);

        assertEq(token.balanceOf(address(reg)), 0);
        assertEq(token.balanceOf(dest), 5_000);
    }

    function test_pool_registry_rescueERC20_reverts_for_non_admin() public {
        PoolAccessRegistry reg = _poolRegistry();
        token.mint(address(reg), 1_000);

        vm.prank(stranger);
        vm.expectRevert();
        reg.rescueERC20(IERC20(address(token)), dest, 1_000);
    }

    function test_pool_registry_rescueERC20_reverts_on_zero_dest() public {
        PoolAccessRegistry reg = _poolRegistry();
        token.mint(address(reg), 1_000);

        vm.prank(admin);
        vm.expectRevert(MusnadAdmin.ZeroAddress.selector);
        reg.rescueERC20(IERC20(address(token)), address(0), 1_000);
    }

    function test_pool_registry_rescueETH_returns_eth() public {
        PoolAccessRegistry reg = _poolRegistry();
        vm.deal(address(reg), 2 ether);
        uint256 before = dest.balance;

        vm.prank(admin);
        reg.rescueETH(dest, 2 ether);

        assertEq(address(reg).balance, 0);
        assertEq(dest.balance, before + 2 ether);
    }

    function test_pool_registry_rescueETH_reverts_on_zero_dest() public {
        PoolAccessRegistry reg = _poolRegistry();
        vm.deal(address(reg), 1 ether);

        vm.prank(admin);
        vm.expectRevert(MusnadAdmin.ZeroAddress.selector);
        reg.rescueETH(address(0), 1 ether);
    }

    function test_pool_registry_rescueETH_reverts_when_destination_refuses() public {
        PoolAccessRegistry reg = _poolRegistry();
        vm.deal(address(reg), 1 ether);
        RefusingSink sink = new RefusingSink();

        vm.prank(admin);
        vm.expectRevert(MusnadAdmin.EthRescueFailed.selector);
        reg.rescueETH(address(sink), 1 ether);

        assertEq(address(reg).balance, 1 ether, "funds stay put when the rescue fails");
    }

    function test_pool_registry_pause_and_unpause() public {
        PoolAccessRegistry reg = _poolRegistry();

        vm.prank(admin);
        reg.pause();
        assertTrue(reg.paused());

        vm.prank(admin);
        reg.unpause();
        assertFalse(reg.paused());
    }
}

/// @dev Refuses ETH, so the non-upgradeable rescue's failure branch is reachable.
contract RefusingSink {
    receive() external payable {
        revert("no");
    }
}
