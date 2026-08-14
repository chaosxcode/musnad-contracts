// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {Test} from "forge-std/Test.sol";
import {UUPSUpgradeable} from "@openzeppelin/contracts/proxy/utils/UUPSUpgradeable.sol";

import {IdentityRegistry} from "../src/IdentityRegistry.sol";
import {MusnadAdminUpgradeable} from "../src/base/MusnadAdminUpgradeable.sol";
import {Helpers} from "./Helpers.sol";

/// @dev Force-feeds ETH to an address that has no `receive`. EIP-6780 kept
///      `selfdestruct`'s value transfer even though it no longer deletes code, so
///      this remains the one unstoppable ingress.
contract Bomb {
    constructor() payable {}

    function boom(address payable target) external {
        selfdestruct(target);
    }
}

/// @dev A rescue destination that refuses ETH, to reach `EthRescueFailed`.
contract RefusesEth {
    receive() external payable {
        revert("no thanks");
    }
}

/// @notice How ETH can and cannot reach a registry proxy, and that it is always
///         recoverable when it does.
///
/// @dev This suite exists because the ETH story was asserted rather than tested.
///      `invariant_no_eth_accrues` never attempted a single delivery, so it
///      asserted 0 == 0 across every run, and the in-source comment named only
///      `selfdestruct` and a coinbase payout as the ways in.
///
///      One candidate ingress was investigated and REFUTED, which is why it is
///      pinned here: `UUPSUpgradeable.upgradeToAndCall` is `payable`, and
///      `ERC1967Utils` only calls `_checkNonPayable()` when `data` is empty, so
///      value plus non-empty data looks like an open door. It is not one for
///      these contracts. The non-empty branch delegatecalls into the new
///      implementation, and not one function on any registry is `payable`, so
///      solc's own callvalue check reverts the whole upgrade. The door is shut by
///      the absence of a payable function, which is a property worth a test
///      rather than a comment, since adding one payable function anywhere on a
///      registry would open it.
contract EthAccrualTest is Test {
    IdentityRegistry internal reg;
    address internal admin = address(0xA11CE);

    string internal constant DID = "did:elabify:sepolia:issuer:musnad";

    function setUp() public {
        vm.startPrank(admin);
        reg = Helpers.deployIdentityRegistry(admin);
        reg.registerIssuer(DID, Helpers.fakeMlDsaPubkey(1), Helpers.fakeMlKemPubkey(1), address(0xB0B));
        vm.stopPrank();
    }

    // ───────────── The upgrade path is NOT an ingress ─────────────

    /// @dev Value plus non-empty data: rejected, because the delegatecalled
    ///      function is not payable. If this test ever starts failing, someone has
    ///      added a payable function to a registry and the proxy can now hold ETH
    ///      through an upgrade.
    function test_upgradeToAndCall_with_value_reverts_on_a_non_payable_target() public {
        IdentityRegistry newImpl = new IdentityRegistry();
        vm.deal(admin, 1 ether);

        vm.prank(admin);
        vm.expectRevert();
        UUPSUpgradeable(address(reg)).upgradeToAndCall{value: 1 ether}(
            address(newImpl),
            abi.encodeCall(IdentityRegistry.reactivateIssuer, (DID))
        );

        assertEq(address(reg).balance, 0);
    }

    /// @dev Value plus empty data: rejected explicitly by `_checkNonPayable`.
    function test_upgradeToAndCall_with_value_and_empty_data_reverts() public {
        IdentityRegistry newImpl = new IdentityRegistry();
        vm.deal(admin, 1 ether);

        vm.prank(admin);
        vm.expectRevert();
        UUPSUpgradeable(address(reg)).upgradeToAndCall{value: 1 ether}(address(newImpl), "");

        assertEq(address(reg).balance, 0);
    }

    function test_plain_eth_transfer_is_rejected() public {
        vm.deal(address(this), 1 ether);
        (bool ok, ) = address(reg).call{value: 1 ether}("");
        assertFalse(ok, "no receive/fallback, so a plain send must fail");
        assertEq(address(reg).balance, 0);
    }

    // ───────────── selfdestruct is the real ingress, and it is recoverable ─────────────

    function test_force_fed_eth_via_selfdestruct_is_rescuable() public {
        Bomb bomb = new Bomb{value: 3 ether}();
        bomb.boom(payable(address(reg)));
        assertEq(address(reg).balance, 3 ether, "force-fed past the missing receive");

        address payable sink = payable(address(0xBEEF));
        vm.prank(admin);
        reg.rescueETH(sink, 3 ether);

        assertEq(address(reg).balance, 0);
        assertEq(sink.balance, 3 ether);
    }

    function test_rescueETH_emits() public {
        Bomb bomb = new Bomb{value: 1 ether}();
        bomb.boom(payable(address(reg)));

        vm.expectEmit(true, false, true, true);
        emit MusnadAdminUpgradeable.EthRescued(address(0xBEEF), 1 ether);

        vm.prank(admin);
        reg.rescueETH(payable(address(0xBEEF)), 1 ether);
    }

    function test_rescueETH_requires_default_admin() public {
        Bomb bomb = new Bomb{value: 1 ether}();
        bomb.boom(payable(address(reg)));

        vm.prank(address(0xDEAD));
        vm.expectRevert();
        reg.rescueETH(payable(address(0xBEEF)), 1 ether);
    }

    /// @dev Previously untested: the failure branch of the ETH rescue.
    function test_rescueETH_reverts_when_the_destination_refuses() public {
        Bomb bomb = new Bomb{value: 1 ether}();
        bomb.boom(payable(address(reg)));

        RefusesEth sink = new RefusesEth();

        vm.prank(admin);
        vm.expectRevert(MusnadAdminUpgradeable.EthRescueFailed.selector);
        reg.rescueETH(payable(address(sink)), 1 ether);

        assertEq(address(reg).balance, 1 ether, "funds stay put when the rescue fails");
    }

    function test_rescueETH_rejects_a_zero_destination() public {
        Bomb bomb = new Bomb{value: 1 ether}();
        bomb.boom(payable(address(reg)));

        vm.prank(admin);
        vm.expectRevert(MusnadAdminUpgradeable.ZeroAddress.selector);
        reg.rescueETH(payable(address(0)), 1 ether);
    }
}
