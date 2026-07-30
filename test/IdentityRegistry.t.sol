// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {Test} from "forge-std/Test.sol";
import {Vm} from "forge-std/Vm.sol";

import {IdentityRegistry} from "../src/IdentityRegistry.sol";
import {IIdentityRegistry} from "../src/interfaces/IIdentityRegistry.sol";
import {Helpers} from "./Helpers.sol";

contract IdentityRegistryTest is Test {
    IdentityRegistry internal reg;
    address internal owner = address(0xA11CE);
    address internal operator1 = address(0xB0B);
    address internal operator2 = address(0xCAFE);

    string internal constant ISSUER_A = "did:elabify:sepolia:issuer:musnad";
    string internal constant ISSUER_B = "did:elabify:adgm:issuer:bank-of-abu-dhabi";

    function setUp() public {
        // Ownership is set by initialize(owner) on the proxy, independent of the
        // deploy msg.sender (ADR-0041 UUPS pattern).
        reg = Helpers.deployIdentityRegistry(owner);
    }

    // ───────────── registerIssuer ─────────────

    function test_register_succeeds_and_emits() public {
        bytes memory dsa = Helpers.fakeMlDsaPubkey(1);
        bytes memory kem = Helpers.fakeMlKemPubkey(1);

        vm.expectEmit(true, false, false, true);
        emit IIdentityRegistry.IssuerRegistered(ISSUER_A, ISSUER_A, dsa, kem, operator1, 1);

        vm.prank(owner);
        reg.registerIssuer(ISSUER_A, dsa, kem, operator1);

        assertTrue(reg.isRegistered(ISSUER_A));
        assertTrue(reg.isActive(ISSUER_A));
        assertEq(reg.getCurrentEpoch(ISSUER_A), 1);
        assertEq(reg.getChainOperator(ISSUER_A), operator1);

        (bytes memory rDsa, bytes memory rKem) = reg.getIssuerPubkey(ISSUER_A);
        assertEq(rDsa, dsa);
        assertEq(rKem, kem);
    }

    function test_register_reverts_on_empty_did() public {
        vm.prank(owner);
        vm.expectRevert(IIdentityRegistry.EmptyDid.selector);
        reg.registerIssuer("", Helpers.fakeMlDsaPubkey(1), Helpers.fakeMlKemPubkey(1), operator1);
    }

    function test_register_reverts_on_wrong_dsa_length() public {
        bytes memory bad = new bytes(1951); // off by one
        vm.prank(owner);
        vm.expectRevert(abi.encodeWithSelector(IIdentityRegistry.InvalidPubkeyLength.selector, 1951, 1952));
        reg.registerIssuer(ISSUER_A, bad, Helpers.fakeMlKemPubkey(1), operator1);
    }

    function test_register_reverts_on_wrong_kem_length() public {
        bytes memory bad = new bytes(1185);
        vm.prank(owner);
        vm.expectRevert(abi.encodeWithSelector(IIdentityRegistry.InvalidPubkeyLength.selector, 1185, 1184));
        reg.registerIssuer(ISSUER_A, Helpers.fakeMlDsaPubkey(1), bad, operator1);
    }

    function test_register_reverts_on_zero_chain_operator() public {
        vm.prank(owner);
        vm.expectRevert(IIdentityRegistry.ZeroChainOperator.selector);
        reg.registerIssuer(ISSUER_A, Helpers.fakeMlDsaPubkey(1), Helpers.fakeMlKemPubkey(1), address(0));
    }

    function test_register_reverts_on_double_registration() public {
        vm.startPrank(owner);
        reg.registerIssuer(ISSUER_A, Helpers.fakeMlDsaPubkey(1), Helpers.fakeMlKemPubkey(1), operator1);
        vm.expectRevert(abi.encodeWithSelector(IIdentityRegistry.AlreadyRegistered.selector, ISSUER_A));
        reg.registerIssuer(ISSUER_A, Helpers.fakeMlDsaPubkey(2), Helpers.fakeMlKemPubkey(2), operator1);
        vm.stopPrank();
    }

    function test_register_reverts_when_called_by_non_owner() public {
        vm.prank(address(0xDEAD));
        vm.expectRevert(); // OZ: OwnableUnauthorizedAccount
        reg.registerIssuer(ISSUER_A, Helpers.fakeMlDsaPubkey(1), Helpers.fakeMlKemPubkey(1), operator1);
    }

    // ───────────── rotateIssuer ─────────────

    function test_rotate_increments_epoch_and_preserves_history() public {
        bytes memory dsa1 = Helpers.fakeMlDsaPubkey(1);
        bytes memory kem1 = Helpers.fakeMlKemPubkey(1);
        bytes memory dsa2 = Helpers.fakeMlDsaPubkey(2);
        bytes memory kem2 = Helpers.fakeMlKemPubkey(2);

        vm.startPrank(owner);
        reg.registerIssuer(ISSUER_A, dsa1, kem1, operator1);
        reg.rotateIssuer(ISSUER_A, dsa2, kem2);
        vm.stopPrank();

        assertEq(reg.getCurrentEpoch(ISSUER_A), 2);

        (bytes memory currDsa, bytes memory currKem) = reg.getIssuerPubkey(ISSUER_A);
        assertEq(currDsa, dsa2);
        assertEq(currKem, kem2);

        (bytes memory histDsa, bytes memory histKem) = reg.getHistoricalPubkey(ISSUER_A, 1);
        assertEq(histDsa, dsa1);
        assertEq(histKem, kem1);
    }

    function test_rotate_reverts_on_unregistered() public {
        vm.prank(owner);
        vm.expectRevert(abi.encodeWithSelector(IIdentityRegistry.NotRegistered.selector, ISSUER_A));
        reg.rotateIssuer(ISSUER_A, Helpers.fakeMlDsaPubkey(1), Helpers.fakeMlKemPubkey(1));
    }

    // ───────────── deactivateIssuer ─────────────

    function test_deactivate_keeps_registered_but_inactive() public {
        vm.startPrank(owner);
        reg.registerIssuer(ISSUER_A, Helpers.fakeMlDsaPubkey(1), Helpers.fakeMlKemPubkey(1), operator1);
        reg.deactivateIssuer(ISSUER_A);
        vm.stopPrank();

        assertTrue(reg.isRegistered(ISSUER_A));
        assertFalse(reg.isActive(ISSUER_A));
    }

    // ───────────── setChainOperator ─────────────

    function test_setChainOperator_updates_and_emits() public {
        vm.startPrank(owner);
        reg.registerIssuer(ISSUER_A, Helpers.fakeMlDsaPubkey(1), Helpers.fakeMlKemPubkey(1), operator1);

        vm.expectEmit(true, false, false, true);
        emit IIdentityRegistry.ChainOperatorSet(ISSUER_A, ISSUER_A, operator1, operator2);
        reg.setChainOperator(ISSUER_A, operator2);
        vm.stopPrank();

        assertEq(reg.getChainOperator(ISSUER_A), operator2);
    }

    function test_setChainOperator_reverts_on_zero() public {
        vm.startPrank(owner);
        reg.registerIssuer(ISSUER_A, Helpers.fakeMlDsaPubkey(1), Helpers.fakeMlKemPubkey(1), operator1);
        vm.expectRevert(IIdentityRegistry.ZeroChainOperator.selector);
        reg.setChainOperator(ISSUER_A, address(0));
        vm.stopPrank();
    }
}
