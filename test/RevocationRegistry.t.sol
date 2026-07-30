// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {Test} from "forge-std/Test.sol";

import {IdentityRegistry} from "../src/IdentityRegistry.sol";
import {RevocationRegistry} from "../src/RevocationRegistry.sol";
import {IRevocationRegistry} from "../src/interfaces/IRevocationRegistry.sol";
import {Helpers} from "./Helpers.sol";

contract RevocationRegistryTest is Test {
    IdentityRegistry internal idReg;
    RevocationRegistry internal revReg;

    address internal owner = address(0xA11CE);
    address internal operator = address(0xB0B);
    address internal stranger = address(0xDEAD);

    string internal constant ISSUER = "did:elabify:sepolia:issuer:musnad";
    bytes32 internal constant ROOT_1 = bytes32(uint256(0x1111));
    bytes32 internal constant ROOT_2 = bytes32(uint256(0x2222));
    bytes32 internal constant ROOT_3 = bytes32(uint256(0x3333));
    bytes32 internal constant CID_1 = bytes32(uint256(0xAAAA));
    bytes32 internal constant CID_2 = bytes32(uint256(0xBBBB));

    function setUp() public {
        vm.startPrank(owner);
        idReg = Helpers.deployIdentityRegistry(owner);
        revReg = Helpers.deployRevocationRegistry(owner, address(idReg));
        idReg.registerIssuer(ISSUER, Helpers.fakeMlDsaPubkey(1), Helpers.fakeMlKemPubkey(1), operator);
        vm.stopPrank();
    }

    // ───────────── updateRoot ─────────────

    function test_updateRoot_increments_epoch_and_emits() public {
        vm.warp(1_700_000_000);

        vm.expectEmit(true, false, true, true);
        emit IRevocationRegistry.RootUpdated(ISSUER, ISSUER, ROOT_1, 1, 1_700_000_000);

        vm.prank(operator);
        revReg.updateRoot(ISSUER, ROOT_1);

        assertEq(revReg.epochCount(ISSUER), 1);
        assertEq(revReg.currentRoot(ISSUER), ROOT_1);
        assertTrue(revReg.isRootCurrent(ISSUER, ROOT_1));
    }

    function test_updateRoot_reverts_when_caller_is_not_chain_operator() public {
        vm.prank(stranger);
        vm.expectRevert(abi.encodeWithSelector(IRevocationRegistry.NotIssuer.selector, stranger, operator));
        revReg.updateRoot(ISSUER, ROOT_1);
    }

    function test_updateRoot_reverts_for_unknown_did() public {
        vm.prank(operator);
        vm.expectRevert(abi.encodeWithSelector(IRevocationRegistry.UnknownIssuer.selector, "did:elabify:none"));
        revReg.updateRoot("did:elabify:none", ROOT_1);
    }

    function test_updateRoot_history_is_append_only() public {
        vm.warp(1_700_000_000);
        vm.startPrank(operator);
        revReg.updateRoot(ISSUER, ROOT_1);
        vm.warp(1_700_000_500);
        revReg.updateRoot(ISSUER, ROOT_2);
        vm.stopPrank();

        assertEq(revReg.epochCount(ISSUER), 2);
        assertEq(revReg.currentRoot(ISSUER), ROOT_2);
        (bytes32 r1, uint64 t1) = revReg.rootAt(ISSUER, 1);
        (bytes32 r2, uint64 t2) = revReg.rootAt(ISSUER, 2);
        assertEq(r1, ROOT_1);
        assertEq(r2, ROOT_2);
        assertEq(t1, 1_700_000_000);
        assertEq(t2, 1_700_000_500);
    }

    // ───────────── revoke ─────────────

    function test_revoke_marks_credential_revoked_and_emits() public {
        vm.warp(1_700_000_000);
        vm.expectEmit(true, false, true, true);
        emit IRevocationRegistry.Revoked(ISSUER, ISSUER, CID_1, operator, 1_700_000_000);

        vm.prank(operator);
        revReg.revoke(ISSUER, CID_1);

        assertTrue(revReg.isRevoked(ISSUER, CID_1));
        assertFalse(revReg.isRevoked(ISSUER, CID_2));
    }

    function test_revoke_reverts_on_double_revoke() public {
        vm.startPrank(operator);
        revReg.revoke(ISSUER, CID_1);
        vm.expectRevert(abi.encodeWithSelector(IRevocationRegistry.AlreadyRevoked.selector, CID_1));
        revReg.revoke(ISSUER, CID_1);
        vm.stopPrank();
    }

    function test_revoke_reverts_when_caller_is_not_chain_operator() public {
        vm.prank(stranger);
        vm.expectRevert(abi.encodeWithSelector(IRevocationRegistry.NotIssuer.selector, stranger, operator));
        revReg.revoke(ISSUER, CID_1);
    }

    // ───────────── isRootRecent ─────────────

    function test_isRootRecent_returns_false_for_no_history() public view {
        assertFalse(revReg.isRootRecent(ISSUER, ROOT_1, 3600));
    }

    function test_isRootRecent_returns_true_inside_window() public {
        vm.warp(1_000);
        vm.prank(operator);
        revReg.updateRoot(ISSUER, ROOT_1);
        vm.warp(1_500);
        assertTrue(revReg.isRootRecent(ISSUER, ROOT_1, 3600));
    }

    function test_isRootRecent_returns_false_outside_window() public {
        vm.warp(1_000);
        vm.prank(operator);
        revReg.updateRoot(ISSUER, ROOT_1);
        vm.warp(10_000);
        assertFalse(revReg.isRootRecent(ISSUER, ROOT_1, 3600));
    }

    function test_isRootRecent_finds_older_epoch_within_window() public {
        vm.warp(1_000);
        vm.startPrank(operator);
        revReg.updateRoot(ISSUER, ROOT_1);
        vm.warp(1_100);
        revReg.updateRoot(ISSUER, ROOT_2);
        vm.warp(1_200);
        revReg.updateRoot(ISSUER, ROOT_3);
        vm.stopPrank();
        vm.warp(1_250);

        // ROOT_1 is current at epoch 1, anchored at t=1000; 1250-1000=250 ≤ 3600.
        assertTrue(revReg.isRootRecent(ISSUER, ROOT_1, 3600));
        // ROOT_2 anchored at 1100; well within window.
        assertTrue(revReg.isRootRecent(ISSUER, ROOT_2, 3600));
        // ROOT_3 (current) anchored at 1200; within window.
        assertTrue(revReg.isRootRecent(ISSUER, ROOT_3, 3600));
        // Random unknown root.
        assertFalse(revReg.isRootRecent(ISSUER, bytes32(uint256(0xDEAD)), 3600));
    }
}
