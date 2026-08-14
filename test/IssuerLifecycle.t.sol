// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {Test} from "forge-std/Test.sol";

import {IdentityRegistry} from "../src/IdentityRegistry.sol";
import {RevocationRegistry} from "../src/RevocationRegistry.sol";
import {LightweightVerifier} from "../src/LightweightVerifier.sol";
import {IIdentityRegistry} from "../src/interfaces/IIdentityRegistry.sol";
import {IRevocationRegistry} from "../src/interfaces/IRevocationRegistry.sol";
import {Helpers} from "./Helpers.sol";

/// @dev Issuer deactivation lifecycle.
///
///      Two defects motivated this suite, both found reviewing ADR-0072's role
///      model rather than by any failing test:
///
///      1. Deactivation was IRREVERSIBLE. `rec.active` was only ever set true
///         inside `registerIssuer`, which is itself gated by `AlreadyRegistered`,
///         so there was no path back. One mistaken REGISTRAR call permanently
///         invalidated every credential that issuer had ever issued: `isActive`
///         answers false forever, `LightweightVerifier.isCredentialValid` returns
///         false for all of them, and both mobile apps report every holder's
///         credential invalid. Recovery needed a UUPS upgrade and a live ceremony.
///         `deactivateIssuer` is deliberately callable while paused, so the
///         break-glass pause could not even stop a fat-finger.
///
///      2. A deactivated issuer could STILL WRITE ROOTS. `onlyIssuer` checked only
///         the chain-operator address and never `isActive`, and deactivation never
///         cleared the operator. So after the documented incident response
///         ("deactivate the compromised issuer") the compromised key kept
///         advancing the Merkle root, and the two registries disagreed about the
///         same incident.
contract IssuerLifecycleTest is Test {
    IdentityRegistry internal idReg;
    RevocationRegistry internal revReg;
    LightweightVerifier internal verifier;

    address internal owner = address(0xA11CE);
    address internal operator = address(0xB0B);
    address internal stranger = address(0xDEAD);

    string internal constant ISSUER = "did:elabify:sepolia:issuer:musnad";
    bytes32 internal constant ROOT_1 = bytes32(uint256(0x1111));
    bytes32 internal constant ROOT_2 = bytes32(uint256(0x2222));
    bytes32 internal constant CID_1 = bytes32(uint256(0xAAAA));

    function setUp() public {
        vm.startPrank(owner);
        idReg = Helpers.deployIdentityRegistry(owner);
        revReg = Helpers.deployRevocationRegistry(owner, address(idReg));
        idReg.registerIssuer(ISSUER, Helpers.fakeMlDsaPubkey(1), Helpers.fakeMlKemPubkey(1), operator);
        vm.stopPrank();
        verifier = new LightweightVerifier(address(idReg), address(revReg));
    }

    // ───────────── Defect 1: deactivation must be reversible ─────────────

    function test_reactivateIssuer_restores_active() public {
        vm.startPrank(owner);
        idReg.deactivateIssuer(ISSUER);
        assertFalse(idReg.isActive(ISSUER), "precondition: deactivated");

        idReg.reactivateIssuer(ISSUER);
        vm.stopPrank();

        assertTrue(idReg.isActive(ISSUER));
        assertTrue(idReg.isRegistered(ISSUER), "registration is untouched");
    }

    function test_reactivateIssuer_emits() public {
        vm.prank(owner);
        idReg.deactivateIssuer(ISSUER);

        vm.expectEmit(true, false, true, true);
        emit IIdentityRegistry.IssuerReactivated(ISSUER, ISSUER, 1);

        vm.prank(owner);
        idReg.reactivateIssuer(ISSUER);
    }

    function test_reactivateIssuer_requires_registrar_role() public {
        vm.prank(owner);
        idReg.deactivateIssuer(ISSUER);

        vm.prank(stranger);
        vm.expectRevert();
        idReg.reactivateIssuer(ISSUER);
    }

    function test_reactivateIssuer_reverts_on_unregistered() public {
        vm.prank(owner);
        vm.expectRevert(abi.encodeWithSelector(IIdentityRegistry.NotRegistered.selector, "did:elabify:nope"));
        idReg.reactivateIssuer("did:elabify:nope");
    }

    /// @dev The asymmetry is deliberate and worth pinning: `deactivateIssuer` is a
    ///      safety write and stays callable while paused so a compromised issuer
    ///      can always be killed. Reactivation is an administrative write and must
    ///      not be possible while the contract is paused.
    function test_reactivateIssuer_is_blocked_while_paused() public {
        vm.startPrank(owner);
        idReg.deactivateIssuer(ISSUER);
        idReg.pause();

        vm.expectRevert();
        idReg.reactivateIssuer(ISSUER);
        vm.stopPrank();
    }

    function test_deactivate_stays_callable_while_paused() public {
        vm.startPrank(owner);
        idReg.pause();
        idReg.deactivateIssuer(ISSUER);
        vm.stopPrank();

        assertFalse(idReg.isActive(ISSUER));
    }

    function test_round_trip_preserves_epoch_and_keys() public {
        (bytes memory dsaBefore, bytes memory kemBefore) = idReg.getIssuerPubkey(ISSUER);
        uint256 epochBefore = idReg.getCurrentEpoch(ISSUER);
        address opBefore = idReg.getChainOperator(ISSUER);

        vm.startPrank(owner);
        idReg.deactivateIssuer(ISSUER);
        idReg.reactivateIssuer(ISSUER);
        vm.stopPrank();

        (bytes memory dsaAfter, bytes memory kemAfter) = idReg.getIssuerPubkey(ISSUER);
        assertEq(dsaAfter, dsaBefore);
        assertEq(kemAfter, kemBefore);
        assertEq(idReg.getCurrentEpoch(ISSUER), epochBefore);
        assertEq(idReg.getChainOperator(ISSUER), opBefore);
    }

    /// @dev The end-to-end point of defect 1: a credential that a mistaken
    ///      deactivation invalidated comes back, through the same path the mobile
    ///      apps use.
    function test_credential_validity_recovers_after_reactivation() public {
        vm.warp(1_700_000_000);
        vm.prank(operator);
        revReg.updateRoot(ISSUER, ROOT_1);

        assertTrue(verifier.isCredentialValid(ISSUER, CID_1, ROOT_1, 1 days), "valid before");

        vm.prank(owner);
        idReg.deactivateIssuer(ISSUER);
        assertFalse(verifier.isCredentialValid(ISSUER, CID_1, ROOT_1, 1 days), "dead while deactivated");

        vm.prank(owner);
        idReg.reactivateIssuer(ISSUER);
        assertTrue(verifier.isCredentialValid(ISSUER, CID_1, ROOT_1, 1 days), "recovered");
    }

    // ───────────── Defect 2: a dead issuer must not advance roots ─────────────

    function test_deactivated_issuer_cannot_update_root() public {
        vm.prank(owner);
        idReg.deactivateIssuer(ISSUER);

        vm.prank(operator);
        vm.expectRevert(abi.encodeWithSelector(IRevocationRegistry.IssuerInactive.selector, ISSUER));
        revReg.updateRoot(ISSUER, ROOT_1);
    }

    /// @dev The carve-out, and the reason `revoke` keeps plain `onlyIssuer`:
    ///      killing an already-issued credential must survive the issuer being
    ///      deactivated, exactly as it survives the contract being paused.
    function test_deactivated_issuer_can_still_revoke() public {
        vm.prank(owner);
        idReg.deactivateIssuer(ISSUER);

        vm.prank(operator);
        revReg.revoke(ISSUER, CID_1);

        assertTrue(revReg.isRevoked(ISSUER, CID_1));
    }

    function test_reactivated_issuer_can_update_root_again() public {
        vm.warp(1_700_000_000);
        vm.startPrank(owner);
        idReg.deactivateIssuer(ISSUER);
        idReg.reactivateIssuer(ISSUER);
        vm.stopPrank();

        vm.prank(operator);
        revReg.updateRoot(ISSUER, ROOT_2);

        assertEq(revReg.currentRoot(ISSUER), ROOT_2);
    }

    function test_active_issuer_root_update_is_unaffected() public {
        vm.warp(1_700_000_000);
        vm.prank(operator);
        revReg.updateRoot(ISSUER, ROOT_1);
        assertEq(revReg.currentRoot(ISSUER), ROOT_1);
    }

    /// @dev A non-operator is rejected by `onlyIssuer` before the active check is
    ///      ever reached, so the new modifier does not change who may call.
    function testFuzz_updateRoot_still_rejects_every_non_operator(address caller) public {
        vm.assume(caller != operator);
        vm.prank(caller);
        vm.expectRevert();
        revReg.updateRoot(ISSUER, ROOT_1);
    }
}
