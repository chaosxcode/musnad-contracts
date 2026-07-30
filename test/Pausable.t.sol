// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {Test} from "forge-std/Test.sol";

import {IAccessControl} from "@openzeppelin/contracts/access/IAccessControl.sol";
import {PausableUpgradeable} from "@openzeppelin/contracts-upgradeable/utils/PausableUpgradeable.sol";

import {IdentityRegistry} from "../src/IdentityRegistry.sol";
import {RevocationRegistry} from "../src/RevocationRegistry.sol";
import {CscaRegistry} from "../src/CscaRegistry.sol";
import {Helpers} from "./Helpers.sol";

/// @dev Proves the ADR-0072 pause semantics: pausing halts ADMINISTRATIVE writes
///      but (1) never touches views, so verification keeps working, and (2)
///      leaves SAFETY writes (credential revocation, issuer deactivation) live,
///      so a compromised credential/issuer can always be killed during an
///      incident and a pause can never strand verification.
contract PausableTest is Test {
    address internal admin = address(0xA11CE);
    address internal stranger = address(0xDEAD);
    address internal operator = address(0xB0B);

    string internal constant DID = "did:elabify:sepolia:issuer:musnad";
    string internal constant DID2 = "did:elabify:sepolia:issuer:other";
    bytes32 internal constant CID = bytes32(uint256(0xC1D));
    bytes32 internal constant ROOT = bytes32(uint256(0xB00B));

    IdentityRegistry internal idReg;
    RevocationRegistry internal revReg;
    CscaRegistry internal csca;

    function setUp() public {
        idReg = Helpers.deployIdentityRegistry(admin);
        revReg = Helpers.deployRevocationRegistry(admin, address(idReg));
        csca = Helpers.deployCscaRegistry(admin);
        vm.prank(admin);
        idReg.registerIssuer(DID, Helpers.fakeMlDsaPubkey(1), Helpers.fakeMlKemPubkey(1), operator);
    }

    function test_only_pauser_can_pause() public {
        bytes32 pauserRole = idReg.PAUSER_ROLE();
        vm.prank(stranger);
        vm.expectRevert(
            abi.encodeWithSelector(IAccessControl.AccessControlUnauthorizedAccount.selector, stranger, pauserRole)
        );
        idReg.pause();
    }

    function test_paused_blocks_registration_but_views_stay_live() public {
        vm.prank(admin);
        idReg.pause();

        vm.prank(admin);
        vm.expectRevert(PausableUpgradeable.EnforcedPause.selector);
        idReg.registerIssuer(DID2, Helpers.fakeMlDsaPubkey(2), Helpers.fakeMlKemPubkey(2), operator);

        // Views are unaffected: verification keeps working while paused.
        assertTrue(idReg.isRegistered(DID));
        assertTrue(idReg.isActive(DID));
        assertEq(idReg.getChainOperator(DID), operator);
    }

    function test_deactivateIssuer_is_a_safety_write_allowed_when_paused() public {
        vm.prank(admin);
        idReg.pause();

        // Safety write: killing a compromised issuer must work during a pause.
        vm.prank(admin);
        idReg.deactivateIssuer(DID);
        assertFalse(idReg.isActive(DID));
        assertTrue(idReg.isRegistered(DID));
    }

    function test_unpause_restores_registration() public {
        vm.prank(admin);
        idReg.pause();
        vm.prank(admin);
        idReg.unpause();

        vm.prank(admin);
        idReg.registerIssuer(DID2, Helpers.fakeMlDsaPubkey(2), Helpers.fakeMlKemPubkey(2), operator);
        assertTrue(idReg.isRegistered(DID2));
    }

    function test_revocation_updateRoot_paused_but_revoke_stays_live() public {
        vm.prank(admin);
        revReg.pause();

        // updateRoot is administrative: blocked while paused.
        vm.prank(operator);
        vm.expectRevert(PausableUpgradeable.EnforcedPause.selector);
        revReg.updateRoot(DID, ROOT);

        // revoke is a safety write: must work while paused.
        vm.prank(operator);
        revReg.revoke(DID, CID);
        assertTrue(revReg.isRevoked(DID, CID));
    }

    function test_csca_anchor_blocked_when_paused() public {
        vm.prank(admin);
        csca.pause();
        vm.prank(admin);
        vm.expectRevert(PausableUpgradeable.EnforcedPause.selector);
        csca.anchorCsca(bytes32(uint256(1)), 1, 2, "US", "src");
    }
}
