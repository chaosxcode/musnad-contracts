// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {Test} from "forge-std/Test.sol";

import {IdentityRegistry} from "../src/IdentityRegistry.sol";
import {RevocationRegistry} from "../src/RevocationRegistry.sol";
import {LightweightVerifier} from "../src/LightweightVerifier.sol";
import {Helpers} from "./Helpers.sol";

/// @dev End-to-end across all three contracts - the kind of flow Phase 0 will
///      run on Sepolia: regulator deploys, issuer is registered, issuer
///      anchors a root, holder presents off-chain (verifier checks the chain),
///      issuer revokes, on-chain reads reflect the revocation.
contract IntegrationTest is Test {
    IdentityRegistry internal idReg;
    RevocationRegistry internal revReg;
    LightweightVerifier internal lwv;

    address internal regulator = address(0xCAFE);
    address internal issuerOperator = address(0xB0B);

    string internal constant ISSUER = "did:elabify:sepolia:issuer:musnad";
    bytes32 internal constant ROOT = bytes32(uint256(0x12345));
    bytes32 internal constant CID = bytes32(uint256(0xABCDE));

    function setUp() public {
        vm.startPrank(regulator);
        idReg = Helpers.deployIdentityRegistry(regulator);
        revReg = Helpers.deployRevocationRegistry(regulator, address(idReg));
        lwv = new LightweightVerifier(address(idReg), address(revReg));
        vm.stopPrank();
    }

    function test_phase0_end_to_end_happy_path() public {
        // 1. Regulator registers the Phase 0 issuer.
        vm.prank(regulator);
        idReg.registerIssuer(ISSUER, Helpers.fakeMlDsaPubkey(1), Helpers.fakeMlKemPubkey(1), issuerOperator);

        // 2. Issuer signs a credential off-chain (not on-chain) and anchors the
        //    Merkle root.
        vm.warp(1_000);
        vm.prank(issuerOperator);
        revReg.updateRoot(ISSUER, ROOT);

        // 3. Verifier (off-chain process) reads the chain via LightweightVerifier.
        vm.warp(1_500);
        assertTrue(lwv.isCredentialValid(ISSUER, CID, ROOT, 3600));
    }

    function test_phase0_end_to_end_revocation_flow() public {
        vm.prank(regulator);
        idReg.registerIssuer(ISSUER, Helpers.fakeMlDsaPubkey(1), Helpers.fakeMlKemPubkey(1), issuerOperator);

        vm.warp(1_000);
        vm.prank(issuerOperator);
        revReg.updateRoot(ISSUER, ROOT);

        vm.warp(1_500);
        assertTrue(lwv.isCredentialValid(ISSUER, CID, ROOT, 3600));

        vm.prank(issuerOperator);
        revReg.revoke(ISSUER, CID);

        // After revocation the same call returns false.
        assertFalse(lwv.isCredentialValid(ISSUER, CID, ROOT, 3600));
    }

    function test_phase0_rotated_key_keeps_old_credentials_resolvable() public {
        vm.prank(regulator);
        idReg.registerIssuer(ISSUER, Helpers.fakeMlDsaPubkey(1), Helpers.fakeMlKemPubkey(1), issuerOperator);

        vm.warp(1_000);
        vm.prank(issuerOperator);
        revReg.updateRoot(ISSUER, ROOT);

        // Rotate the issuer's keys (the off-chain verifier resolves which key
        // signed via the credential header's root + epoch lookup).
        vm.prank(regulator);
        idReg.rotateIssuer(ISSUER, Helpers.fakeMlDsaPubkey(2), Helpers.fakeMlKemPubkey(2));

        // Old credentials' roots are still anchored - chain reads keep working.
        vm.warp(1_500);
        assertTrue(lwv.isCredentialValid(ISSUER, CID, ROOT, 3600));

        // Historical pubkey is reachable for verifying old credentials.
        (bytes memory dsa1,) = idReg.getHistoricalPubkey(ISSUER, 1);
        assertEq(dsa1, Helpers.fakeMlDsaPubkey(1));
        (bytes memory dsa2,) = idReg.getHistoricalPubkey(ISSUER, 2);
        assertEq(dsa2, Helpers.fakeMlDsaPubkey(2));
    }
}
