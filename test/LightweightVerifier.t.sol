// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {Test} from "forge-std/Test.sol";

import {IdentityRegistry} from "../src/IdentityRegistry.sol";
import {RevocationRegistry} from "../src/RevocationRegistry.sol";
import {LightweightVerifier} from "../src/LightweightVerifier.sol";
import {Helpers} from "./Helpers.sol";

contract LightweightVerifierTest is Test {
    IdentityRegistry internal idReg;
    RevocationRegistry internal revReg;
    LightweightVerifier internal lwv;

    address internal owner = address(0xA11CE);
    address internal operator = address(0xB0B);

    string internal constant ISSUER = "did:elabify:sepolia:issuer:musnad";
    bytes32 internal constant ROOT_1 = bytes32(uint256(0xCC11));
    bytes32 internal constant CID_1 = bytes32(uint256(0xCC22));

    function setUp() public {
        vm.startPrank(owner);
        idReg = Helpers.deployIdentityRegistry(owner);
        revReg = Helpers.deployRevocationRegistry(owner, address(idReg));
        lwv = new LightweightVerifier(address(idReg), address(revReg));
        idReg.registerIssuer(ISSUER, Helpers.fakeMlDsaPubkey(1), Helpers.fakeMlKemPubkey(1), operator);
        vm.stopPrank();

        vm.warp(1_000);
        vm.prank(operator);
        revReg.updateRoot(ISSUER, ROOT_1);
    }

    function test_returns_true_when_active_not_revoked_and_root_recent() public {
        vm.warp(1_500); // within 3600s window
        assertTrue(lwv.isCredentialValid(ISSUER, CID_1, ROOT_1, 3600));
    }

    function test_returns_false_when_issuer_inactive() public {
        vm.prank(owner);
        idReg.deactivateIssuer(ISSUER);
        vm.warp(1_500);
        assertFalse(lwv.isCredentialValid(ISSUER, CID_1, ROOT_1, 3600));
    }

    function test_returns_false_when_revoked() public {
        vm.prank(operator);
        revReg.revoke(ISSUER, CID_1);
        vm.warp(1_500);
        assertFalse(lwv.isCredentialValid(ISSUER, CID_1, ROOT_1, 3600));
    }

    function test_returns_false_when_root_outside_freshness_window() public {
        vm.warp(50_000);
        assertFalse(lwv.isCredentialValid(ISSUER, CID_1, ROOT_1, 3600));
    }

    function test_returns_false_for_unknown_issuer() public view {
        assertFalse(lwv.isCredentialValid("did:elabify:none", CID_1, ROOT_1, 3600));
    }

    function test_gas_under_50k_for_happy_path() public {
        vm.warp(1_500);
        uint256 g0 = gasleft();
        bool ok = lwv.isCredentialValid(ISSUER, CID_1, ROOT_1, 3600);
        uint256 g1 = gasleft();
        assertTrue(ok);
        // Phase 0 budget per code/smart-contracts/README.md §6.1.
        assertLt(g0 - g1, 50_000, "isCredentialValid exceeded the 50k gas budget");
    }
}
