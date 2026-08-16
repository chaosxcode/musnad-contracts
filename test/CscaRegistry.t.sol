// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {Test} from "forge-std/Test.sol";

import {CscaRegistry} from "../src/CscaRegistry.sol";
import {ICscaRegistry} from "../src/interfaces/ICscaRegistry.sol";
import {Helpers} from "./Helpers.sol";

contract CscaRegistryTest is Test {
    CscaRegistry internal reg;

    address internal owner = address(0xA11CE);
    address internal stranger = address(0xDEAD);

    bytes32 internal constant CSCA_US = bytes32(uint256(0x1111));
    bytes32 internal constant CSCA_DE = bytes32(uint256(0x2222));
    bytes32 internal constant CSCA_FR = bytes32(uint256(0x3333));

    uint64 internal constant FROM = 1_300_000_000; // 2011
    uint64 internal constant TO = 1_900_000_000; // 2030

    function setUp() public {
        vm.prank(owner);
        reg = Helpers.deployCscaRegistry(owner);
    }

    // ───────────── anchorCsca ─────────────

    function test_anchorCsca_records_and_emits() public {
        vm.expectEmit(true, false, false, true);
        emit ICscaRegistry.CscaAnchored(CSCA_US, "US", FROM, TO, "usa-2013.pem");

        vm.prank(owner);
        reg.anchorCsca(CSCA_US, FROM, TO, "US", "usa-2013.pem");

        assertTrue(reg.isAnchored(CSCA_US));
        assertEq(reg.countryOf(CSCA_US), "US");
        assertEq(reg.count(), 1);

        ICscaRegistry.CscaRecord memory rec = reg.getCsca(CSCA_US);
        assertTrue(rec.registered);
        assertEq(rec.validFrom, FROM);
        assertEq(rec.validTo, TO);
        assertEq(rec.source, "usa-2013.pem");
    }

    function test_anchorCsca_reverts_for_non_owner() public {
        vm.prank(stranger);
        vm.expectRevert();
        reg.anchorCsca(CSCA_US, FROM, TO, "US", "usa-2013.pem");
    }

    function test_anchorCsca_reverts_on_duplicate() public {
        vm.startPrank(owner);
        reg.anchorCsca(CSCA_US, FROM, TO, "US", "usa-2013.pem");
        vm.expectRevert(abi.encodeWithSelector(ICscaRegistry.AlreadyAnchored.selector, CSCA_US));
        reg.anchorCsca(CSCA_US, FROM, TO, "US", "usa-2013.pem");
        vm.stopPrank();
    }

    function test_anchorCsca_reverts_on_zero_hash() public {
        vm.prank(owner);
        vm.expectRevert(ICscaRegistry.ZeroCertHash.selector);
        reg.anchorCsca(bytes32(0), FROM, TO, "US", "x.pem");
    }

    function test_anchorCsca_reverts_on_empty_country() public {
        vm.prank(owner);
        vm.expectRevert(ICscaRegistry.EmptyCountryCode.selector);
        reg.anchorCsca(CSCA_US, FROM, TO, "", "x.pem");
    }

    function test_anchorCsca_reverts_on_bad_window() public {
        vm.prank(owner);
        vm.expectRevert(abi.encodeWithSelector(ICscaRegistry.InvalidValidityWindow.selector, TO, FROM));
        reg.anchorCsca(CSCA_US, TO, FROM, "US", "x.pem");
    }

    // ───────────── anchorCscaBatch (idempotent catch-up) ─────────────

    function test_anchorCscaBatch_anchors_all_new() public {
        ICscaRegistry.CscaInput[] memory batch = new ICscaRegistry.CscaInput[](3);
        batch[0] = ICscaRegistry.CscaInput(CSCA_US, FROM, TO, "US", "us.pem");
        batch[1] = ICscaRegistry.CscaInput(CSCA_DE, FROM, TO, "DE", "de.pem");
        batch[2] = ICscaRegistry.CscaInput(CSCA_FR, FROM, TO, "FR", "fr.pem");

        vm.prank(owner);
        uint256 anchored = reg.anchorCscaBatch(batch);

        assertEq(anchored, 3);
        assertEq(reg.count(), 3);
        assertTrue(reg.isAnchored(CSCA_DE));
    }

    function test_anchorCscaBatch_is_idempotent_skips_existing() public {
        vm.startPrank(owner);
        reg.anchorCsca(CSCA_US, FROM, TO, "US", "us.pem");

        // Re-run a batch that includes the already-anchored US cert plus two
        // new ones; only the two new ones are counted, no revert.
        ICscaRegistry.CscaInput[] memory batch = new ICscaRegistry.CscaInput[](3);
        batch[0] = ICscaRegistry.CscaInput(CSCA_US, FROM, TO, "US", "us.pem");
        batch[1] = ICscaRegistry.CscaInput(CSCA_DE, FROM, TO, "DE", "de.pem");
        batch[2] = ICscaRegistry.CscaInput(CSCA_FR, FROM, TO, "FR", "fr.pem");
        uint256 anchored = reg.anchorCscaBatch(batch);
        vm.stopPrank();

        assertEq(anchored, 2);
        assertEq(reg.count(), 3);
    }

    // ───────────── isValidAt ─────────────

    function test_isValidAt_window() public {
        vm.prank(owner);
        reg.anchorCsca(CSCA_US, FROM, TO, "US", "us.pem");

        assertTrue(reg.isValidAt(CSCA_US, FROM));
        assertTrue(reg.isValidAt(CSCA_US, TO));
        assertTrue(reg.isValidAt(CSCA_US, FROM + 1));
        assertFalse(reg.isValidAt(CSCA_US, FROM - 1));
        assertFalse(reg.isValidAt(CSCA_US, TO + 1));
    }

    function test_isValidAt_false_for_unanchored() public view {
        assertFalse(reg.isValidAt(CSCA_DE, FROM + 1));
    }

    // ───────────── tightenValidTo (append-only retirement) ─────────────

    function test_tightenValidTo_retires_anchor_and_emits() public {
        vm.startPrank(owner);
        reg.anchorCsca(CSCA_US, FROM, TO, "US", "us.pem");

        uint64 newTo = FROM + 100;
        vm.expectEmit(true, false, false, true);
        emit ICscaRegistry.CscaValidToUpdated(CSCA_US, TO, newTo);
        reg.tightenValidTo(CSCA_US, newTo);
        vm.stopPrank();

        // Still anchored (append-only), but now invalid after the new end.
        assertTrue(reg.isAnchored(CSCA_US));
        assertTrue(reg.isValidAt(CSCA_US, newTo));
        assertFalse(reg.isValidAt(CSCA_US, newTo + 1));
    }

    function test_tightenValidTo_reverts_for_unanchored() public {
        vm.prank(owner);
        vm.expectRevert(abi.encodeWithSelector(ICscaRegistry.NotAnchored.selector, CSCA_DE));
        reg.tightenValidTo(CSCA_DE, TO);
    }

    function test_tightenValidTo_reverts_for_non_owner() public {
        vm.prank(owner);
        reg.anchorCsca(CSCA_US, FROM, TO, "US", "us.pem");
        vm.prank(stranger);
        vm.expectRevert();
        reg.tightenValidTo(CSCA_US, FROM + 1);
    }
}
