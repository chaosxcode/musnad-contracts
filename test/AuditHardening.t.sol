// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {Test} from "forge-std/Test.sol";
import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";

import {CscaRegistry} from "../src/CscaRegistry.sol";
import {ICscaRegistry} from "../src/interfaces/ICscaRegistry.sol";
import {RevocationRegistry} from "../src/RevocationRegistry.sol";
import {IdentityRegistry} from "../src/IdentityRegistry.sol";
import {PoolAccessRegistry} from "../src/PoolAccessRegistry.sol";

/// @notice The four findings taken from the 2026-08-15 exploratory review.
///
/// @dev Written before the fixes (ADR-0071). Each test names the defect rather
///      than the function, because the point is the behaviour, not the shape.
contract AuditHardeningTest is Test {
    CscaRegistry internal csca;
    RevocationRegistry internal rev;
    IdentityRegistry internal ids;
    PoolAccessRegistry internal pool;

    address internal admin = address(this);
    address internal operator = address(0xA11CE);

    string internal constant DID = "did:elabify:sepolia:issuer:test";
    bytes32 internal constant CERT = keccak256("csca-us");
    uint64 internal constant FROM = 1_000;
    uint64 internal constant TO = 2_000;

    function setUp() public {
        csca = CscaRegistry(address(new ERC1967Proxy(
            address(new CscaRegistry()),
            abi.encodeCall(CscaRegistry.initialize, (admin))
        )));
        ids = IdentityRegistry(address(new ERC1967Proxy(
            address(new IdentityRegistry()),
            abi.encodeCall(IdentityRegistry.initialize, (admin))
        )));
        rev = RevocationRegistry(address(new ERC1967Proxy(
            address(new RevocationRegistry()),
            abi.encodeCall(RevocationRegistry.initialize, (admin, address(ids)))
        )));
        pool = new PoolAccessRegistry(admin, admin);

        ids.registerIssuer(DID, _key(1952), _key(1184), operator);
        csca.anchorCsca(CERT, FROM, TO, "US", "ICAO PKD");
    }

    function _key(uint256 n) internal pure returns (bytes memory k) {
        k = new bytes(n);
    }

    // ───────────── L-2: a compromised registrar could resurrect a CSCA ─────────────

    /// @dev The registrar key is operational, not cold. Letting it move validTo
    ///      LATER means a withdrawn or rotated CSCA can be brought back, and
    ///      isValidAt starts answering true again for credentials that should
    ///      now fail. Tightening is the safe direction and stays with REGISTRAR;
    ///      extending is the dangerous one and moves to DEFAULT_ADMIN.
    function test_registrar_cannot_extend_a_csca_validity_window() public {
        vm.expectRevert();
        csca.tightenValidTo(CERT, TO + 1 days);
    }

    function test_registrar_can_still_tighten() public {
        csca.tightenValidTo(CERT, TO - 1);
        assertEq(csca.getCsca(CERT).validTo, TO - 1);
    }

    function test_extending_requires_default_admin() public {
        // The admin in this harness holds both roles, so the positive case only
        // proves the path exists; the negative case is what pins the split.
        csca.extendValidTo(CERT, TO + 1 days);
        assertEq(csca.getCsca(CERT).validTo, TO + 1 days);

        address registrarOnly = address(0xBEEF);
        csca.grantRole(csca.REGISTRAR_ROLE(), registrarOnly);
        vm.prank(registrarOnly);
        vm.expectRevert();
        csca.extendValidTo(CERT, TO + 2 days);
    }

    // ───────────── I-6: unbounded source string ─────────────

    /// @dev `source` was never passed to _validate, so it was validated nowhere.
    ///      A multi-megabyte value bloats state and makes the transaction
    ///      prohibitively expensive, which is a gas bomb a buggy registrar can
    ///      fire by accident.
    function test_source_string_is_bounded() public {
        bytes memory long = new bytes(257);
        for (uint256 i; i < long.length; ++i) long[i] = "x";
        vm.expectRevert();
        csca.anchorCsca(keccak256("csca-de"), FROM, TO, "DE", string(long));
    }

    function test_source_at_the_bound_is_accepted() public {
        bytes memory ok = new bytes(256);
        for (uint256 i; i < ok.length; ++i) ok[i] = "x";
        csca.anchorCsca(keccak256("csca-fr"), FROM, TO, "FR", string(ok));
        assertTrue(csca.getCsca(keccak256("csca-fr")).registered);
    }

    // ───────────── L-4: isRootRecent's early exit assumes monotonic time ─────────────

    /// @dev The scan returns false as soon as it sees an epoch older than the
    ///      window, on the assumption that earlier epochs are older still. That
    ///      is a property of the CHAIN, not of this contract, and it is not
    ///      guaranteed on every chain we now anchor to. Recording a
    ///      non-decreasing timestamp makes it a contract invariant.
    function test_root_timestamps_never_go_backwards() public {
        vm.warp(10_000);
        vm.prank(operator);
        rev.updateRoot(DID, keccak256("r1"));

        // A chain that hands us an earlier timestamp than the previous epoch.
        vm.warp(9_000);
        vm.prank(operator);
        rev.updateRoot(DID, keccak256("r2"));

        // Whatever the chain said, epoch 2 must not be recorded as older than
        // epoch 1, or the early exit in isRootRecent silently skips epoch 1.
        (, uint64 t1) = rev.rootAt(DID, 1);
        (, uint64 t2) = rev.rootAt(DID, 2);
        assertGe(t2, t1, "epoch timestamps must be non-decreasing");
    }

    function test_the_early_exit_cannot_skip_a_matching_root() public {
        vm.warp(10_000);
        vm.prank(operator);
        rev.updateRoot(DID, keccak256("wanted"));

        vm.warp(9_000);
        vm.prank(operator);
        rev.updateRoot(DID, keccak256("newer"));

        // With a backwards timestamp recorded verbatim, the scan starts at
        // epoch 2, sees it as older than the cutoff, and returns false without
        // ever reading epoch 1, which holds the root being asked about.
        vm.warp(10_500);
        assertTrue(rev.isRootRecent(DID, keccak256("wanted"), 5_000));
    }

    // ───────────── I-2: zero-address grant ─────────────

    function test_pool_access_rejects_the_zero_address() public {
        vm.expectRevert();
        pool.grant(address(0), uint64(block.timestamp + 1 days));
    }
}
