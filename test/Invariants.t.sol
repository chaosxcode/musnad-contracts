// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {Test} from "forge-std/Test.sol";

import {IdentityRegistry} from "../src/IdentityRegistry.sol";
import {PoolAccessRegistry} from "../src/PoolAccessRegistry.sol";
import {Helpers} from "./Helpers.sol";

/// @dev Drives valid, role-authorized operations against IdentityRegistry so the
///      invariant runner explores realistic states. Tracks a ghost list of
///      successfully registered DIDs. Unauthorized / invalid calls that revert are
///      swallowed (they simply don't change state).
contract IdentityRegistryHandler is Test {
    IdentityRegistry public reg;
    address internal admin;

    // Precomputed once: regenerating 1952-byte pubkeys per fuzz call is far too
    // slow. The invariants care about registration/epoch state, not key contents.
    bytes internal dsa;
    bytes internal kem;

    string[] public dids;
    mapping(string => bool) internal seen;

    constructor(IdentityRegistry _reg, address _admin) {
        reg = _reg;
        admin = _admin;
        dsa = Helpers.fakeMlDsaPubkey(1);
        kem = Helpers.fakeMlKemPubkey(1);
    }

    function register(uint256 didSeed, address op) public {
        if (op == address(0)) op = address(0x1234);
        string memory did = string(abi.encodePacked("did:test:", vm.toString(didSeed % 20)));
        if (seen[did]) return;
        vm.prank(admin);
        try reg.registerIssuer(did, dsa, kem, op) {
            seen[did] = true;
            dids.push(did);
        } catch {}
    }

    function rotate(uint256 idx) public {
        if (dids.length == 0) return;
        string memory did = dids[idx % dids.length];
        vm.prank(admin);
        try reg.rotateIssuer(did, dsa, kem) {} catch {}
    }

    function deactivate(uint256 idx) public {
        if (dids.length == 0) return;
        string memory did = dids[idx % dids.length];
        vm.prank(admin);
        try reg.deactivateIssuer(did) {} catch {}
    }

    function didsLength() external view returns (uint256) {
        return dids.length;
    }

    function didAt(uint256 i) external view returns (string memory) {
        return dids[i];
    }
}

/// @dev ADR-0072 invariants:
///      - a registry never accrues ETH (no receive/payable path), which is the
///        premise behind treating rescue as a pure safety valve;
///      - registration is append-only (a registered issuer stays registered) and
///        the key epoch is monotonic (never below 1 once registered).
contract InvariantsTest is Test {
    IdentityRegistry internal reg;
    IdentityRegistryHandler internal handler;
    address internal admin = address(0xA11CE);

    function setUp() public {
        reg = Helpers.deployIdentityRegistry(admin);
        handler = new IdentityRegistryHandler(reg, admin);
        targetContract(address(handler));
    }

    function invariant_no_eth_accrues() public view {
        assertEq(address(reg).balance, 0);
    }

    function invariant_registration_is_append_only_and_epoch_monotonic() public view {
        uint256 n = handler.didsLength();
        for (uint256 i = 0; i < n; i++) {
            string memory did = handler.didAt(i);
            assertTrue(reg.isRegistered(did));
            assertGe(reg.getCurrentEpoch(did), 1);
        }
    }
}
