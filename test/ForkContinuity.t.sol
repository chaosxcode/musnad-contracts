// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {Test} from "forge-std/Test.sol";
import {UUPSUpgradeable} from "@openzeppelin/contracts/proxy/utils/UUPSUpgradeable.sol";

import {IdentityRegistry} from "../src/IdentityRegistry.sol";
import {RevocationRegistry} from "../src/RevocationRegistry.sol";
import {CscaRegistry} from "../src/CscaRegistry.sol";
import {RoleMigration} from "../src/base/RoleMigration.sol";

/// @dev Credential-continuity gate against a fork of the LIVE proxies. This is the
///      hard gate before any live upgrade: it proves that replacing an
///      implementation preserves every credential-relevant read, so existing
///      issued credentials keep verifying, and that the upgrade is reversible.
///
///      Every test SKIPS unless its env is set, so the offline unit suite never
///      runs (or fails) on network access:
///        SEPOLIA_RPC_URL      + IDENTITY_REGISTRY / REVOCATION_REGISTRY / CSCA_REGISTRY
///        BASE_SEPOLIA_RPC_URL + BASE_IDENTITY_REGISTRY / BASE_REVOCATION_REGISTRY / BASE_CSCA_REGISTRY
///        CONTINUITY_DID       - a registered issuer DID to assert on
///
///      HISTORY, and a caution about gates that stop being gates. This file used to
///      hold one test that upgraded the live Sepolia proxy to a *RolesV2
///      implementation and called `migrateToRoles`, and AUDIT.md described it as
///      the gate before any live migration. Its premise expired: the ADR-0072
///      hardened REDEPLOY replaced that Ownable2Step proxy with a freshly
///      initialized one, so today the live proxy has an empty legacy Ownable slot
///      and `_initialized == 1`, and `migrateToRoles` against it reverts
///      `ZeroAddress`. The test would have failed had anyone run it, and nobody
///      did, because it skips without env. The migration logic it covered is
///      exercised offline and deterministically by test/Roles.t.sol, which is
///      where it belongs; a fork test should assert what the fork actually is.
contract ForkContinuityTest is Test {
    bytes32 internal constant _IMPL_SLOT =
        0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc;

    function _impl(address proxy) internal view returns (address) {
        return address(uint160(uint256(vm.load(proxy, _IMPL_SLOT))));
    }

    function _fork(string memory rpcVar) internal returns (bool) {
        string memory rpc = vm.envOr(rpcVar, string(""));
        if (bytes(rpc).length == 0) return false;
        vm.createSelectFork(rpc);
        return true;
    }

    /// @dev The proxies are role-gated, so the upgrade must be driven by a holder
    ///      of UPGRADER_ROLE read off the live contract rather than a guess.
    function _upgrader(IdentityRegistry reg) internal view returns (address) {
        address candidate = vm.envOr("CHAIN_OPERATOR", address(0x1B19828f5CAC60e062A0b79C372F65d07D28B919));
        require(reg.hasRole(reg.UPGRADER_ROLE(), candidate), "candidate lacks UPGRADER_ROLE on the live proxy");
        return candidate;
    }

    // ───────────── Sepolia ─────────────

    /// @dev A struct, not locals: the full snapshot plus the addresses overflow the
    ///      stack otherwise ("Stack too deep"), and `--via-ir` is not an option here
    ///      because the IR pipeline cannot compile the vendored T-REX proxy.
    struct IdentitySnapshot {
        bool registered;
        bool active;
        uint256 epoch;
        bytes32 dsaHash;
        bytes32 kemHash;
        address operator;
        bool paused;
        address impl;
    }

    function _snapshotIdentity(IdentityRegistry reg, string memory did)
        internal
        view
        returns (IdentitySnapshot memory s)
    {
        (bytes memory dsa, bytes memory kem) = reg.getIssuerPubkey(did);
        s = IdentitySnapshot({
            registered: reg.isRegistered(did),
            active: reg.isActive(did),
            epoch: reg.getCurrentEpoch(did),
            dsaHash: keccak256(dsa),
            kemHash: keccak256(kem),
            operator: reg.getChainOperator(did),
            paused: reg.paused(),
            impl: _impl(address(reg))
        });
    }

    function _assertIdentityMatches(
        IdentityRegistry reg,
        string memory did,
        IdentitySnapshot memory s,
        string memory when
    ) internal view {
        assertEq(reg.isRegistered(did), s.registered, string.concat(when, ": registered changed"));
        assertEq(reg.isActive(did), s.active, string.concat(when, ": active changed"));
        assertEq(reg.getCurrentEpoch(did), s.epoch, string.concat(when, ": epoch changed"));
        (bytes memory dsa, bytes memory kem) = reg.getIssuerPubkey(did);
        assertEq(keccak256(dsa), s.dsaHash, string.concat(when, ": ML-DSA pubkey changed"));
        assertEq(keccak256(kem), s.kemHash, string.concat(when, ": ML-KEM pubkey changed"));
        assertEq(reg.getChainOperator(did), s.operator, string.concat(when, ": chain operator changed"));
        assertEq(reg.paused(), s.paused, string.concat(when, ": pause state changed"));
    }

    function test_v072_upgrade_preserves_identity_reads() public {
        address proxy = vm.envOr("IDENTITY_REGISTRY", address(0));
        string memory did = vm.envOr("CONTINUITY_DID", string(""));
        if (proxy == address(0) || bytes(did).length == 0 || !_fork("SEPOLIA_RPC_URL")) {
            vm.skip(true);
            return;
        }

        IdentityRegistry reg = IdentityRegistry(proxy);
        address upgrader = _upgrader(reg);
        IdentitySnapshot memory before = _snapshotIdentity(reg, did);

        // Deploy on its own line. `vm.prank` applies to the next CALL, and an inlined
        // `new IdentityRegistry()` in the argument list is a CREATE that consumes it,
        // so the upgrade would run as the test contract and revert on UPGRADER_ROLE.
        IdentityRegistry newImpl = new IdentityRegistry();
        vm.prank(upgrader);
        UUPSUpgradeable(proxy).upgradeToAndCall(address(newImpl), "");

        assertTrue(_impl(proxy) != before.impl, "implementation slot did not move");
        _assertIdentityMatches(reg, did, before, "after upgrade");
        assertTrue(reg.hasRole(reg.UPGRADER_ROLE(), upgrader), "upgrader role lost");

        // The new surface is actually live: deactivation is now reversible.
        vm.startPrank(upgrader);
        reg.deactivateIssuer(did);
        assertFalse(reg.isActive(did));
        reg.reactivateIssuer(did);
        vm.stopPrank();
        assertTrue(reg.isActive(did), "reactivateIssuer did not restore the issuer");

        // And the upgrade is reversible, which is the rollback leg of the ceremony.
        vm.prank(upgrader);
        UUPSUpgradeable(proxy).upgradeToAndCall(before.impl, "");
        assertEq(_impl(proxy), before.impl, "rollback did not restore the implementation");
        _assertIdentityMatches(reg, did, before, "after rollback");
    }

    function test_v072_upgrade_preserves_revocation_reads() public {
        address proxy = vm.envOr("REVOCATION_REGISTRY", address(0));
        string memory did = vm.envOr("CONTINUITY_DID", string(""));
        address idProxy = vm.envOr("IDENTITY_REGISTRY", address(0));
        if (proxy == address(0) || idProxy == address(0) || bytes(did).length == 0 || !_fork("SEPOLIA_RPC_URL")) {
            vm.skip(true);
            return;
        }

        RevocationRegistry reg = RevocationRegistry(proxy);
        address upgrader = _upgrader(IdentityRegistry(idProxy));

        bytes32 rootBefore = reg.currentRoot(did);
        uint256 epochsBefore = reg.epochCount(did);
        address wiredBefore = address(reg.identityRegistry());
        bool pausedBefore = reg.paused();

        RevocationRegistry newImpl = new RevocationRegistry();
        vm.prank(upgrader);
        UUPSUpgradeable(proxy).upgradeToAndCall(address(newImpl), "");

        assertEq(reg.currentRoot(did), rootBefore, "current root changed");
        assertEq(reg.epochCount(did), epochsBefore, "epoch count changed");
        assertEq(address(reg.identityRegistry()), wiredBefore, "identityRegistry wiring changed");
        assertEq(reg.paused(), pausedBefore, "pause state changed");
    }

    function test_v072_upgrade_preserves_csca_reads() public {
        address proxy = vm.envOr("CSCA_REGISTRY", address(0));
        address idProxy = vm.envOr("IDENTITY_REGISTRY", address(0));
        if (proxy == address(0) || idProxy == address(0) || !_fork("SEPOLIA_RPC_URL")) {
            vm.skip(true);
            return;
        }

        CscaRegistry reg = CscaRegistry(proxy);
        address upgrader = _upgrader(IdentityRegistry(idProxy));

        uint256 countBefore = reg.count();
        bool pausedBefore = reg.paused();
        address oldImpl = _impl(proxy);

        CscaRegistry newImpl = new CscaRegistry();
        vm.prank(upgrader);
        UUPSUpgradeable(proxy).upgradeToAndCall(address(newImpl), "");

        assertEq(reg.count(), countBefore, "anchored count changed");
        assertEq(reg.paused(), pausedBefore, "pause state changed");

        // Sepolia's CscaRegistry is one of the four proxies running a *RolesV2
        // implementation, so this upgrade retires it. Prove the one-shot migration
        // entrypoint is gone rather than merely spent.
        assertTrue(oldImpl != address(newImpl), "implementation did not change");
        (bool ok, ) = proxy.call(abi.encodeCall(RoleMigration.migrateToRoles, ()));
        assertFalse(ok, "migrateToRoles still reachable after retiring RolesV2");
    }

    // ───────────── Base Sepolia: all three run *RolesV2 ─────────────

    function test_v072_upgrade_retires_rolesV2_on_base_sepolia() public {
        address proxy = vm.envOr("BASE_IDENTITY_REGISTRY", address(0));
        string memory did = vm.envOr("CONTINUITY_DID", string(""));
        if (proxy == address(0) || bytes(did).length == 0 || !_fork("BASE_SEPOLIA_RPC_URL")) {
            vm.skip(true);
            return;
        }

        IdentityRegistry reg = IdentityRegistry(proxy);
        address upgrader = _upgrader(reg);

        // Before: the reinitializer is already spent, so the entrypoint exists but
        // cannot run. That is the state the retirement is removing.
        (bool okBefore, ) = proxy.call(abi.encodeCall(RoleMigration.migrateToRoles, ()));
        assertFalse(okBefore, "migrateToRoles unexpectedly succeeded pre-upgrade");

        bool registeredBefore = reg.isRegistered(did);
        uint256 epochBefore = reg.getCurrentEpoch(did);

        IdentityRegistry newImpl = new IdentityRegistry();
        vm.prank(upgrader);
        UUPSUpgradeable(proxy).upgradeToAndCall(address(newImpl), "");

        assertEq(reg.isRegistered(did), registeredBefore, "registration lost");
        assertEq(reg.getCurrentEpoch(did), epochBefore, "epoch changed");
        assertTrue(reg.hasRole(reg.DEFAULT_ADMIN_ROLE(), upgrader), "admin role lost");

        (bool okAfter, ) = proxy.call(abi.encodeCall(RoleMigration.migrateToRoles, ()));
        assertFalse(okAfter, "migrateToRoles still reachable after retirement");
    }
}
