// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {Test} from "forge-std/Test.sol";
import {UUPSUpgradeable} from "@openzeppelin/contracts-upgradeable/proxy/utils/UUPSUpgradeable.sol";

import {IdentityRegistry} from "../src/IdentityRegistry.sol";
import {IdentityRegistryRolesV2} from "../src/migrations/RegistryRolesV2.sol";
import {RoleMigration} from "../src/base/RoleMigration.sol";

interface ILegacyOwnable {
    function owner() external view returns (address);
}

/// @dev Credential-continuity gate for the ADR-0072 role migration, run against a
///      Sepolia fork of the LIVE IdentityRegistry proxy. Proves that migrating the
///      deployed Ownable2Step proxy onto the role model preserves every
///      credential-relevant read (so existing issued credentials keep verifying)
///      and grants roles to the pre-existing owner.
///
///      This is the hard gate before any live migration. It SKIPS unless the
///      operator sets the env below, so it never runs (and never fails) in the
///      offline unit suite:
///        SEPOLIA_RPC_URL   - a Sepolia RPC endpoint
///        IDENTITY_REGISTRY - the live proxy address
///        CONTINUITY_DID    - a known registered issuer DID to assert on
contract ForkContinuityTest is Test {
    function test_role_migration_preserves_credential_reads() public {
        string memory rpc = vm.envOr("SEPOLIA_RPC_URL", string(""));
        address proxy = vm.envOr("IDENTITY_REGISTRY", address(0));
        string memory did = vm.envOr("CONTINUITY_DID", string(""));
        if (bytes(rpc).length == 0 || proxy == address(0) || bytes(did).length == 0) {
            vm.skip(true);
            return;
        }

        vm.createSelectFork(rpc);
        IdentityRegistry reg = IdentityRegistry(proxy);

        // Snapshot the credential-relevant reads BEFORE migration.
        bool registeredBefore = reg.isRegistered(did);
        bool activeBefore = reg.isActive(did);
        uint256 epochBefore = reg.getCurrentEpoch(did);
        (bytes memory dsaBefore, bytes memory kemBefore) = reg.getIssuerPubkey(did);
        address owner = ILegacyOwnable(proxy).owner();

        // Owner atomically upgrades to the RolesV2 impl + runs migrateToRoles.
        IdentityRegistryRolesV2 impl = new IdentityRegistryRolesV2();
        vm.prank(owner);
        UUPSUpgradeable(proxy).upgradeToAndCall(
            address(impl), abi.encodeCall(RoleMigration.migrateToRoles, ())
        );

        // AFTER: every credential-relevant read is byte-for-byte identical.
        assertEq(reg.isRegistered(did), registeredBefore, "registered changed");
        assertEq(reg.isActive(did), activeBefore, "active changed");
        assertEq(reg.getCurrentEpoch(did), epochBefore, "epoch changed");
        (bytes memory dsaAfter, bytes memory kemAfter) = reg.getIssuerPubkey(did);
        assertEq(keccak256(dsaAfter), keccak256(dsaBefore), "ML-DSA pubkey changed");
        assertEq(keccak256(kemAfter), keccak256(kemBefore), "ML-KEM pubkey changed");

        // Roles were granted to the pre-existing owner (proxy stays governable).
        IdentityRegistryRolesV2 v2 = IdentityRegistryRolesV2(proxy);
        assertTrue(v2.hasRole(v2.DEFAULT_ADMIN_ROLE(), owner), "admin not granted");
        assertTrue(v2.hasRole(v2.UPGRADER_ROLE(), owner), "upgrader not granted");
        assertTrue(v2.hasRole(v2.REGISTRAR_ROLE(), owner), "registrar not granted");
    }
}
