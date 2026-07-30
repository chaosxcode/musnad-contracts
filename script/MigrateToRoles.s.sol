// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {Script, console2} from "forge-std/Script.sol";
import {UUPSUpgradeable} from "@openzeppelin/contracts-upgradeable/proxy/utils/UUPSUpgradeable.sol";

import {RoleMigration} from "../src/base/RoleMigration.sol";
import {
    IdentityRegistryRolesV2,
    RevocationRegistryRolesV2,
    CscaRegistryRolesV2
} from "../src/migrations/RegistryRolesV2.sol";

/// @title MigrateToRoles
/// @notice ONE-TIME migration of the already-deployed Ownable2Step registry
///         proxies onto the AccessControl role model (ADR-0072). For each proxy
///         it deploys the matching `*RolesV2` implementation and atomically
///         `upgradeToAndCall`s into `migrateToRoles()`, which grants all roles to
///         the pre-existing owner (read from the legacy Ownable slot).
/// @dev    Broadcast as the CURRENT owner of the live proxies: the upgrade is
///         authorized by the OLD impl's owner-gated `_authorizeUpgrade`, and the
///         reinitializer runs in the same tx so the proxy is never left role-less.
///         ALWAYS dry-run first (no --broadcast) and pair with the Sepolia fork
///         credential-continuity check before touching mainnet/live proxies. This
///         is a user-driven ceremony, not part of routine deploys.
///
/// Signing: the current OWNER of the live proxies must sign. Pass `--private-key`
/// for a local key, or `--unlocked --sender <owner>` to sign via the OpenBao RPC
/// signing proxy with no raw key (ADR-0041 policy).
///
/// Env:
///   IDENTITY_REGISTRY    - proxy (optional; migrated if set)
///   REVOCATION_REGISTRY  - proxy (optional)
///   CSCA_REGISTRY        - proxy (optional)
contract MigrateToRoles is Script {
    function run() external {
        address idReg = vm.envOr("IDENTITY_REGISTRY", address(0));
        address revReg = vm.envOr("REVOCATION_REGISTRY", address(0));
        address csca = vm.envOr("CSCA_REGISTRY", address(0));

        bytes memory call = abi.encodeCall(RoleMigration.migrateToRoles, ());

        vm.startBroadcast();
        if (idReg != address(0)) {
            address impl = address(new IdentityRegistryRolesV2());
            UUPSUpgradeable(idReg).upgradeToAndCall(impl, call);
            console2.log("IdentityRegistry migrated; new impl:", impl);
        }
        if (revReg != address(0)) {
            address impl = address(new RevocationRegistryRolesV2());
            UUPSUpgradeable(revReg).upgradeToAndCall(impl, call);
            console2.log("RevocationRegistry migrated; new impl:", impl);
        }
        if (csca != address(0)) {
            address impl = address(new CscaRegistryRolesV2());
            UUPSUpgradeable(csca).upgradeToAndCall(impl, call);
            console2.log("CscaRegistry migrated; new impl:", impl);
        }
        vm.stopBroadcast();
    }
}
