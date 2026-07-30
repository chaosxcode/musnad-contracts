// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {Script, console2} from "forge-std/Script.sol";
import {MusnadAdminUpgradeable} from "../src/base/MusnadAdminUpgradeable.sol";

/// @title HandoffRoles
/// @notice Production separation-of-duties handoff (ADR-0072): moves the bootstrap
///         deployer's roles on the registry proxies to their intended principals
///         (DEFAULT_ADMIN + UPGRADER to a timelock/multisig, PAUSER to a faster
///         incident key, REGISTRAR to issuer-ops), then revokes the deployer's
///         bootstrap roles. Run once after `Deploy` (and `DeployTimelock`).
/// @dev    Broadcast as the current DEFAULT_ADMIN (the deployer). Grants happen
///         before revokes, and the deployer's DEFAULT_ADMIN is revoked LAST so
///         every prior call stays authorized. Dry-run first (no --broadcast).
///
/// Signing: the current DEFAULT_ADMIN (the bootstrap deployer) must sign. Pass
/// `--private-key` for a local key, or `--unlocked --sender <admin>` to sign via
/// the OpenBao RPC signing proxy with no raw key (ADR-0041 policy). Set
/// BOOTSTRAP_ADMIN to that same signer so its roles are revoked at the end.
///
/// Env:
///   BOOTSTRAP_ADMIN      - the current DEFAULT_ADMIN / signer (roles revoked last)
///   ROLE_ADMIN           - new DEFAULT_ADMIN (timelock or multisig)
///   ROLE_UPGRADER        - new UPGRADER (usually the timelock)
///   ROLE_PAUSER          - new PAUSER (a faster incident-response key)
///   ROLE_REGISTRAR       - new REGISTRAR (issuer-ops)
///   IDENTITY_REGISTRY    - proxy (optional; handed off if set)
///   REVOCATION_REGISTRY  - proxy (optional)
///   CSCA_REGISTRY        - proxy (optional)
contract HandoffRoles is Script {
    function run() external {
        address deployer = vm.envAddress("BOOTSTRAP_ADMIN");
        address admin = vm.envAddress("ROLE_ADMIN");
        address upgrader = vm.envAddress("ROLE_UPGRADER");
        address pauser = vm.envAddress("ROLE_PAUSER");
        address registrar = vm.envAddress("ROLE_REGISTRAR");

        address idReg = vm.envOr("IDENTITY_REGISTRY", address(0));
        address revReg = vm.envOr("REVOCATION_REGISTRY", address(0));
        address csca = vm.envOr("CSCA_REGISTRY", address(0));

        vm.startBroadcast();
        if (idReg != address(0)) _handoff(idReg, admin, upgrader, pauser, registrar, deployer);
        if (revReg != address(0)) _handoff(revReg, admin, upgrader, pauser, registrar, deployer);
        if (csca != address(0)) _handoff(csca, admin, upgrader, pauser, registrar, deployer);
        vm.stopBroadcast();
    }

    function _handoff(
        address reg,
        address admin,
        address upgrader,
        address pauser,
        address registrar,
        address deployer
    ) internal {
        MusnadAdminUpgradeable m = MusnadAdminUpgradeable(reg);
        bytes32 adminRole = m.DEFAULT_ADMIN_ROLE();
        bytes32 upgraderRole = m.UPGRADER_ROLE();
        bytes32 pauserRole = m.PAUSER_ROLE();
        bytes32 registrarRole = m.REGISTRAR_ROLE();

        // Grant the intended principals first.
        m.grantRole(upgraderRole, upgrader);
        m.grantRole(pauserRole, pauser);
        m.grantRole(registrarRole, registrar);
        m.grantRole(adminRole, admin);

        // Revoke the deployer's bootstrap roles; DEFAULT_ADMIN last so the above
        // stay authorized. Keep deployer as admin only if explicitly requested.
        m.revokeRole(registrarRole, deployer);
        m.revokeRole(pauserRole, deployer);
        m.revokeRole(upgraderRole, deployer);
        if (admin != deployer) {
            m.revokeRole(adminRole, deployer);
        }
        console2.log("Roles handed off for:", reg);
    }
}
