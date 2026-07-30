// SPDX-License-Identifier: MIT
pragma solidity 0.8.24; // matches the pinned PoolAccessRegistry (Musnad core)

import {Script, console2} from "forge-std/Script.sol";
import {PoolAccessRegistry} from "../src/PoolAccessRegistry.sol";

/// @notice Deploys the pilot `PoolAccessRegistry` (the simple fallback gate behind
///         `IPoolAccessGate`). The demo pool uses the ONCHAINID/ERC-3643 gate; this
///         registry is the verifier-written alternative for chains/pilots without
///         ONCHAINID. Deployed on its own (0.8.24) so it stays version-pinned and
///         is referenced by the pool script only by address.
///
/// Access (ADR-0072): the registry grants DEFAULT_ADMIN_ROLE + PAUSER_ROLE to
/// `admin` (a multisig/timelock in prod: role management, pause, rescue) and
/// GRANTER_ROLE to `granter` (the verifier server key that grants swap access).
///
/// Env:
///   POOL_ACCESS_OWNER  - admin (DEFAULT_ADMIN + PAUSER): role mgmt, pause, rescue
///   POOL_ACCESS_WRITER - the verifier-server operator key (GRANTER_ROLE)
contract DeployPoolAccessRegistry is Script {
    function run() external {
        address admin = vm.envAddress("POOL_ACCESS_OWNER");
        address granter = vm.envAddress("POOL_ACCESS_WRITER");

        vm.startBroadcast();
        PoolAccessRegistry reg = new PoolAccessRegistry(admin, granter);
        vm.stopBroadcast();

        console2.log("PoolAccessRegistry deployed:", address(reg));
        console2.log("  admin   (DEFAULT_ADMIN + PAUSER):", admin);
        console2.log("  granter (GRANTER_ROLE)          :", granter);
    }
}
