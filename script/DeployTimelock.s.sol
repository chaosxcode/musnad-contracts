// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {Script, console2} from "forge-std/Script.sol";
import {TimelockController} from "@openzeppelin/contracts/governance/TimelockController.sol";

/// @title DeployTimelock
/// @notice Deploys an OZ `TimelockController` intended to hold DEFAULT_ADMIN_ROLE +
///         UPGRADER_ROLE on the registries (ADR-0072), so upgrades are delayed and
///         observable. Pause stays on a separate, faster key (see HandoffRoles).
/// @dev    The timelock's own admin is renounced (`address(0)`), the OZ-recommended
///         setup where only the timelock governs itself via its proposer/executor
///         roles. Point PROPOSER (and optionally EXECUTOR) at the ops multisig.
///
/// Signing: pass `--private-key` for a local key, or `--unlocked --sender <addr>`
/// to sign via the OpenBao RPC signing proxy with no raw key (ADR-0041 policy).
///
/// Env:
///   TIMELOCK_MIN_DELAY   - seconds (optional; default 172800 = 2 days)
///   TIMELOCK_PROPOSER    - address allowed to schedule upgrades (the multisig)
///   TIMELOCK_EXECUTOR    - address allowed to execute (optional; default proposer)
contract DeployTimelock is Script {
    function run() external {
        uint256 minDelay = vm.envOr("TIMELOCK_MIN_DELAY", uint256(2 days));
        address proposer = vm.envAddress("TIMELOCK_PROPOSER");
        address executor = vm.envOr("TIMELOCK_EXECUTOR", proposer);

        address[] memory proposers = new address[](1);
        proposers[0] = proposer;
        address[] memory executors = new address[](1);
        executors[0] = executor;

        vm.startBroadcast();
        TimelockController timelock = new TimelockController(minDelay, proposers, executors, address(0));
        vm.stopBroadcast();

        console2.log("TimelockController deployed:", address(timelock));
        console2.log("  minDelay (s):", minDelay);
        console2.log("  proposer    :", proposer);
        console2.log("  executor    :", executor);
    }
}
