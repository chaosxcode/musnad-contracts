// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26; // gate side (co-compiles with the pool + hook)

import {Script, console2} from "forge-std/Script.sol";
import {OnchainIdAccessGate, IERC3643IdentityRegistry} from "../src/OnchainIdAccessGate.sol";

/// @notice Deploys the `OnchainIdAccessGate` over an already-deployed ERC-3643 IdentityRegistry
///         (from DeployOnchainIdStack). Its address becomes POOL_ACCESS_GATE for DeployUniswapPool,
///         wiring the credential-gated pool to the ONCHAINID / ERC-3643 stack.
///
/// Env:
///   IDENTITY_REGISTRY - the ERC-3643 IdentityRegistry deployed by DeployOnchainIdStack
contract DeployOnchainIdGate is Script {
    function run() external {
        address identityRegistry = vm.envAddress("IDENTITY_REGISTRY");
        vm.startBroadcast();
        OnchainIdAccessGate gate = new OnchainIdAccessGate(IERC3643IdentityRegistry(identityRegistry));
        vm.stopBroadcast();
        console2.log("OnchainIdAccessGate:", address(gate));
        console2.log("  identityRegistry :", identityRegistry);
        console2.log("-> set POOL_ACCESS_GATE to this gate for DeployUniswapPool");
    }
}
