// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {Script, console2} from "forge-std/Script.sol";
import {LightweightVerifier} from "../src/LightweightVerifier.sol";

/// @title DeployLightweightVerifier
/// @notice Deploys a fresh stateless LightweightVerifier pointing at a given
///         IdentityRegistry + RevocationRegistry. Used after the ADR-0072 Sepolia
///         redeploy: the old LightweightVerifier holds immutable references to the
///         old registry pair, so it must be redeployed against the new addresses.
///
/// Env:
///   LWV_IDENTITY    - IdentityRegistry (proxy) address
///   LWV_REVOCATION  - RevocationRegistry (proxy) address
contract DeployLightweightVerifier is Script {
    function run() external {
        address id = vm.envAddress("LWV_IDENTITY");
        address rev = vm.envAddress("LWV_REVOCATION");
        vm.startBroadcast();
        LightweightVerifier lwv = new LightweightVerifier(id, rev);
        vm.stopBroadcast();
        console2.log("NEW LightweightVerifier:", address(lwv));
        console2.log("  identityRegistry :", id);
        console2.log("  revocationRegistry:", rev);
    }
}
