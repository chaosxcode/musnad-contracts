// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {Script} from "forge-std/Script.sol";
import {console} from "forge-std/console.sol";

import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";

import {CscaRegistry} from "../src/CscaRegistry.sol";

/// @title DeployCscaRegistry
/// @notice OPTIONAL, passport-gated add-on deploy (ADR-0050). Deploys the
///         UUPS-upgradeable CscaRegistry behind an ERC1967 proxy and records
///         its address in deployments/csca-<chainId>.json. Kept OUT of the
///         core Deploy.s.sol so issuers that never mint passport credentials
///         carry no CSCA contract and no cost: this script runs only when the
///         issuer's enabled schemas include passport-v1.
///
/// The issuer-backend / verifier-server pick up the address via the optional
/// ELABIFY_CSCA_REGISTRY_ADDRESS setting (separate from the core addresses
/// file), so the absence of this deploy is a no-op everywhere downstream.
contract DeployCscaRegistry is Script {
    function run() external {
        uint256 deployerKey = vm.envUint("PRIVATE_KEY");
        address deployer = vm.addr(deployerKey);

        vm.startBroadcast(deployerKey);
        address impl = address(new CscaRegistry());
        CscaRegistry reg = CscaRegistry(
            address(new ERC1967Proxy(impl, abi.encodeCall(CscaRegistry.initialize, (deployer))))
        );
        vm.stopBroadcast();

        console.log("CscaRegistry proxy:", address(reg));
        console.log("CscaRegistry impl :", impl);

        string memory path = string.concat("deployments/csca-", vm.toString(block.chainid), ".json");
        string memory body = string.concat(
            "{\n",
            '  "chainId": ', vm.toString(block.chainid), ",\n",
            '  "cscaRegistry": "', vm.toString(address(reg)), '",\n',
            '  "cscaRegistryImpl": "', vm.toString(impl), '",\n',
            '  "deployer": "', vm.toString(deployer), '",\n',
            '  "deployedAt": ', vm.toString(block.timestamp), "\n",
            "}\n"
        );
        vm.writeFile(path, body);
    }
}
