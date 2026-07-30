// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {Script} from "forge-std/Script.sol";
import {Vm} from "forge-std/Vm.sol";

import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";

import {IdentityRegistry} from "../src/IdentityRegistry.sol";
import {RevocationRegistry} from "../src/RevocationRegistry.sol";
import {LightweightVerifier} from "../src/LightweightVerifier.sol";

/// @title Deploy
/// @notice Deploys the UUPS-upgradeable IdentityRegistry + RevocationRegistry
///         behind ERC1967 proxies, plus the stateless (non-upgradeable)
///         LightweightVerifier pointing at the proxy addresses, and writes the
///         addresses to deployments/<chainId>.json in the exact shape the
///         verifier-server's app.ts (`maybeReadAddresses`) and the
///         issuer-backend expect (`identityRegistry` / `revocationRegistry` are
///         the PROXY addresses; the implementation addresses are also recorded
///         for upgrade tracking).
///
/// Upgradeability (ADR-0041): the proxies are owned by the deployer initially;
/// production transfers ownership to a multisig/timelock. The same proxy
/// addresses are stable forever, so re-anchoring + verification keep working
/// across implementation upgrades.
contract Deploy is Script {
    function run() external {
        uint256 deployerKey = vm.envUint("PRIVATE_KEY");
        address deployer = vm.addr(deployerKey);

        vm.startBroadcast(deployerKey);

        // IdentityRegistry: implementation + proxy (initialize(owner)).
        address idRegImpl = address(new IdentityRegistry());
        IdentityRegistry idReg = IdentityRegistry(
            address(new ERC1967Proxy(idRegImpl, abi.encodeCall(IdentityRegistry.initialize, (deployer))))
        );

        // RevocationRegistry: implementation + proxy (initialize(owner, idReg)).
        address revRegImpl = address(new RevocationRegistry());
        RevocationRegistry revReg = RevocationRegistry(
            address(
                new ERC1967Proxy(
                    revRegImpl,
                    abi.encodeCall(RevocationRegistry.initialize, (deployer, address(idReg)))
                )
            )
        );

        // LightweightVerifier: stateless, non-upgradeable; points at the proxies.
        LightweightVerifier lwv = new LightweightVerifier(address(idReg), address(revReg));

        vm.stopBroadcast();

        _writeDeployments(address(idReg), address(revReg), address(lwv), idRegImpl, revRegImpl, deployer);
    }

    /// @dev Separate frame to keep run() under the stack-depth limit. The
    ///      `identityRegistry` / `revocationRegistry` fields are the stable
    ///      PROXY addresses consumed via ELABIFY_CONTRACT_ADDRESSES_FILE; the
    ///      *Impl fields track implementations for upgrade auditing.
    function _writeDeployments(
        address idReg,
        address revReg,
        address lwv,
        address idRegImpl,
        address revRegImpl,
        address deployer
    ) internal {
        string memory path = string.concat("deployments/", vm.toString(block.chainid), ".json");
        string memory head = string.concat(
            "{\n",
            '  "chainId": ', vm.toString(block.chainid), ",\n",
            '  "identityRegistry": "', vm.toString(idReg), '",\n',
            '  "revocationRegistry": "', vm.toString(revReg), '",\n',
            '  "lightweightVerifier": "', vm.toString(lwv), '",\n'
        );
        string memory tail = string.concat(
            '  "identityRegistryImpl": "', vm.toString(idRegImpl), '",\n',
            '  "revocationRegistryImpl": "', vm.toString(revRegImpl), '",\n',
            '  "deployer": "', vm.toString(deployer), '",\n',
            '  "deployedAt": ', vm.toString(block.timestamp), "\n",
            "}\n"
        );
        vm.writeFile(path, string.concat(head, tail));
    }
}
