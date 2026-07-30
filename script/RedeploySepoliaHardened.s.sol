// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {Script, console2} from "forge-std/Script.sol";
import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";

import {IdentityRegistry} from "../src/IdentityRegistry.sol";
import {RevocationRegistry} from "../src/RevocationRegistry.sol";
import {IIdentityRegistry} from "../src/interfaces/IIdentityRegistry.sol";
import {IRevocationRegistry} from "../src/interfaces/IRevocationRegistry.sol";

/// @title RedeploySepoliaHardened
/// @notice ADR-0072 migration for the NON-upgradeable Sepolia Phase-0 originals
///         (IdentityRegistry + RevocationRegistry): deploy fresh HARDENED UUPS
///         proxies and copy state so existing credentials keep verifying.
///         For each DID it re-registers reusing the SAME ML-DSA/ML-KEM pubkeys +
///         chain-operator read from the old IdentityRegistry, re-anchors the
///         current Merkle root from the old RevocationRegistry, and mirrors the
///         active/inactive flag. The CscaRegistry is already UUPS and is handled
///         separately by MigrateToRoles.
/// @dev    Single-signer where the DID's chain-operator == the broadcaster (true
///         for did:...:issuer:musnad, operator 0x1B19...). If an operator differs,
///         the root re-anchor is skipped with a loud log and must be done by that
///         operator (or by the backend's normal root-update cycle after re-point).
///         The bootstrap admin (all roles) is the broadcaster; split duties later
///         with HandoffRoles. Re-point ELABIFY_CONTRACT_ADDRESSES_FILE to the new
///         addresses + restart the issuer-backend/verifier, then Etherscan-verify
///         the two impls and the two new proxies.
///
/// Signing: `--private-key` (local) or `--unlocked --sender <owner>` via the
/// OpenBao signing shim (key never leaves the vault; ADR-0041).
///
/// Env:
///   OLD_IDENTITY    - the old Sepolia IdentityRegistry (0x8ca4...)
///   OLD_REVOCATION  - the old Sepolia RevocationRegistry (0x56CC...)
///   MIGRATE_DIDS    - comma-separated DIDs to migrate (default: the musnad issuer)
///   MIGRATE_ADMIN   - bootstrap admin/owner of the new proxies (default: msg.sender)
contract RedeploySepoliaHardened is Script {
    function run() external {
        address oldIdAddr = vm.envAddress("OLD_IDENTITY");
        address oldRevAddr = vm.envAddress("OLD_REVOCATION");
        address admin = vm.envOr("MIGRATE_ADMIN", msg.sender);

        string[] memory defaultDids = new string[](1);
        defaultDids[0] = "did:elabify:sepolia:issuer:musnad";
        string[] memory dids = vm.envOr("MIGRATE_DIDS", ",", defaultDids);

        IIdentityRegistry oldId = IIdentityRegistry(oldIdAddr);
        IRevocationRegistry oldRev = IRevocationRegistry(oldRevAddr);

        vm.startBroadcast();

        // Fresh hardened UUPS proxies; bootstrap admin gets all roles.
        address idImpl = address(new IdentityRegistry());
        IdentityRegistry newId = IdentityRegistry(
            address(new ERC1967Proxy(idImpl, abi.encodeCall(IdentityRegistry.initialize, (admin))))
        );
        address revImpl = address(new RevocationRegistry());
        RevocationRegistry newRev = RevocationRegistry(
            address(
                new ERC1967Proxy(
                    revImpl, abi.encodeCall(RevocationRegistry.initialize, (admin, address(newId)))
                )
            )
        );

        for (uint256 i = 0; i < dids.length; i++) {
            string memory did = dids[i];
            if (!oldId.isRegistered(did)) {
                console2.log("skip (not registered on old identity):", did);
                continue;
            }
            (bytes memory mlDsa, bytes memory mlKem) = oldId.getIssuerPubkey(did);
            address operator = oldId.getChainOperator(did);
            bool active = oldId.isActive(did);
            bytes32 root = oldRev.currentRoot(did);

            newId.registerIssuer(did, mlDsa, mlKem, operator);

            if (root != bytes32(0)) {
                // onlyIssuer(did): succeeds only if the operator == broadcaster.
                try newRev.updateRoot(did, root) {
                    console2.log("re-anchored current root for:", did);
                } catch {
                    console2.log("ROOT NOT re-anchored (operator != signer); re-anchor manually for:", did);
                }
            }
            if (!active) {
                newId.deactivateIssuer(did);
                console2.log("mirrored deactivated state for:", did);
            }
            console2.log("migrated issuer:", did);
        }

        vm.stopBroadcast();

        console2.log("NEW identityRegistry (proxy) :", address(newId));
        console2.log("NEW identityRegistry impl    :", idImpl);
        console2.log("NEW revocationRegistry (proxy):", address(newRev));
        console2.log("NEW revocationRegistry impl  :", revImpl);
        _write(address(newId), address(newRev), idImpl, revImpl, admin);
    }

    /// @dev Records the new addresses for re-pointing ELABIFY_CONTRACT_ADDRESSES_FILE
    ///      and for Etherscan verification. Kept out of run() for stack depth.
    function _write(address idProxy, address revProxy, address idImpl, address revImpl, address admin)
        internal
    {
        string memory path = string.concat("deployments/", vm.toString(block.chainid), "-hardened.json");
        string memory json = string.concat(
            "{\n",
            '  "chainId": ', vm.toString(block.chainid), ",\n",
            '  "identityRegistry": "', vm.toString(idProxy), '",\n',
            '  "revocationRegistry": "', vm.toString(revProxy), '",\n',
            '  "identityRegistryImpl": "', vm.toString(idImpl), '",\n',
            '  "revocationRegistryImpl": "', vm.toString(revImpl), '",\n',
            '  "bootstrapAdmin": "', vm.toString(admin), '",\n',
            '  "note": "ADR-0072 hardened redeploy; re-point ELABIFY_CONTRACT_ADDRESSES_FILE + verify on Etherscan"\n',
            "}\n"
        );
        vm.writeFile(path, json);
    }
}
