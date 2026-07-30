// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {Script} from "forge-std/Script.sol";
import {IdentityRegistry} from "../src/IdentityRegistry.sol";

/// @title RegisterIssuer
/// @notice Phase 0 post-deploy bootstrap. Registers the pilot issuer DID
///         against the deployed IdentityRegistry so the issuer-backend can
///         start anchoring credential roots immediately.
///
/// Run after `make deploy-sepolia`:
///
///   PRIVATE_KEY=0x...                                          \
///   SEPOLIA_RPC_URL=https://ethereum-sepolia-rpc.publicnode.com     \
///   IDENTITY_REGISTRY=0x...                                    \
///   ISSUER_DID=did:elabify:sepolia:issuer:musnad         \
///   ML_DSA_PUBKEY=0x... (1952 bytes hex)                       \
///   ML_KEM_PUBKEY=0x... (1184 bytes hex)                       \
///   CHAIN_OPERATOR=0x... (20-byte EOA the issuer signs txs from) \
///   forge script script/RegisterIssuer.s.sol:RegisterIssuer    \
///       --rpc-url $SEPOLIA_RPC_URL --broadcast
///
/// PILOT-ONLY (Phase 0): single-EOA owner registers a single issuer.
/// Replaced by multisig-gated registration ceremony in M3 proper per ADR-0019.
contract RegisterIssuer is Script {
    function run() external {
        uint256 ownerKey = vm.envUint("PRIVATE_KEY");
        address registryAddr = vm.envAddress("IDENTITY_REGISTRY");
        string memory did = vm.envString("ISSUER_DID");
        bytes memory mlDsaPubkey = vm.envBytes("ML_DSA_PUBKEY");
        bytes memory mlKemPubkey = vm.envBytes("ML_KEM_PUBKEY");
        address chainOperator = vm.envAddress("CHAIN_OPERATOR");

        IdentityRegistry reg = IdentityRegistry(registryAddr);

        vm.startBroadcast(ownerKey);
        reg.registerIssuer(did, mlDsaPubkey, mlKemPubkey, chainOperator);
        vm.stopBroadcast();
    }
}
