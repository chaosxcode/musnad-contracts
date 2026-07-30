// SPDX-License-Identifier: GPL-3.0
pragma solidity 0.8.17; // matches ONCHAINID + ERC-3643 (Tokeny) contracts

import {Script, console2} from "forge-std/Script.sol";

import {Identity} from "@onchain-id/solidity/contracts/Identity.sol";
import {ImplementationAuthority} from "@onchain-id/solidity/contracts/proxy/ImplementationAuthority.sol";
import {IdFactory} from "@onchain-id/solidity/contracts/factory/IdFactory.sol";
import {ClaimIssuer} from "@onchain-id/solidity/contracts/ClaimIssuer.sol";
import {IClaimIssuer} from "@onchain-id/solidity/contracts/interface/IClaimIssuer.sol";

import {ClaimTopicsRegistry} from "@erc3643/registry/implementation/ClaimTopicsRegistry.sol";
import {TrustedIssuersRegistry} from "@erc3643/registry/implementation/TrustedIssuersRegistry.sol";
import {IdentityRegistryStorage} from "@erc3643/registry/implementation/IdentityRegistryStorage.sol";
import {IdentityRegistry} from "@erc3643/registry/implementation/IdentityRegistry.sol";

// The T-REX beacon upgrade primitives (ADR-0058): registries run behind these proxies, all
// delegating to the single TREXImplementationAuthority, so the whole stack is upgraded with one
// addAndUseTREXVersion call and the proxy addresses (which OnchainIdAccessGate reads) never change.
import {Token} from "@erc3643/token/Token.sol";
import {ModularCompliance} from "@erc3643/compliance/modular/ModularCompliance.sol";
import {TREXImplementationAuthority} from "@erc3643/proxy/authority/TREXImplementationAuthority.sol";
import {ITREXImplementationAuthority} from "@erc3643/proxy/authority/ITREXImplementationAuthority.sol";
import {ClaimTopicsRegistryProxy} from "@erc3643/proxy/ClaimTopicsRegistryProxy.sol";
import {TrustedIssuersRegistryProxy} from "@erc3643/proxy/TrustedIssuersRegistryProxy.sol";
import {IdentityRegistryStorageProxy} from "@erc3643/proxy/IdentityRegistryStorageProxy.sol";
import {IdentityRegistryProxy} from "@erc3643/proxy/IdentityRegistryProxy.sol";

/// @notice Deploys the UPGRADEABLE ONCHAINID + ERC-3643 (Tokeny T-REX) identity stack that backs the
///         Access Issuer (ADR-0058). This is the authoritative reference the issuer-backend
///         deployment worker mirrors in TypeScript; it also exists so `forge build` compiles the
///         proxy + authority + Token + ModularCompliance artifacts the backend pins.
///
///         Upgrade model: the four registries sit behind Tokeny proxy contracts that delegate to a
///         single TREXImplementationAuthority. Upgrading = one owner call
///         `addAndUseTREXVersion(nextVersion, {new impls})`; the proxy addresses never change, so
///         `OnchainIdAccessGate` (deployed separately, 0.8.26) keeps pointing at the stable
///         IdentityRegistry proxy. The authority's version rule requires all six T-REX impls, so a
///         Token + ModularCompliance impl are deployed as well even though this access-only stack
///         never uses them.
///
///         The operator key holds every role (IdFactory owner, IdentityRegistry agent, ClaimIssuer
///         management key, and TREXImplementationAuthority owner).
///
/// Env:
///   CLAIM_TOPIC          - uint256 topic id (optional; default keccak256("MUSNAD.VERIFIED_HUMAN_NOT_SANCTIONED"))
///   CLAIM_ISSUER_KEY     - the operator's OpenBao secp256k1 EVM address (owner/agent/issuer).
///   IDENTITY_AGENT       - override for the registry agent (defaults to CLAIM_ISSUER_KEY).
contract DeployOnchainIdStack is Script {
    // Split into helpers to keep the stack shallow (viaIR is deliberately NOT enabled globally: it
    // would change the pinned bytecode of every other contract).
    function run() external {
        uint256 claimTopic = vm.envOr(
            "CLAIM_TOPIC", uint256(keccak256("MUSNAD.VERIFIED_HUMAN_NOT_SANCTIONED"))
        );
        address claimIssuerKey = vm.envAddress("CLAIM_ISSUER_KEY");
        address agent = vm.envOr("IDENTITY_AGENT", claimIssuerKey);

        vm.startBroadcast();
        address ia = _deployAuthority();
        (address ctrProxy, address tirProxy, address irProxy) = _deployProxies(ia, claimTopic, agent);
        address idFactory = _deployFactory(claimIssuerKey);
        _trustClaimIssuer(tirProxy, claimIssuerKey, claimTopic);
        vm.stopBroadcast();

        console2.log("== ONCHAINID / ERC-3643 upgradeable stack (v1.0.0) ==");
        console2.log("TREXImplementationAuthority:", ia);
        console2.log("IdentityRegistry (proxy)   :", irProxy);
        console2.log("ClaimTopicsRegistry (proxy):", ctrProxy);
        console2.log("TrustedIssuersReg (proxy)  :", tirProxy);
        console2.log("IdFactory                  :", idFactory);
        console2.log("operator (owner/agent/issuer):", claimIssuerKey);
        console2.log("-> set POOL_ACCESS_GATE to a new OnchainIdAccessGate(IdentityRegistry proxy)");
    }

    /// Deploy the six T-REX impls (Token + ModularCompliance are dead-weight the version rule
    /// requires) and the reference authority, seeded with version 1.0.0.
    function _deployAuthority() internal returns (address) {
        TREXImplementationAuthority ia = new TREXImplementationAuthority(true, address(0), address(0));
        ia.addAndUseTREXVersion(
            ITREXImplementationAuthority.Version(1, 0, 0),
            ITREXImplementationAuthority.TREXContracts({
                tokenImplementation: address(new Token()),
                ctrImplementation: address(new ClaimTopicsRegistry()),
                irImplementation: address(new IdentityRegistry()),
                irsImplementation: address(new IdentityRegistryStorage()),
                tirImplementation: address(new TrustedIssuersRegistry()),
                mcImplementation: address(new ModularCompliance())
            })
        );
        return address(ia);
    }

    /// Deploy the registry proxies (STABLE addresses) and wire storage <-> registry + agent, all
    /// through the proxies. ctr/tir/irs first (the IR proxy init takes their proxy addresses).
    function _deployProxies(address ia, uint256 claimTopic, address agent)
        internal
        returns (address ctrProxy, address tirProxy, address irProxy)
    {
        ctrProxy = address(new ClaimTopicsRegistryProxy(ia));
        tirProxy = address(new TrustedIssuersRegistryProxy(ia));
        address irsProxy = address(new IdentityRegistryStorageProxy(ia));
        irProxy = address(new IdentityRegistryProxy(ia, tirProxy, ctrProxy, irsProxy));

        IdentityRegistryStorage(irsProxy).bindIdentityRegistry(irProxy);
        IdentityRegistry(irProxy).addAgent(agent);
        ClaimTopicsRegistry(ctrProxy).addClaimTopic(claimTopic);
    }

    /// ONCHAINID factory (per-user identities). Identity logic is upgradeable via the onchain-id
    /// ImplementationAuthority; the factory is handed to the operator key.
    function _deployFactory(address claimIssuerKey) internal returns (address) {
        Identity identityImpl = new Identity(msg.sender, true); // isLibrary = true
        ImplementationAuthority oidIA = new ImplementationAuthority(address(identityImpl));
        IdFactory idFactory = new IdFactory(address(oidIA));
        idFactory.transferOwnership(claimIssuerKey);
        return address(idFactory);
    }

    /// Deploy the Musnad ClaimIssuer and trust it for the topic via the TrustedIssuersRegistry proxy.
    function _trustClaimIssuer(address tirProxy, address claimIssuerKey, uint256 claimTopic) internal {
        ClaimIssuer claimIssuer = new ClaimIssuer(claimIssuerKey);
        uint256[] memory topics = new uint256[](1);
        topics[0] = claimTopic;
        TrustedIssuersRegistry(tirProxy).addTrustedIssuer(IClaimIssuer(address(claimIssuer)), topics);
    }
}
