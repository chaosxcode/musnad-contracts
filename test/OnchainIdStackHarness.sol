// SPDX-License-Identifier: GPL-3.0
pragma solidity 0.8.17; // same unit as the Tokeny contracts it deploys

import {Identity} from "@onchain-id/solidity/contracts/Identity.sol";
import {ImplementationAuthority} from "@onchain-id/solidity/contracts/proxy/ImplementationAuthority.sol";
import {IdFactory} from "@onchain-id/solidity/contracts/factory/IdFactory.sol";
import {ClaimIssuer} from "@onchain-id/solidity/contracts/ClaimIssuer.sol";
import {IClaimIssuer} from "@onchain-id/solidity/contracts/interface/IClaimIssuer.sol";
import {IIdentity} from "@onchain-id/solidity/contracts/interface/IIdentity.sol";

import {ClaimTopicsRegistry} from "@erc3643/registry/implementation/ClaimTopicsRegistry.sol";
import {TrustedIssuersRegistry} from "@erc3643/registry/implementation/TrustedIssuersRegistry.sol";
import {IdentityRegistryStorage} from "@erc3643/registry/implementation/IdentityRegistryStorage.sol";
import {IdentityRegistry} from "@erc3643/registry/implementation/IdentityRegistry.sol";

/// @notice Test harness that stands up the full ONCHAINID + ERC-3643 (T-REX) stack in one 0.8.17
///         compilation unit and exposes the addresses. Deployed by the ^0.8.26 gate test via
///         `deployCode` (this contract has a unique name, so it dodges the artifact-name
///         collision between our src/IdentityRegistry.sol and Tokeny's IdentityRegistry.sol).
///         It mirrors script/DeployOnchainIdStack.s.sol; keep the two wiring sequences in sync.
contract OnchainIdStackHarness {
    IdFactory public factory;
    IdentityRegistry public identityRegistry;
    ClaimIssuer public claimIssuer;
    uint256 public topic;

    /// @param issuerKey the verifier's claim-signing key (ClaimIssuer management key)
    /// @param _topic    the personhood+clean claim topic
    /// @param agent     the address allowed to registerIdentity (the verifier)
    constructor(address issuerKey, uint256 _topic, address agent) {
        topic = _topic;

        Identity identityImpl = new Identity(address(this), true); // isLibrary
        ImplementationAuthority ia = new ImplementationAuthority(address(identityImpl));
        factory = new IdFactory(address(ia));

        ClaimTopicsRegistry topics = new ClaimTopicsRegistry();
        topics.init();
        topics.addClaimTopic(_topic);

        TrustedIssuersRegistry trusted = new TrustedIssuersRegistry();
        trusted.init();

        IdentityRegistryStorage store = new IdentityRegistryStorage();
        store.init();

        identityRegistry = new IdentityRegistry();
        identityRegistry.init(address(trusted), address(topics), address(store));
        store.bindIdentityRegistry(address(identityRegistry)); // this also grants IR the agent role on storage
        identityRegistry.addAgent(agent);
        identityRegistry.addAgent(address(this)); // harness registers in provisionIdentity()

        claimIssuer = new ClaimIssuer(issuerKey);
        uint256[] memory t = new uint256[](1);
        t[0] = _topic;
        trusted.addTrustedIssuer(IClaimIssuer(address(claimIssuer)), t);
    }

    /// @notice Deploy + register a user's ONCHAINID (no claim yet). Returns the identity address.
    function provisionIdentity(address user, uint16 country) external returns (address id) {
        id = factory.createIdentity(user, _salt(user));
        identityRegistry.registerIdentity(user, IIdentity(id), country);
    }

    function _salt(address user) internal pure returns (string memory) {
        return string(abi.encodePacked("musnad-", user));
    }
}
