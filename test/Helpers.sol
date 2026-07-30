// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";

import {IdentityRegistry} from "../src/IdentityRegistry.sol";
import {RevocationRegistry} from "../src/RevocationRegistry.sol";
import {CscaRegistry} from "../src/CscaRegistry.sol";

/// @dev Shared test helpers. Generates dummy ML-DSA / ML-KEM pubkeys of the
///      exact required length, and deploys the UUPS proxies the way Deploy.s.sol
///      does so tests exercise the real (proxied) contracts (ADR-0041).
library Helpers {
    /// Deploy IdentityRegistry behind an ERC1967 proxy, initialized to `owner`.
    function deployIdentityRegistry(address owner) internal returns (IdentityRegistry) {
        IdentityRegistry impl = new IdentityRegistry();
        ERC1967Proxy proxy = new ERC1967Proxy(
            address(impl),
            abi.encodeCall(IdentityRegistry.initialize, (owner))
        );
        return IdentityRegistry(address(proxy));
    }

    /// Deploy RevocationRegistry behind an ERC1967 proxy, initialized to
    /// (`owner`, `identityRegistry`).
    function deployRevocationRegistry(address owner, address identityRegistry)
        internal
        returns (RevocationRegistry)
    {
        RevocationRegistry impl = new RevocationRegistry();
        ERC1967Proxy proxy = new ERC1967Proxy(
            address(impl),
            abi.encodeCall(RevocationRegistry.initialize, (owner, identityRegistry))
        );
        return RevocationRegistry(address(proxy));
    }

    /// Deploy CscaRegistry behind an ERC1967 proxy, initialized to `owner`
    /// (ADR-0050). Optional + passport-gated in production.
    function deployCscaRegistry(address owner) internal returns (CscaRegistry) {
        CscaRegistry impl = new CscaRegistry();
        ERC1967Proxy proxy = new ERC1967Proxy(
            address(impl),
            abi.encodeCall(CscaRegistry.initialize, (owner))
        );
        return CscaRegistry(address(proxy));
    }

    function fakeMlDsaPubkey(uint8 seed) internal pure returns (bytes memory) {
        bytes memory b = new bytes(1952);
        for (uint256 i = 0; i < 1952; i++) {
            b[i] = bytes1(uint8((uint256(seed) + i) & 0xff));
        }
        return b;
    }

    function fakeMlKemPubkey(uint8 seed) internal pure returns (bytes memory) {
        bytes memory b = new bytes(1184);
        for (uint256 i = 0; i < 1184; i++) {
            b[i] = bytes1(uint8((uint256(seed) + i + 7) & 0xff));
        }
        return b;
    }
}
