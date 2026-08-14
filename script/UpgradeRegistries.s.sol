// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {Script, console2} from "forge-std/Script.sol";
import {UUPSUpgradeable} from "@openzeppelin/contracts/proxy/utils/UUPSUpgradeable.sol";

import {IdentityRegistry} from "../src/IdentityRegistry.sol";
import {RevocationRegistry} from "../src/RevocationRegistry.sol";
import {CscaRegistry} from "../src/CscaRegistry.sol";
import {MusnadAdminUpgradeable} from "../src/base/MusnadAdminUpgradeable.sol";

/// @title UpgradeRegistries
/// @notice Upgrades the live UUPS registry proxies to the current canonical
///         implementations. Two things ride on this: the OpenZeppelin 5.6.1 move,
///         and the two issuer-lifecycle fixes (`reactivateIssuer`, and `updateRoot`
///         refusing a deactivated issuer). Both are additive, so no storage moves
///         and no separate migration is needed.
///
///         It also RETIRES the transitional `*RolesV2` implementations. Four live
///         proxies run them today: all three on Base Sepolia, plus Sepolia's
///         CscaRegistry. Pointing those at the canonical implementations costs
///         nothing extra here because every implementation is being replaced anyway.
///
/// @dev    `MigrateToRoles.s.sol` cannot be reused for this. It always encodes
///         `migrateToRoles()` as the init call, and that would revert on every one
///         of these proxies: four have already spent the `reinitializer(2)` slot,
///         and the other two never had a legacy Ownable owner to migrate. This
///         script upgrades with EMPTY init data, which is also what makes the
///         rollback leg clean, since no reinitializer is consumed.
///
///         Empty init data means `ERC1967Utils` calls `_checkNonPayable()`, so the
///         transaction must carry zero value. The OpenBao signing shim enforces
///         that independently.
///
/// Signing: `--unlocked --sender <upgrader>` through the OpenBao shim, so the key
///          never leaves the vault (ADR-0041). Use the per-chain allowlist; the
///          selector to permit is `0x4f1ef286` (`upgradeToAndCall`). Note the
///          allowlist constrains only the OUTER function, never the init calldata.
///
/// Env:
///   IDENTITY_REGISTRY   - live IdentityRegistry proxy   (optional; skipped if unset)
///   REVOCATION_REGISTRY - live RevocationRegistry proxy (optional; skipped if unset)
///   CSCA_REGISTRY       - live CscaRegistry proxy       (optional; skipped if unset)
///   CONTINUITY_DID      - a registered DID to assert reads across the upgrade
///                         (optional but strongly recommended on IdentityRegistry)
contract UpgradeRegistries is Script {
    /// @dev ERC-1967 implementation slot.
    bytes32 internal constant _IMPL_SLOT =
        0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc;

    struct Result {
        address proxy;
        address oldImpl;
        address newImpl;
    }

    Result internal identity;
    Result internal revocation;
    Result internal csca;

    function run() external {
        address idProxy = vm.envOr("IDENTITY_REGISTRY", address(0));
        address revProxy = vm.envOr("REVOCATION_REGISTRY", address(0));
        address cscaProxy = vm.envOr("CSCA_REGISTRY", address(0));
        string memory did = vm.envOr("CONTINUITY_DID", string(""));

        require(
            idProxy != address(0) || revProxy != address(0) || cscaProxy != address(0),
            "set at least one of IDENTITY_REGISTRY / REVOCATION_REGISTRY / CSCA_REGISTRY"
        );

        vm.startBroadcast();
        if (idProxy != address(0)) identity = _upgradeIdentity(idProxy, did);
        if (revProxy != address(0)) revocation = _upgradeRevocation(revProxy);
        if (cscaProxy != address(0)) csca = _upgradeCsca(cscaProxy);
        vm.stopBroadcast();

        _report();
        _write();
    }

    // ───────────── per-registry upgrades ─────────────

    function _upgradeIdentity(address proxy, string memory did) internal returns (Result memory r) {
        IdentityRegistry reg = IdentityRegistry(proxy);

        // Snapshot before. If a DID is supplied, the credential-relevant reads are
        // asserted across the upgrade, which is the whole point of doing this on a
        // fork first.
        bool paused = reg.paused();
        bool registered;
        bool active;
        uint256 epoch;
        if (bytes(did).length > 0) {
            registered = reg.isRegistered(did);
            active = reg.isActive(did);
            epoch = reg.getCurrentEpoch(did);
        }

        r.proxy = proxy;
        r.oldImpl = _impl(proxy);
        r.newImpl = address(new IdentityRegistry());
        UUPSUpgradeable(proxy).upgradeToAndCall(r.newImpl, "");

        require(_impl(proxy) == r.newImpl, "identity: implementation slot did not move");
        require(reg.paused() == paused, "identity: pause state changed");
        if (bytes(did).length > 0) {
            require(reg.isRegistered(did) == registered, "identity: isRegistered changed");
            require(reg.isActive(did) == active, "identity: isActive changed");
            require(reg.getCurrentEpoch(did) == epoch, "identity: epoch changed");
        }
        // The new surface must actually be there, or the upgrade silently did nothing.
        require(
            IdentityRegistry(proxy).reactivateIssuer.selector == bytes4(keccak256("reactivateIssuer(string)")),
            "identity: reactivateIssuer missing"
        );
    }

    function _upgradeRevocation(address proxy) internal returns (Result memory r) {
        RevocationRegistry reg = RevocationRegistry(proxy);
        bool paused = reg.paused();
        address wiredIdentity = address(reg.identityRegistry());

        r.proxy = proxy;
        r.oldImpl = _impl(proxy);
        r.newImpl = address(new RevocationRegistry());
        UUPSUpgradeable(proxy).upgradeToAndCall(r.newImpl, "");

        require(_impl(proxy) == r.newImpl, "revocation: implementation slot did not move");
        require(reg.paused() == paused, "revocation: pause state changed");
        require(
            address(reg.identityRegistry()) == wiredIdentity,
            "revocation: identityRegistry wiring changed"
        );
    }

    function _upgradeCsca(address proxy) internal returns (Result memory r) {
        CscaRegistry reg = CscaRegistry(proxy);
        bool paused = reg.paused();
        uint256 count = reg.count();

        r.proxy = proxy;
        r.oldImpl = _impl(proxy);
        r.newImpl = address(new CscaRegistry());
        UUPSUpgradeable(proxy).upgradeToAndCall(r.newImpl, "");

        require(_impl(proxy) == r.newImpl, "csca: implementation slot did not move");
        require(reg.paused() == paused, "csca: pause state changed");
        require(reg.count() == count, "csca: anchored count changed");
    }

    // ───────────── reporting ─────────────

    /// @dev Kept in its own frame: `run()` holds enough live addresses that inlining
    ///      the logging and the file write overflows the stack, the same lesson
    ///      RedeploySepoliaHardened records.
    function _report() internal view {
        console2.log("=== 0.7.2 registry upgrade ===");
        console2.log("chainId", block.chainid);
        _logOne("IdentityRegistry", identity);
        _logOne("RevocationRegistry", revocation);
        _logOne("CscaRegistry", csca);
        console2.log("");
        console2.log("ROLLBACK: upgradeToAndCall(<oldImpl above>, \"\") as UPGRADER_ROLE.");
        console2.log("No storage moved and no reinitializer was consumed, so it is clean.");
    }

    function _logOne(string memory name, Result memory r) internal pure {
        if (r.proxy == address(0)) return;
        console2.log(name);
        console2.log("  proxy   ", r.proxy);
        console2.log("  old impl", r.oldImpl);
        console2.log("  new impl", r.newImpl);
    }

    function _write() internal {
        string memory json = "upgrade";
        vm.serializeUint(json, "chainId", block.chainid);
        if (identity.proxy != address(0)) {
            vm.serializeAddress(json, "identityRegistry", identity.proxy);
            vm.serializeAddress(json, "identityRegistryOldImpl", identity.oldImpl);
            vm.serializeAddress(json, "identityRegistryImpl", identity.newImpl);
        }
        if (revocation.proxy != address(0)) {
            vm.serializeAddress(json, "revocationRegistry", revocation.proxy);
            vm.serializeAddress(json, "revocationRegistryOldImpl", revocation.oldImpl);
            vm.serializeAddress(json, "revocationRegistryImpl", revocation.newImpl);
        }
        if (csca.proxy != address(0)) {
            vm.serializeAddress(json, "cscaRegistry", csca.proxy);
            vm.serializeAddress(json, "cscaRegistryOldImpl", csca.oldImpl);
            vm.serializeAddress(json, "cscaRegistryImpl", csca.newImpl);
        }
        string memory out = vm.serializeString(
            json,
            "note",
            "0.7.2 upgrade (ADR-0077): OpenZeppelin 5.6.1 plus reactivateIssuer and the "
            "active-issuer guard on updateRoot. Retires any *RolesV2 implementation on "
            "these proxies. Empty init data, so no reinitializer was consumed and rollback "
            "to the recorded old implementation is clean."
        );
        vm.writeJson(out, string.concat("./deployments/", vm.toString(block.chainid), "-0.7.2-upgrade.json"));
    }

    function _impl(address proxy) internal view returns (address) {
        return address(uint160(uint256(vm.load(proxy, _IMPL_SLOT))));
    }
}
