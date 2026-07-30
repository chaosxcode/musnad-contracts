// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {Test} from "forge-std/Test.sol";

import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";
import {UUPSUpgradeable} from "@openzeppelin/contracts-upgradeable/proxy/utils/UUPSUpgradeable.sol";
import {Initializable} from "@openzeppelin/contracts-upgradeable/proxy/utils/Initializable.sol";
import {IAccessControl} from "@openzeppelin/contracts/access/IAccessControl.sol";

import {IdentityRegistry} from "../src/IdentityRegistry.sol";
import {RevocationRegistry} from "../src/RevocationRegistry.sol";
import {IIdentityRegistry} from "../src/interfaces/IIdentityRegistry.sol";
import {IRevocationRegistry} from "../src/interfaces/IRevocationRegistry.sol";
import {Helpers} from "./Helpers.sol";

/// @dev A V2 implementation used only to prove an upgrade preserves state and
///      adds behavior. Keeps the exact storage layout of IdentityRegistry
///      (inherits it) and appends one new function.
contract IdentityRegistryV2 is IdentityRegistry {
    function version() external pure returns (string memory) {
        return "v2";
    }
}

/// @dev Tests the UUPS upgrade machinery added in ADR-0041: initialization
///      cannot be re-run, only the owner may upgrade, and an upgrade preserves
///      all prior storage while exposing the new implementation's behavior.
contract UpgradeableTest is Test {
    address internal owner = address(0xA11CE);
    address internal stranger = address(0xDEAD);
    address internal operator = address(0xB0B);

    string internal constant ISSUER = "did:elabify:sepolia:issuer:musnad";

    IdentityRegistry internal idReg;
    RevocationRegistry internal revReg;

    function setUp() public {
        idReg = Helpers.deployIdentityRegistry(owner);
        revReg = Helpers.deployRevocationRegistry(owner, address(idReg));
    }

    function test_admin_roles_initialized() public view {
        assertTrue(idReg.hasRole(idReg.DEFAULT_ADMIN_ROLE(), owner));
        assertTrue(idReg.hasRole(idReg.UPGRADER_ROLE(), owner));
        assertTrue(revReg.hasRole(revReg.DEFAULT_ADMIN_ROLE(), owner));
        assertEq(address(revReg.identityRegistry()), address(idReg));
    }

    function test_initialize_cannot_be_called_twice() public {
        vm.expectRevert(Initializable.InvalidInitialization.selector);
        idReg.initialize(stranger);

        vm.expectRevert(Initializable.InvalidInitialization.selector);
        revReg.initialize(stranger, address(idReg));
    }

    function test_implementation_is_locked() public {
        // The implementation behind the proxy must have initializers disabled.
        IdentityRegistry impl = new IdentityRegistry();
        vm.expectRevert(Initializable.InvalidInitialization.selector);
        impl.initialize(owner);
    }

    function test_only_upgrader_can_upgrade() public {
        IdentityRegistryV2 v2 = new IdentityRegistryV2();
        // Read the role BEFORE pranking: an external call here would otherwise
        // consume the prank before `upgradeToAndCall`.
        bytes32 upgraderRole = idReg.UPGRADER_ROLE();
        vm.prank(stranger);
        vm.expectRevert(
            abi.encodeWithSelector(
                IAccessControl.AccessControlUnauthorizedAccount.selector, stranger, upgraderRole
            )
        );
        UUPSUpgradeable(address(idReg)).upgradeToAndCall(address(v2), "");
    }

    function test_upgrade_preserves_state_and_adds_behavior() public {
        // Seed state under the V1 implementation.
        vm.prank(owner);
        idReg.registerIssuer(ISSUER, Helpers.fakeMlDsaPubkey(1), Helpers.fakeMlKemPubkey(1), operator);
        assertTrue(idReg.isRegistered(ISSUER));
        assertEq(idReg.getChainOperator(ISSUER), operator);

        // Upgrade to V2.
        IdentityRegistryV2 v2 = new IdentityRegistryV2();
        vm.prank(owner);
        UUPSUpgradeable(address(idReg)).upgradeToAndCall(address(v2), "");

        // State survives the upgrade...
        assertTrue(idReg.isRegistered(ISSUER));
        assertEq(idReg.getChainOperator(ISSUER), operator);
        assertTrue(idReg.hasRole(idReg.DEFAULT_ADMIN_ROLE(), owner));
        // ...and the new behavior is live.
        assertEq(IdentityRegistryV2(address(idReg)).version(), "v2");
    }

    function test_revocation_upgrade_preserves_roots() public {
        vm.prank(owner);
        idReg.registerIssuer(ISSUER, Helpers.fakeMlDsaPubkey(1), Helpers.fakeMlKemPubkey(1), operator);

        vm.warp(1_000);
        vm.prank(operator);
        revReg.updateRoot(ISSUER, bytes32(uint256(0xBEEF)));
        assertEq(revReg.currentRoot(ISSUER), bytes32(uint256(0xBEEF)));

        // Upgrade RevocationRegistry to a no-op V2 (same code, fresh impl).
        RevocationRegistry v2 = new RevocationRegistry();
        vm.prank(owner);
        UUPSUpgradeable(address(revReg)).upgradeToAndCall(address(v2), "");

        // The anchored root and the identity-registry wiring both persist.
        assertEq(revReg.currentRoot(ISSUER), bytes32(uint256(0xBEEF)));
        assertEq(address(revReg.identityRegistry()), address(idReg));
    }
}
