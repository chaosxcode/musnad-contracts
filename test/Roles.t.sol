// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {Test} from "forge-std/Test.sol";

import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";
import {IAccessControl} from "@openzeppelin/contracts/access/IAccessControl.sol";
import {Initializable} from "@openzeppelin/contracts-upgradeable/proxy/utils/Initializable.sol";

import {IdentityRegistry} from "../src/IdentityRegistry.sol";
import {MusnadAdminUpgradeable} from "../src/base/MusnadAdminUpgradeable.sol";
import {IdentityRegistryRolesV2} from "../src/migrations/RegistryRolesV2.sol";
import {Helpers} from "./Helpers.sol";

/// @dev Test-only proxy that permits construction with empty init data, so a live
///      pre-migration Ownable proxy can be simulated. The live Sepolia and Base
///      Sepolia proxies genuinely are in this state: deployed, initialized to
///      version 1, and not re-initialized by construction. OZ v5.6.0 closed empty
///      `_data` off on the stock ERC1967Proxy, and this is the escape hatch that
///      release documents for exactly this case. Never used outside tests.
contract UninitializedProxy is ERC1967Proxy {
    constructor(address implementation, bytes memory data)
        ERC1967Proxy(implementation, data)
    {}

    function _unsafeAllowUninitialized() internal pure override returns (bool) {
        return true;
    }
}

/// @dev ADR-0072 role model + live-proxy migration.
///      Part 1 (role matrix): writes are REGISTRAR-gated and DEFAULT_ADMIN can
///      split/rotate duties (the separation-of-duties posture).
///      Part 2 (migration): an already-deployed Ownable2Step proxy moves onto the
///      role model without bricking, granting roles to the pre-existing owner,
///      and the migration entrypoint is front-run + fresh-proxy safe and one-shot.
contract RolesTest is Test {
    // OZ ERC-7201 storage locations (see OwnableUpgradeable / Initializable).
    bytes32 internal constant OWNABLE_SLOT =
        0x9016d09d72d40fdae2fd8ceac6b6234c7706214fd39c1cd1e609a0528c199300;
    bytes32 internal constant INITIALIZABLE_SLOT =
        0xf0c57e16840df040f15088dc2f81fe391c3923bec73e23a9662efc9c229c6a00;

    address internal admin = address(0xA11CE);
    address internal registrar = address(0x9EA2);
    address internal stranger = address(0xDEAD);
    address internal operator = address(0xB0B);
    address internal legacyOwner = address(0x0FDA);

    string internal constant DID = "did:elabify:sepolia:issuer:musnad";

    IdentityRegistry internal idReg;

    function setUp() public {
        idReg = Helpers.deployIdentityRegistry(admin);
    }

    // ───────────── Part 1: role matrix ─────────────

    function test_registrar_role_gates_registration() public {
        bytes32 registrarRole = idReg.REGISTRAR_ROLE();
        // A non-registrar cannot register.
        vm.prank(stranger);
        vm.expectRevert(
            abi.encodeWithSelector(IAccessControl.AccessControlUnauthorizedAccount.selector, stranger, registrarRole)
        );
        idReg.registerIssuer(DID, Helpers.fakeMlDsaPubkey(1), Helpers.fakeMlKemPubkey(1), operator);
    }

    function test_default_admin_can_delegate_and_revoke_registrar() public {
        bytes32 registrarRole = idReg.REGISTRAR_ROLE();

        // DEFAULT_ADMIN delegates REGISTRAR to a dedicated issuer-ops key...
        vm.prank(admin);
        idReg.grantRole(registrarRole, registrar);
        vm.prank(registrar);
        idReg.registerIssuer(DID, Helpers.fakeMlDsaPubkey(1), Helpers.fakeMlKemPubkey(1), operator);
        assertTrue(idReg.isRegistered(DID));

        // ...and can revoke the bootstrap admin's own REGISTRAR (separation of duties).
        vm.prank(admin);
        idReg.revokeRole(registrarRole, admin);
        vm.prank(admin);
        vm.expectRevert(
            abi.encodeWithSelector(IAccessControl.AccessControlUnauthorizedAccount.selector, admin, registrarRole)
        );
        idReg.registerIssuer("did:elabify:sepolia:issuer:other", Helpers.fakeMlDsaPubkey(2), Helpers.fakeMlKemPubkey(2), operator);
    }

    function test_non_admin_cannot_grant_roles() public {
        bytes32 registrarRole = idReg.REGISTRAR_ROLE();
        bytes32 adminRole = idReg.DEFAULT_ADMIN_ROLE();
        vm.prank(stranger);
        vm.expectRevert(
            abi.encodeWithSelector(IAccessControl.AccessControlUnauthorizedAccount.selector, stranger, adminRole)
        );
        idReg.grantRole(registrarRole, stranger);
    }

    // ───────────── Part 2: live-proxy migration ─────────────

    /// @dev Simulate a live Ownable2Step proxy: a proxy already at initialized
    ///      version 1 with the legacy Ownable owner slot populated, upgraded to
    ///      the RolesV2 impl. `migrateToRoles` must grant all roles to that owner.
    function _deploySimulatedLegacyProxy(address ownerSlotValue)
        internal
        returns (IdentityRegistryRolesV2 proxy)
    {
        IdentityRegistryRolesV2 impl = new IdentityRegistryRolesV2();
        // Empty init data: the proxy's Initializable/Ownable storage is untouched
        // by construction, so we can set it to mirror a live v1 Ownable proxy.
        // OZ v5.6.0 made the stock ERC1967Proxy constructor revert
        // ERC1967ProxyUninitialized() on empty _data, so the simulation needs the
        // documented opt-out. Test-only: every production construction site passes
        // real init calldata and is unaffected.
        ERC1967Proxy p = new UninitializedProxy(address(impl), "");
        proxy = IdentityRegistryRolesV2(address(p));
        // Legacy state: initialized == 1, Ownable._owner == ownerSlotValue.
        vm.store(address(p), INITIALIZABLE_SLOT, bytes32(uint256(1)));
        vm.store(address(p), OWNABLE_SLOT, bytes32(uint256(uint160(ownerSlotValue))));
    }

    function test_migrateToRoles_grants_all_roles_to_legacy_owner() public {
        IdentityRegistryRolesV2 proxy = _deploySimulatedLegacyProxy(legacyOwner);

        proxy.migrateToRoles(); // callable by anyone; grants to the stored owner

        assertTrue(proxy.hasRole(proxy.DEFAULT_ADMIN_ROLE(), legacyOwner));
        assertTrue(proxy.hasRole(proxy.UPGRADER_ROLE(), legacyOwner));
        assertTrue(proxy.hasRole(proxy.PAUSER_ROLE(), legacyOwner));
        assertTrue(proxy.hasRole(proxy.REGISTRAR_ROLE(), legacyOwner));
        // The caller (this test contract) gains nothing.
        assertFalse(proxy.hasRole(proxy.DEFAULT_ADMIN_ROLE(), address(this)));
    }

    function test_migrateToRoles_is_one_shot() public {
        IdentityRegistryRolesV2 proxy = _deploySimulatedLegacyProxy(legacyOwner);
        proxy.migrateToRoles();
        vm.expectRevert(Initializable.InvalidInitialization.selector);
        proxy.migrateToRoles();
    }

    function test_migrateToRoles_reverts_on_fresh_proxy_with_no_legacy_owner() public {
        // Owner slot left zero => cannot be abused to seize a fresh proxy.
        IdentityRegistryRolesV2 proxy = _deploySimulatedLegacyProxy(address(0));
        vm.expectRevert(MusnadAdminUpgradeable.ZeroAddress.selector);
        proxy.migrateToRoles();
    }

    function test_post_migration_upgrade_requires_upgrader_role() public {
        IdentityRegistryRolesV2 proxy = _deploySimulatedLegacyProxy(legacyOwner);
        proxy.migrateToRoles();

        // A stranger cannot upgrade; the legacy owner (now UPGRADER) can.
        IdentityRegistry fresh = new IdentityRegistry();
        bytes32 upgraderRole = proxy.UPGRADER_ROLE();
        vm.prank(stranger);
        vm.expectRevert(
            abi.encodeWithSelector(IAccessControl.AccessControlUnauthorizedAccount.selector, stranger, upgraderRole)
        );
        proxy.upgradeToAndCall(address(fresh), "");

        vm.prank(legacyOwner);
        proxy.upgradeToAndCall(address(fresh), "");
    }
}
