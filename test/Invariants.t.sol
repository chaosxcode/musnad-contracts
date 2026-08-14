// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {Test} from "forge-std/Test.sol";

import {UUPSUpgradeable} from "@openzeppelin/contracts/proxy/utils/UUPSUpgradeable.sol";

import {IdentityRegistry} from "../src/IdentityRegistry.sol";
import {PoolAccessRegistry} from "../src/PoolAccessRegistry.sol";
import {Helpers} from "./Helpers.sol";

/// @dev Drives valid, role-authorized operations against IdentityRegistry so the
///      invariant runner explores realistic states. Tracks a ghost list of
///      successfully registered DIDs. Unauthorized / invalid calls that revert are
///      swallowed (they simply don't change state).
contract IdentityRegistryHandler is Test {
    IdentityRegistry public reg;
    address internal admin;

    // Precomputed once: regenerating 1952-byte pubkeys per fuzz call is far too
    // slow. The invariants care about registration/epoch state, not key contents.
    bytes internal dsa;
    bytes internal kem;

    string[] public dids;
    mapping(string => bool) internal seen;

    constructor(IdentityRegistry _reg, address _admin) {
        reg = _reg;
        admin = _admin;
        dsa = Helpers.fakeMlDsaPubkey(1);
        kem = Helpers.fakeMlKemPubkey(1);
    }

    function register(uint256 didSeed, address op) public {
        if (op == address(0)) op = address(0x1234);
        string memory did = string(abi.encodePacked("did:test:", vm.toString(didSeed % 20)));
        if (seen[did]) return;
        vm.prank(admin);
        try reg.registerIssuer(did, dsa, kem, op) {
            seen[did] = true;
            dids.push(did);
        } catch {}
    }

    function rotate(uint256 idx) public {
        if (dids.length == 0) return;
        string memory did = dids[idx % dids.length];
        vm.prank(admin);
        try reg.rotateIssuer(did, dsa, kem) {} catch {}
    }

    function deactivate(uint256 idx) public {
        if (dids.length == 0) return;
        string memory did = dids[idx % dids.length];
        vm.prank(admin);
        try reg.deactivateIssuer(did) {} catch {}
    }

    function didsLength() external view returns (uint256) {
        return dids.length;
    }

    function didAt(uint256 i) external view returns (string memory) {
        return dids[i];
    }
}

/// @dev Force-feeds ETH past the missing `receive`. EIP-6780 kept `selfdestruct`'s
///      value transfer even though it no longer deletes code.
contract Bomb {
    constructor() payable {}

    function boom(address payable target) external {
        selfdestruct(target);
    }
}

/// @dev Drives every way ETH can be pushed at a registry, and rescues it back.
///
///      The invariant this feeds used to be `invariant_no_eth_accrues`, which
///      asserted `balance == 0` while no handler ever attempted a delivery. It
///      therefore asserted 0 == 0 for every run of every campaign. This handler
///      actually tries: the one ingress that works, and the two that must not.
contract EthHandler is Test {
    IdentityRegistry public reg;
    address internal admin;

    /// Ghost accounting: what we deliberately pushed in, and what we pulled out.
    uint256 public forceFed;
    uint256 public rescued;

    constructor(IdentityRegistry _reg, address _admin) {
        reg = _reg;
        admin = _admin;
    }

    /// The real ingress.
    function forceFeed(uint96 amount) public {
        uint256 amt = uint256(amount) % 10 ether;
        if (amt == 0) return;
        Bomb bomb = new Bomb{value: amt}();
        vm.deal(address(bomb), amt);
        bomb.boom(payable(address(reg)));
        forceFed += amt;
    }

    /// Must never land: there is no `receive` or `fallback`.
    function tryPlainSend(uint96 amount) public {
        uint256 amt = uint256(amount) % 10 ether;
        if (amt == 0) return;
        vm.deal(address(this), amt);
        (bool ok, ) = address(reg).call{value: amt}("");
        require(!ok, "a plain send reached the registry");
    }

    /// Must never land: `upgradeToAndCall` is payable, but every function it can
    /// delegatecall into is not, so solc's callvalue check rejects it.
    function tryUpgradeWithValue(uint96 amount) public {
        uint256 amt = uint256(amount) % 10 ether;
        if (amt == 0) return;
        vm.deal(admin, amt);
        IdentityRegistry newImpl = new IdentityRegistry();
        vm.prank(admin);
        (bool ok, ) = address(reg).call{value: amt}(
            abi.encodeCall(UUPSUpgradeable.upgradeToAndCall, (address(newImpl), ""))
        );
        require(!ok, "a payable upgrade reached the registry");
    }

    function rescue(uint96 amount) public {
        uint256 bal = address(reg).balance;
        if (bal == 0) return;
        uint256 amt = (uint256(amount) % bal) + 1;
        vm.prank(admin);
        try reg.rescueETH(payable(address(0xBEEF)), amt) {
            rescued += amt;
        } catch {}
    }

    receive() external payable {}
}

/// @dev ADR-0072 invariants:
///      - ETH is never stranded: the proxy holds exactly what was force-fed minus
///        what was rescued, so no unaccounted ingress exists and everything that
///        does land can be recovered;
///      - registration is append-only (a registered issuer stays registered) and
///        the key epoch is monotonic (never below 1 once registered).
contract InvariantsTest is Test {
    IdentityRegistry internal reg;
    IdentityRegistryHandler internal handler;
    EthHandler internal ethHandler;
    address internal admin = address(0xA11CE);

    function setUp() public {
        reg = Helpers.deployIdentityRegistry(admin);
        handler = new IdentityRegistryHandler(reg, admin);
        ethHandler = new EthHandler(reg, admin);
        targetContract(address(handler));
        targetContract(address(ethHandler));
    }

    /// @dev Replaces `invariant_no_eth_accrues`, which could not fail. The equality
    ///      is the real statement: a balance above the ghost total means something
    ///      delivered ETH by a route we do not know about, and a balance below it
    ///      means rescue lost funds.
    function invariant_eth_is_never_stranded() public view {
        assertEq(address(reg).balance, ethHandler.forceFed() - ethHandler.rescued());
    }

    function invariant_registration_is_append_only_and_epoch_monotonic() public view {
        uint256 n = handler.didsLength();
        for (uint256 i = 0; i < n; i++) {
            string memory did = handler.didAt(i);
            assertTrue(reg.isRegistered(did));
            assertGe(reg.getCurrentEpoch(did), 1);
        }
    }
}
