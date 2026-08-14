// SPDX-License-Identifier: MIT
pragma solidity 0.8.26; // gate + hook side; Tokeny 0.8.17 contracts are deployed via deployCode

import {Test} from "forge-std/Test.sol";
import {Hooks} from "@uniswap/v4-core/src/libraries/Hooks.sol";
import {IPoolManager} from "@uniswap/v4-core/src/interfaces/IPoolManager.sol";
import {IHooks} from "@uniswap/v4-core/src/interfaces/IHooks.sol";
import {PoolKey} from "@uniswap/v4-core/src/types/PoolKey.sol";
import {Currency} from "@uniswap/v4-core/src/types/Currency.sol";
import {SwapParams} from "@uniswap/v4-core/src/types/PoolOperation.sol";

import {OnchainIdAccessGate, IERC3643IdentityRegistry} from "../src/OnchainIdAccessGate.sol";
import {MusnadAccessHook} from "../src/MusnadAccessHook.sol";
import {IPoolAccessGate} from "../src/interfaces/IPoolAccessGate.sol";

// Minimal interfaces to the Tokeny (0.8.17) contracts. The stack is stood up by a 0.8.17
// harness (deployed via `deployCode`, unique name -> no artifact-name collision with our own
// src/IdentityRegistry.sol); this ^0.8.26 test drives it purely through these interfaces.
interface IStackHarness {
    function factory() external view returns (address);
    function identityRegistry() external view returns (address);
    function claimIssuer() external view returns (address);
    function provisionIdentity(address user, uint16 country) external returns (address id);
}

interface ITokenyIdentityRegistry {
    function isVerified(address userAddress) external view returns (bool);
}

interface IIdentityClaims {
    function addClaim(
        uint256 topic,
        uint256 scheme,
        address issuer,
        bytes calldata signature,
        bytes calldata data,
        string calldata uri
    ) external returns (bytes32);
}

/// @notice End-to-end proof of the ONCHAINID / ERC-3643 gate: the Musnad verifier acts as a
///         registered ClaimIssuer, writes a "verified non-sanctioned human" claim onto a user's
///         ONCHAINID, and `OnchainIdAccessGate.isAllowed` (delegating to
///         `IdentityRegistry.isVerified`) then opens the pool for that address. This is the
///         OZ/Tokeny-recognizable path; the Tokeny contracts are the canonical ones, deployed
///         verbatim via `deployCode`.
contract OnchainIdAccessGateTest is Test {
    // Verifier's claim-signing key (stands in for the OpenBao secp256k1 key on Base Sepolia).
    uint256 internal constant ISSUER_PK = 0xA11CE;
    address internal issuerKey;
    // Personhood + not-sanctioned topic (matches DeployOnchainIdStack default).
    uint256 internal constant TOPIC = uint256(keccak256("MUSNAD.VERIFIED_HUMAN_NOT_SANCTIONED"));

    IStackHarness internal stack;
    ITokenyIdentityRegistry internal ir;
    address internal claimIssuer;
    OnchainIdAccessGate internal gate;

    address internal alice = address(0xA71CE); // a verified human
    address internal mallory = address(0xBAD); // never verified

    function setUp() public {
        issuerKey = vm.addr(ISSUER_PK);

        // Stand up the whole ONCHAINID + ERC-3643 stack via the 0.8.17 harness.
        stack = IStackHarness(
            deployCode(
                "OnchainIdStackHarness.sol:OnchainIdStackHarness",
                abi.encode(issuerKey, TOPIC, address(this))
            )
        );
        ir = ITokenyIdentityRegistry(stack.identityRegistry());
        claimIssuer = stack.claimIssuer();

        // The pool gate reads the registry.
        gate = new OnchainIdAccessGate(IERC3643IdentityRegistry(address(ir)));
    }

    /// Deploy + register the user's ONCHAINID, and (optionally) write the verifier's claim.
    function _provision(address user, bool withClaim) internal returns (address identity) {
        identity = stack.provisionIdentity(user, 840); // country code is not gated in the pilot

        if (withClaim) {
            bytes memory data = "";
            bytes32 dataHash = keccak256(abi.encode(identity, TOPIC, data));
            bytes32 ethHash = keccak256(abi.encodePacked("\x19Ethereum Signed Message:\n32", dataHash));
            (uint8 v, bytes32 r, bytes32 s) = vm.sign(ISSUER_PK, ethHash);
            bytes memory sig = abi.encodePacked(r, s, v);
            // The identity's management key (the user) submits the verifier-signed claim.
            vm.prank(user);
            IIdentityClaims(identity).addClaim(TOPIC, 1, claimIssuer, sig, data, "");
        }
    }

    function test_verified_human_is_allowed() public {
        _provision(alice, true);
        assertTrue(ir.isVerified(alice), "registry should verify a claimed identity");
        assertTrue(gate.isAllowed(alice), "gate should allow a verified human");
    }

    function test_unregistered_address_is_not_allowed() public view {
        assertFalse(gate.isAllowed(mallory), "no identity -> not allowed");
    }

    function test_registered_without_claim_is_not_allowed() public {
        _provision(alice, false); // identity registered but no verifier claim
        assertFalse(gate.isAllowed(alice), "registered but unclaimed -> not allowed");
    }

    /// The gate composes with the real hook: a verified human swaps, an unverified one reverts.
    function test_hook_gates_swaps_on_onchainid() public {
        _provision(alice, true);

        address hookAddr = address(uint160(Hooks.BEFORE_SWAP_FLAG));
        deployCodeTo(
            "MusnadAccessHook.sol:MusnadAccessHook",
            abi.encode(
                IPoolManager(address(this)), IPoolAccessGate(address(gate)), address(this)
            ),
            hookAddr
        );
        MusnadAccessHook hook = MusnadAccessHook(hookAddr);

        PoolKey memory key = PoolKey({
            currency0: Currency.wrap(address(0)),
            currency1: Currency.wrap(address(1)),
            fee: 3000,
            tickSpacing: 60,
            hooks: IHooks(hookAddr)
        });
        SwapParams memory params = SwapParams({zeroForOne: true, amountSpecified: -1e18, sqrtPriceLimitX96: 0});

        // The verified human settles their own swap and is allowed. Identity comes
        // from `sender`, so alice is passed there rather than pranked as tx.origin.
        hook.beforeSwap(alice, key, params, "");

        // An unverified settler is rejected, whoever signed the transaction.
        vm.prank(address(this), alice);
        vm.expectRevert(abi.encodeWithSelector(MusnadAccessHook.NotAllowed.selector, mallory));
        hook.beforeSwap(mallory, key, params, "");
    }
}
