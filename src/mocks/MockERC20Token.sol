// SPDX-License-Identifier: MIT
pragma solidity >=0.8.24 <0.8.27; // caret (not pinned): demo faucet tokens, co-compiled with the ^0.8.26 pool script

import {ERC20} from "@openzeppelin/contracts/token/ERC20/ERC20.sol";

/// @notice Openly-mintable ERC-20 with a configurable decimals, for the Base Sepolia UniswapV4
///         demo. The demo pool pairs an AUD stablecoin with a tokenized money-market fund, so the
///         testnet tokens are inherently mock: `MockAUDD`/`MockMMF` stand in for them. The MMF is
///         the credential-gated side: a regulated tokenized fund that legally requires verified,
///         non-sanctioned holders (the ONCHAINID/ERC-3643 gate). Never deploy to mainnet.
/// @title MockERC20Token
abstract contract MockERC20Token is ERC20 {
    uint8 private immutable _decimals;

    constructor(string memory name_, string memory symbol_, uint8 decimals_) ERC20(name_, symbol_) {
        _decimals = decimals_;
    }

    /// @notice The token's decimals, fixed at construction.
    /// @return The decimal precision supplied to the constructor.
    function decimals() public view override returns (uint8) {
        return _decimals;
    }

    /// @notice Anyone can mint (testnet faucet). Not for mainnet.
    /// @param to Recipient of the newly minted supply.
    /// @param amount Amount to mint, in the token's smallest unit.
    function mint(address to, uint256 amount) external {
        _mint(to, amount);
    }
}

/// @title MockAUDD
/// @notice Mock Australian Digital Dollar (6 decimals), standing in for Base-mainnet AUDD.
contract MockAUDD is MockERC20Token {
    constructor() MockERC20Token("Mock AUDD", "AUDD", 6) {}
}

/// @title MockMMF
/// @notice Mock Australian yield-bearing tokenized money-market fund (18 decimals). A made-up
///         regulated RWA: the credential-gated side of the demo pool, tradable only by holders the
///         ONCHAINID/ERC-3643 gate marks verified + non-sanctioned. Never deploy to mainnet.
contract MockMMF is MockERC20Token {
    constructor() MockERC20Token("Mock AUD Money Market Fund", "MMF", 18) {}
}

/// @title MockConfigurableERC20
/// @notice Deployable configurable mock, so the self-service deploy tool can mint a token pair with
///         any name/symbol/decimals (defaults to AUDD/MMF in the UI). Openly mintable; never mainnet.
contract MockConfigurableERC20 is MockERC20Token {
    constructor(string memory name_, string memory symbol_, uint8 decimals_)
        MockERC20Token(name_, symbol_, decimals_)
    {}
}
