// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

/// @notice Minimal owner-gated counterpart for the local access-control fixture.
contract OwnerTreasury {
    address public immutable owner;
    address public treasury;

    error Unauthorized();
    error ZeroAddress();

    constructor(address initialTreasury) {
        if (initialTreasury == address(0)) revert ZeroAddress();
        owner = msg.sender;
        treasury = initialTreasury;
    }

    function setTreasury(address nextTreasury) external {
        if (msg.sender != owner) revert Unauthorized();
        if (nextTreasury == address(0)) revert ZeroAddress();
        treasury = nextTreasury;
    }
}
