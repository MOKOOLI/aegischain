// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

/// @notice Logic implementation for the EIP-1967 proxy fixture.
contract InitializableProxyLogic {
    address public owner;
    bool public initialized;
    uint256 public value;

    error AlreadyInitialized();
    error Unauthorized();
    error ZeroAddress();

    function initialize(address initialOwner) external {
        if (initialized) revert AlreadyInitialized();
        if (initialOwner == address(0)) revert ZeroAddress();
        initialized = true;
        owner = initialOwner;
    }

    function setValue(uint256 nextValue) external {
        if (msg.sender != owner) revert Unauthorized();
        value = nextValue;
    }
}
