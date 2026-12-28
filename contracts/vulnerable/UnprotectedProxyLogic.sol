// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

/// @notice LOCAL-ONLY vulnerable fixture: initializer is callable by anyone.
contract UnprotectedProxyLogic {
    address public owner;
    uint256 public value;

    function initialize() external {
        owner = msg.sender;
    }

    function setValue(uint256 nextValue) external {
        require(msg.sender == owner, "not owner");
        value = nextValue;
    }
}
