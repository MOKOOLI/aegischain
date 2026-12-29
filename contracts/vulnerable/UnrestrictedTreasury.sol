// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

/// @notice LOCAL-ONLY vulnerable fixture: privileged treasury changes have no access control.
contract UnrestrictedTreasury {
    address public treasury;

    function setTreasury(address nextTreasury) external {
        treasury = nextTreasury;
    }
}
