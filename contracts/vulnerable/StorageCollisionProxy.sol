// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

/// @notice LOCAL-ONLY vulnerable fixture: implementation address occupies slot zero.
contract StorageCollisionProxy {
    address public implementation;

    constructor(address implementation_) {
        require(implementation_.code.length > 0, "invalid implementation");
        implementation = implementation_;
    }

    fallback() external payable {
        address target = implementation;
        assembly {
            calldatacopy(0, 0, calldatasize())
            let success := delegatecall(gas(), target, 0, calldatasize(), 0, 0)
            returndatacopy(0, 0, returndatasize())
            switch success
            case 0 { revert(0, returndatasize()) }
            default { return(0, returndatasize()) }
        }
    }

    receive() external payable { }
}
