// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

/// @notice Minimal local EIP-1967 proxy with constructor-time initialization and admin-gated upgrades.
contract EIP1967Proxy {
    bytes32 private constant IMPLEMENTATION_SLOT =
        0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc;
    bytes32 private constant ADMIN_SLOT =
        0xb53127684a568b3173ae13b9f8a6016e243e63b6e8ee1178d6a717850b5d6103;

    error Unauthorized();
    error InvalidImplementation();
    error InitializationFailed(bytes reason);

    constructor(address implementation_, address admin_, bytes memory initializationData) payable {
        if (implementation_.code.length == 0 || admin_ == address(0)) {
            revert InvalidImplementation();
        }
        assembly {
            sstore(IMPLEMENTATION_SLOT, implementation_)
            sstore(ADMIN_SLOT, admin_)
        }
        if (initializationData.length != 0) {
            (bool success, bytes memory reason) = implementation_.delegatecall(initializationData);
            if (!success) revert InitializationFailed(reason);
        }
    }

    function implementation() external view returns (address target) {
        assembly {
            target := sload(IMPLEMENTATION_SLOT)
        }
    }

    function admin() external view returns (address proxyAdmin) {
        assembly {
            proxyAdmin := sload(ADMIN_SLOT)
        }
    }

    function upgradeTo(address nextImplementation) external {
        address proxyAdmin;
        assembly {
            proxyAdmin := sload(ADMIN_SLOT)
        }
        if (msg.sender != proxyAdmin) revert Unauthorized();
        if (nextImplementation.code.length == 0) revert InvalidImplementation();
        assembly {
            sstore(IMPLEMENTATION_SLOT, nextImplementation)
        }
    }

    fallback() external payable {
        _delegate();
    }

    receive() external payable {
        _delegate();
    }

    function _delegate() private {
        assembly {
            let target := sload(IMPLEMENTATION_SLOT)
            calldatacopy(0, 0, calldatasize())
            let success := delegatecall(gas(), target, 0, calldatasize(), 0, 0)
            returndatacopy(0, 0, returndatasize())
            switch success
            case 0 { revert(0, returndatasize()) }
            default { return(0, returndatasize()) }
        }
    }
}
