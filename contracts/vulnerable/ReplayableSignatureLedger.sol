// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

/// @notice LOCAL-ONLY vulnerable fixture: signed credits have no nonce, expiry, or EIP-712 domain.
contract ReplayableSignatureLedger {
    address public immutable owner;
    mapping(address => uint256) public credits;

    constructor(address owner_) {
        owner = owner_;
    }

    function execute(address recipient, uint256 amount, uint8 v, bytes32 r, bytes32 s) external {
        bytes32 digest = keccak256(abi.encode(address(this), recipient, amount));
        require(ecrecover(digest, v, r, s) == owner, "invalid signer");
        credits[recipient] += amount;
    }
}
