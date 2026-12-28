// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

/// @notice Local EIP-712 example with chain/contract domain binding, nonce, deadline, and low-s checks.
contract EIP712NonceLedger {
    bytes32 private constant DOMAIN_TYPEHASH = keccak256(
        "EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"
    );
    bytes32 private constant NAME_HASH = keccak256("AegisChain Signature Ledger");
    bytes32 private constant VERSION_HASH = keccak256("1");
    bytes32 private constant ACTION_TYPEHASH =
        keccak256("Credit(address recipient,uint256 amount,uint256 nonce,uint256 deadline)");
    uint256 private constant SECP256K1_HALF_ORDER =
        0x7fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a0;

    address public immutable owner;
    mapping(address => uint256) public nonces;
    mapping(address => uint256) public credits;

    error InvalidSignature();
    error ExpiredSignature();

    constructor(address owner_) {
        require(owner_ != address(0), "zero owner");
        owner = owner_;
    }

    function domainSeparator() public view returns (bytes32) {
        return keccak256(
            abi.encode(DOMAIN_TYPEHASH, NAME_HASH, VERSION_HASH, block.chainid, address(this))
        );
    }

    function digestFor(address recipient, uint256 amount, uint256 nonce, uint256 deadline)
        public
        view
        returns (bytes32)
    {
        bytes32 structHash =
            keccak256(abi.encode(ACTION_TYPEHASH, recipient, amount, nonce, deadline));
        return keccak256(abi.encodePacked("\x19\x01", domainSeparator(), structHash));
    }

    function execute(
        address recipient,
        uint256 amount,
        uint256 deadline,
        uint8 v,
        bytes32 r,
        bytes32 s
    ) external {
        if (block.timestamp > deadline) revert ExpiredSignature();
        if (v != 27 && v != 28) revert InvalidSignature();
        if (uint256(s) > SECP256K1_HALF_ORDER) revert InvalidSignature();

        uint256 nonce = nonces[owner];
        bytes32 digest = digestFor(recipient, amount, nonce, deadline);
        if (ecrecover(digest, v, r, s) != owner) revert InvalidSignature();

        nonces[owner] = nonce + 1;
        credits[recipient] += amount;
    }
}
