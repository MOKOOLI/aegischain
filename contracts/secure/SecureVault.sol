// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

/// @notice Minimal vault demonstrating checks-effects-interactions.
contract SecureVault {
    mapping(address => uint256) public balances;

    function deposit() external payable {
        require(msg.value > 0, "zero deposit");
        balances[msg.sender] += msg.value;
    }

    function withdraw() external {
        uint256 amount = balances[msg.sender];
        require(amount > 0, "nothing to withdraw");

        // Effects before interaction: reentrant calls observe a zero balance.
        balances[msg.sender] = 0;

        (bool success,) = msg.sender.call{ value: amount }("");
        require(success, "transfer failed");
    }
}
