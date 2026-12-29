// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

/// @notice Deliberately vulnerable teaching fixture. LOCAL TESTS ONLY.
/// @dev The external call occurs before the user's recorded balance is cleared.
contract VulnerableVault {
    mapping(address => uint256) public balances;

    function deposit() external payable {
        require(msg.value > 0, "zero deposit");
        balances[msg.sender] += msg.value;
    }

    function withdraw() external {
        uint256 amount = balances[msg.sender];
        require(amount > 0, "nothing to withdraw");

        (bool success,) = msg.sender.call{ value: amount }("");
        require(success, "transfer failed");

        // VULNERABILITY: state is changed after control is handed to msg.sender.
        balances[msg.sender] = 0;
    }
}
