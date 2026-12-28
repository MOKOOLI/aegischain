// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import { UnrestrictedTreasury } from "../contracts/vulnerable/UnrestrictedTreasury.sol";
import { OwnerTreasury } from "../contracts/secure/OwnerTreasury.sol";
import { StorageCollisionProxy } from "../contracts/vulnerable/StorageCollisionProxy.sol";
import { UnprotectedProxyLogic } from "../contracts/vulnerable/UnprotectedProxyLogic.sol";
import { EIP1967Proxy } from "../contracts/secure/EIP1967Proxy.sol";
import { InitializableProxyLogic } from "../contracts/secure/InitializableProxyLogic.sol";
import { ReplayableSignatureLedger } from "../contracts/vulnerable/ReplayableSignatureLedger.sol";
import { EIP712NonceLedger } from "../contracts/secure/EIP712NonceLedger.sol";

interface VmEvmSecurity {
    function prank(address sender) external;
    function expectRevert() external;
    function expectRevert(bytes4 selector) external;
    function addr(uint256 privateKey) external returns (address);
    function sign(uint256 privateKey, bytes32 digest)
        external
        returns (uint8 v, bytes32 r, bytes32 s);
    function warp(uint256 timestamp) external;
    function chainId(uint256 newChainId) external;
}

contract EvmSecurityFixturesTest {
    VmEvmSecurity private constant vm =
        VmEvmSecurity(address(uint160(uint256(keccak256("hevm cheat code")))));

    address private constant ATTACKER = address(0xBEEF);
    uint256 private constant OWNER_KEY = 0xA11CE;

    function assertEq(address actual, address expected, string memory reason) internal pure {
        require(actual == expected, reason);
    }

    function assertEq(uint256 actual, uint256 expected, string memory reason) internal pure {
        require(actual == expected, reason);
    }

    function test_VulnerableTreasuryAllowsUnauthorizedChange() public {
        UnrestrictedTreasury treasury = new UnrestrictedTreasury();
        vm.prank(ATTACKER);
        treasury.setTreasury(ATTACKER);

        assertEq(treasury.treasury(), ATTACKER, "unrestricted setter should be exploitable");
    }

    function test_SecureTreasuryRejectsUnauthorizedChange() public {
        OwnerTreasury treasury = new OwnerTreasury(address(0xCAFE));
        vm.expectRevert(OwnerTreasury.Unauthorized.selector);
        vm.prank(ATTACKER);
        treasury.setTreasury(ATTACKER);

        assertEq(treasury.treasury(), address(0xCAFE), "treasury must remain unchanged");
    }

    function testFuzz_SecureTreasuryRejectsNonOwner(address caller, address nextTreasury) public {
        if (caller == address(this)) return;
        OwnerTreasury treasury = new OwnerTreasury(address(0xCAFE));

        vm.expectRevert(OwnerTreasury.Unauthorized.selector);
        vm.prank(caller);
        treasury.setTreasury(nextTreasury);

        assertEq(treasury.treasury(), address(0xCAFE), "non-owner must not change treasury");
    }

    function test_VulnerableProxyInitializationCorruptsImplementationSlot() public {
        UnprotectedProxyLogic logic = new UnprotectedProxyLogic();
        StorageCollisionProxy proxy = new StorageCollisionProxy(address(logic));

        vm.prank(ATTACKER);
        (bool success,) =
            address(proxy).call(abi.encodeWithSelector(UnprotectedProxyLogic.initialize.selector));
        require(success, "unprotected initializer should be callable");

        assertEq(
            proxy.implementation(),
            ATTACKER,
            "delegatecall storage collision should overwrite implementation slot"
        );
    }

    function test_SecureProxyInitializesAtomicallyAndRejectsReinitialization() public {
        InitializableProxyLogic logic = new InitializableProxyLogic();
        bytes memory initData = abi.encodeCall(InitializableProxyLogic.initialize, (address(this)));
        EIP1967Proxy proxy = new EIP1967Proxy(address(logic), address(this), initData);
        InitializableProxyLogic proxiedLogic = InitializableProxyLogic(address(proxy));

        assertEq(proxiedLogic.owner(), address(this), "owner must be initialized atomically");
        assertEq(proxiedLogic.initialized() ? 1 : 0, 1, "initializer must be consumed");

        vm.expectRevert(InitializableProxyLogic.AlreadyInitialized.selector);
        vm.prank(ATTACKER);
        proxiedLogic.initialize(ATTACKER);
    }

    function test_SecureProxyRestrictsUpgradeAndPreservesCompatibleStorage() public {
        InitializableProxyLogic first = new InitializableProxyLogic();
        InitializableProxyLogic second = new InitializableProxyLogic();
        bytes memory initData = abi.encodeCall(InitializableProxyLogic.initialize, (address(this)));
        EIP1967Proxy proxy = new EIP1967Proxy(address(first), address(this), initData);
        InitializableProxyLogic proxiedLogic = InitializableProxyLogic(address(proxy));
        proxiedLogic.setValue(77);

        vm.expectRevert(EIP1967Proxy.Unauthorized.selector);
        vm.prank(ATTACKER);
        proxy.upgradeTo(address(second));

        proxy.upgradeTo(address(second));
        assertEq(proxy.implementation(), address(second), "admin upgrade must take effect");
        assertEq(proxiedLogic.value(), 77, "compatible implementation must preserve state");
    }

    function test_VulnerableSignatureCanBeReplayed() public {
        address signer = vm.addr(OWNER_KEY);
        address recipient = address(0xCAFE);
        uint256 amount = 25;
        ReplayableSignatureLedger ledger = new ReplayableSignatureLedger(signer);
        bytes32 digest = keccak256(abi.encode(address(ledger), recipient, amount));
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(OWNER_KEY, digest);

        ledger.execute(recipient, amount, v, r, s);
        ledger.execute(recipient, amount, v, r, s);

        assertEq(
            ledger.credits(recipient), amount * 2, "signature should replay in vulnerable fixture"
        );
    }

    function test_SecureSignatureRejectsSameContractReplay() public {
        address signer = vm.addr(OWNER_KEY);
        address recipient = address(0xCAFE);
        uint256 amount = 25;
        uint256 deadline = block.timestamp + 1 days;
        EIP712NonceLedger ledger = new EIP712NonceLedger(signer);
        bytes32 digest = ledger.digestFor(recipient, amount, 0, deadline);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(OWNER_KEY, digest);

        ledger.execute(recipient, amount, deadline, v, r, s);
        vm.expectRevert(EIP712NonceLedger.InvalidSignature.selector);
        ledger.execute(recipient, amount, deadline, v, r, s);

        assertEq(ledger.credits(recipient), amount, "replay must not duplicate credit");
        assertEq(ledger.nonces(signer), 1, "nonce must advance exactly once");
    }

    function test_SecureSignatureIsBoundToVerifyingContract() public {
        address signer = vm.addr(OWNER_KEY);
        address recipient = address(0xCAFE);
        uint256 amount = 25;
        uint256 deadline = block.timestamp + 1 days;
        EIP712NonceLedger first = new EIP712NonceLedger(signer);
        EIP712NonceLedger second = new EIP712NonceLedger(signer);
        bytes32 digest = first.digestFor(recipient, amount, 0, deadline);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(OWNER_KEY, digest);

        vm.expectRevert(EIP712NonceLedger.InvalidSignature.selector);
        second.execute(recipient, amount, deadline, v, r, s);
    }

    function test_SecureSignatureRejectsExpiredAuthorization() public {
        address signer = vm.addr(OWNER_KEY);
        address recipient = address(0xCAFE);
        uint256 deadline = block.timestamp + 10;
        EIP712NonceLedger ledger = new EIP712NonceLedger(signer);
        bytes32 digest = ledger.digestFor(recipient, 1, 0, deadline);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(OWNER_KEY, digest);
        vm.warp(deadline + 1);

        vm.expectRevert(EIP712NonceLedger.ExpiredSignature.selector);
        ledger.execute(recipient, 1, deadline, v, r, s);
    }

    function testFuzz_SecureSignatureCreditsExactlySignedAmount(uint256 amount) public {
        address signer = vm.addr(OWNER_KEY);
        address recipient = address(0xCAFE);
        uint256 deadline = block.timestamp + 1 days;
        EIP712NonceLedger ledger = new EIP712NonceLedger(signer);
        bytes32 digest = ledger.digestFor(recipient, amount, 0, deadline);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(OWNER_KEY, digest);

        ledger.execute(recipient, amount, deadline, v, r, s);

        assertEq(ledger.credits(recipient), amount, "only signed amount may be credited");
        assertEq(ledger.nonces(signer), 1, "successful authorization consumes one nonce");
    }
}


    function test_SecureSignatureIsBoundToChainId() public {
        address signer = vm.addr(OWNER_KEY);
        address recipient = address(0xCAFE);
        uint256 amount = 25;
        uint256 deadline = block.timestamp + 1 days;
        uint256 originalChainId = block.chainid;
        EIP712NonceLedger ledger = new EIP712NonceLedger(signer);
        bytes32 digest = ledger.digestFor(recipient, amount, 0, deadline);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(OWNER_KEY, digest);

        vm.chainId(originalChainId + 1);
        vm.expectRevert(EIP712NonceLedger.InvalidSignature.selector);
        ledger.execute(recipient, amount, deadline, v, r, s);
    }
