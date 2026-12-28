// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {
    VulnerablePriceConsumer,
    IPriceFeedVulnerable
} from "../contracts/vulnerable/VulnerablePriceConsumer.sol";
import {
    ValidatedPriceConsumer,
    IValidatedPriceFeed
} from "../contracts/secure/ValidatedPriceConsumer.sol";

interface VmOracle {
    function warp(uint256 newTimestamp) external;
    function expectRevert() external;
}

contract MockPriceFeed {
    uint80 private roundId;
    int256 private answer;
    uint256 private updatedAt;
    uint80 private answeredInRound;

    function setRoundData(
        uint80 roundId_,
        int256 answer_,
        uint256 updatedAt_,
        uint80 answeredInRound_
    ) external {
        roundId = roundId_;
        answer = answer_;
        updatedAt = updatedAt_;
        answeredInRound = answeredInRound_;
    }

    function latestRoundData() external view returns (uint80, int256, uint256, uint256, uint80) {
        return (roundId, answer, updatedAt, updatedAt, answeredInRound);
    }
}

contract OracleValidationTest {
    VmOracle private constant vm =
        VmOracle(address(uint160(uint256(keccak256("hevm cheat code")))));

    function test_VulnerableConsumerAcceptsStalePrice() public {
        vm.warp(10_000);
        MockPriceFeed feed = new MockPriceFeed();
        feed.setRoundData(7, 2_000e8, 1, 7);

        VulnerablePriceConsumer consumer =
            new VulnerablePriceConsumer(IPriceFeedVulnerable(address(feed)));
        require(consumer.readPrice() == 2_000e8, "fixture should expose stale answer");
    }

    function test_SecureConsumerRejectsStalePrice() public {
        vm.warp(10_000);
        MockPriceFeed feed = new MockPriceFeed();
        feed.setRoundData(7, 2_000e8, 1, 7);

        ValidatedPriceConsumer consumer =
            new ValidatedPriceConsumer(IValidatedPriceFeed(address(feed)), 300);
        vm.expectRevert();
        consumer.readPrice();
    }

    function test_SecureConsumerRejectsNonPositivePrice() public {
        vm.warp(10_000);
        MockPriceFeed feed = new MockPriceFeed();
        feed.setRoundData(7, 0, 9_999, 7);

        ValidatedPriceConsumer consumer =
            new ValidatedPriceConsumer(IValidatedPriceFeed(address(feed)), 300);
        vm.expectRevert();
        consumer.readPrice();
    }

    function test_SecureConsumerRejectsIncompleteRound() public {
        vm.warp(10_000);
        MockPriceFeed feed = new MockPriceFeed();
        feed.setRoundData(7, 2_000e8, 9_999, 6);

        ValidatedPriceConsumer consumer =
            new ValidatedPriceConsumer(IValidatedPriceFeed(address(feed)), 300);
        vm.expectRevert();
        consumer.readPrice();
    }

    function test_SecureConsumerRejectsFutureTimestamp() public {
        vm.warp(10_000);
        MockPriceFeed feed = new MockPriceFeed();
        feed.setRoundData(7, 2_000e8, 10_001, 7);

        ValidatedPriceConsumer consumer =
            new ValidatedPriceConsumer(IValidatedPriceFeed(address(feed)), 300);
        vm.expectRevert();
        consumer.readPrice();
    }
}
