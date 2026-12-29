// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

interface IValidatedPriceFeed {
    function latestRoundData()
        external
        view
        returns (
            uint80 roundId,
            int256 answer,
            uint256 startedAt,
            uint256 updatedAt,
            uint80 answeredInRound
        );
}

/// @notice Minimal oracle consumer with positive-price and freshness validation.
contract ValidatedPriceConsumer {
    IValidatedPriceFeed public immutable feed;
    uint256 public immutable maxAge;

    constructor(IValidatedPriceFeed feed_, uint256 maxAge_) {
        require(address(feed_) != address(0), "zero feed");
        require(maxAge_ > 0, "zero max age");
        feed = feed_;
        maxAge = maxAge_;
    }

    function readPrice() external view returns (uint256) {
        (
            uint80 roundId,
            int256 answer,
            uint256 startedAt,
            uint256 updatedAt,
            uint80 answeredInRound
        ) = feed.latestRoundData();

        require(answer > 0, "invalid price");
        require(startedAt != 0 && startedAt <= updatedAt, "invalid round timestamps");
        require(updatedAt != 0 && updatedAt <= block.timestamp, "invalid timestamp");
        require(block.timestamp - updatedAt <= maxAge, "stale price");
        require(answeredInRound >= roundId, "incomplete round");

        return uint256(answer);
    }
}
