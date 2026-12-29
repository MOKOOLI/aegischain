// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

interface IPriceFeedVulnerable {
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

/// @notice Local-only fixture: accepts stale, incomplete, or invalid oracle answers.
contract VulnerablePriceConsumer {
    IPriceFeedVulnerable public immutable feed;

    constructor(IPriceFeedVulnerable feed_) {
        feed = feed_;
    }

    function readPrice() external view returns (uint256) {
        (, int256 answer,,,) = feed.latestRoundData();
        // VULNERABILITY: no positivity, freshness, or round-completeness checks.
        return uint256(answer);
    }
}
