// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

/// @notice Shared freshness rule for follower transports.
/// Age is measured in seconds from the L1 timestamp of the observed state.
library RootAge {
    /// @dev 64 Ethereum slots of 12 seconds. A choice for this prototype,
    /// not a measurement of any public L2 delay.
    uint256 internal constant MAX_ROOT_AGE_SECONDS = 768;

    error FutureObservation();
    error StaleObservation();

    function requireFresh(uint256 observedL1Timestamp, uint256 nowTimestamp) internal pure {
        if (observedL1Timestamp > nowTimestamp) revert FutureObservation();
        if (nowTimestamp - observedL1Timestamp > MAX_ROOT_AGE_SECONDS) revert StaleObservation();
    }
}
