// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

import {IL1RootTransport} from "./interfaces/IL1RootTransport.sol";
import {RootAge} from "./libraries/RootAge.sol";

/// @title SimulatedL1RootTransport
/// @notice SIMULATED L1 root transport for local tests that do not need a proof.
/// @dev This contract is not a light client. A designated poster copies a root
/// and an L1 timestamp onto the follower chain. The poster is trusted. A
/// malicious poster can inject a root that L1 never produced, or report a
/// timestamp that L1 never had.
///
/// Freshness follows the same rule as the proving transport: an observation
/// must name a strictly newer L1 block, and age is measured in seconds from
/// the supplied L1 timestamp. Reposting the same L1 block does not refresh
/// the age. The demo uses the proving transport, not this one.
contract SimulatedL1RootTransport is IL1RootTransport {
    bytes32 public constant KIND = "SIMULATED";

    address public immutable poster;
    uint256 public immutable l1ChainId_;
    address public immutable l1Store_;

    uint256 public currentRoot_;
    uint256 public observedL1Block_;
    uint256 public observedL1Timestamp_;

    error NotPoster();
    error ZeroRoot();
    error ZeroStore();
    error ObservationNotNewer();
    error TimestampRegression();
    error NoRoot();
    error UnknownRoot();
    error EscapeUnsupported();

    event RootObserved(uint256 indexed root, uint256 l1Block, uint256 l1Timestamp);

    constructor(address poster_, uint256 l1ChainId__, address l1Store__) {
        if (poster_ == address(0)) revert NotPoster();
        if (l1Store__ == address(0)) revert ZeroStore();
        poster = poster_;
        l1ChainId_ = l1ChainId__;
        l1Store_ = l1Store__;
    }

    function transportKind() external pure returns (bytes32) {
        return KIND;
    }

    function l1ChainId() external view returns (uint256) {
        return l1ChainId_;
    }

    function l1Store() external view returns (address) {
        return l1Store_;
    }

    function currentRoot() external view returns (uint256) {
        return currentRoot_;
    }

    function observedL1Block() external view returns (uint256) {
        return observedL1Block_;
    }

    function observedL1Timestamp() external view returns (uint256) {
        return observedL1Timestamp_;
    }

    function maxRootAge() external pure returns (uint256) {
        return RootAge.MAX_ROOT_AGE_SECONDS;
    }

    function supportsProvenEscape() external pure returns (bool) {
        return false;
    }

    /// @notice Record a simulated L1 observation. SIMULATED: the poster is trusted.
    /// @dev `l1Block` must be strictly greater than the last accepted L1 block.
    /// The same root may be observed again only with a newer L1 block. Age is
    /// the L1 timestamp, so a late post does not open a fresh window.
    function postRoot(uint256 root, uint256 l1Block, uint256 l1Timestamp) external {
        if (msg.sender != poster) revert NotPoster();
        if (root == 0) revert ZeroRoot();
        if (l1Block <= observedL1Block_) revert ObservationNotNewer();
        if (l1Timestamp < observedL1Timestamp_) revert TimestampRegression();
        RootAge.requireFresh(l1Timestamp, block.timestamp);

        currentRoot_ = root;
        observedL1Block_ = l1Block;
        observedL1Timestamp_ = l1Timestamp;
        emit RootObserved(root, l1Block, l1Timestamp);
    }

    /// @inheritdoc IL1RootTransport
    function requireRecentRoot(uint256 root) external view {
        if (currentRoot_ == 0) revert NoRoot();
        if (root != currentRoot_) revert UnknownRoot();
        RootAge.requireFresh(observedL1Timestamp_, block.timestamp);
    }

    function provenPolicyCommitment(bytes32, bytes calldata, bytes[] calldata, bytes[] calldata)
        external
        pure
        returns (bytes32)
    {
        revert EscapeUnsupported();
    }
}
