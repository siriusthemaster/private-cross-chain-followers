// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

/// @notice Subset of the OP Stack L1Block predeploy used by the follower transport.
/// The predeploy lives at 0x4200000000000000000000000000000000000015.
interface IL1Block {
    function number() external view returns (uint64);
    function timestamp() external view returns (uint64);
    function hash() external view returns (bytes32);
}
