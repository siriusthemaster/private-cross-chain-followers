// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

/// @notice Local stand-in for the OP Stack L1Block predeploy.
/// @dev A real OP Stack chain updates this predeploy from L1 deposits.
/// The local demo etches this code at 0x4200000000000000000000000000000000000015
/// and writes the hash of an anvil L1 block. The setter is open because this
/// contract is only a test double. It is not part of a production transport.
contract MockL1Block {
    uint64 public number;
    uint64 public timestamp;
    bytes32 public hash;

    function setL1BlockValues(uint64 number_, uint64 timestamp_, bytes32 hash_) external {
        number = number_;
        timestamp = timestamp_;
        hash = hash_;
    }
}
