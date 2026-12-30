// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

import {RLP} from "./RLP.sol";

/// @notice Reads the state root, number, and timestamp from an RLP block header.
library L1Header {
    error BadHeader();

    struct Header {
        bytes32 stateRoot;
        uint256 number;
        uint256 timestamp;
    }

    function hash(bytes memory rlpHeader) internal pure returns (bytes32) {
        return keccak256(rlpHeader);
    }

    function decode(bytes memory rlpHeader) internal pure returns (Header memory header) {
        RLP.Item[] memory fields = RLP.decodeList(rlpHeader);
        // stateRoot, number, and timestamp sit at indexes 3, 8, and 11.
        // London and later headers have at least 16 fields. Prague has 21.
        if (fields.length < 15) revert BadHeader();
        header.stateRoot = _bytes32(rlpHeader, fields[3]);
        header.number = RLP.toUint(RLP.payload(rlpHeader, fields[8]));
        header.timestamp = RLP.toUint(RLP.payload(rlpHeader, fields[11]));
    }

    function _bytes32(bytes memory data, RLP.Item memory item) private pure returns (bytes32) {
        bytes memory raw = RLP.payload(data, item);
        if (raw.length != 32) revert BadHeader();
        bytes32 out;
        assembly {
            out := mload(add(raw, 32))
        }
        return out;
    }
}
