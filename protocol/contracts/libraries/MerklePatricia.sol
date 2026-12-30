// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

import {RLP} from "./RLP.sol";

/// @notice Verifies a secure Merkle-Patricia inclusion or exclusion proof.
/// @dev The key is hashed with keccak256 before the walk, matching the
/// Ethereum state and storage tries. A missing key returns found = false.
library MerklePatricia {
    error BadProof();
    error BadNode();

    bytes32 internal constant EMPTY_TRIE = 0x56e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421;

    function verify(bytes32 root, bytes memory key, bytes[] memory proof)
        internal
        pure
        returns (bool found, bytes memory value)
    {
        if (root == EMPTY_TRIE) {
            return (false, bytes(""));
        }
        if (proof.length == 0) revert BadProof();

        bytes memory path = _nibbles(keccak256(key));
        uint256 nibbleIndex = 0;
        bytes memory node = _nodeFor(proof, root);

        while (true) {
            RLP.Item[] memory items = RLP.decodeList(node);
            if (items.length == 17) {
                if (nibbleIndex == path.length) {
                    return _branchValue(node, items[16]);
                }
                uint8 nibble = uint8(path[nibbleIndex]);
                nibbleIndex += 1;
                (bool done, bool hit, bytes memory leaf, bytes memory nextNode) =
                    _follow(proof, node, items[nibble]);
                if (done) return (hit, leaf);
                node = nextNode;
                continue;
            }
            if (items.length != 2) revert BadNode();

            (bytes memory decoded, bool isLeaf) = _decodeCompact(RLP.payload(node, items[0]));
            if (!_prefixMatch(path, nibbleIndex, decoded)) {
                return (false, bytes(""));
            }
            nibbleIndex += decoded.length;
            if (isLeaf) {
                if (nibbleIndex != path.length) return (false, bytes(""));
                if (items[1].isList) revert BadNode();
                bytes memory leafValue = RLP.payload(node, items[1]);
                if (leafValue.length == 0) return (false, bytes(""));
                return (true, leafValue);
            }
            (bool doneExt, bool hitExt, bytes memory leafExt, bytes memory nextExt) =
                _follow(proof, node, items[1]);
            if (doneExt) return (hitExt, leafExt);
            node = nextExt;
        }
    }

    function _follow(bytes[] memory proof, bytes memory node, RLP.Item memory ref)
        private
        pure
        returns (bool done, bool found, bytes memory value, bytes memory nextNode)
    {
        if (ref.isList) {
            nextNode = RLP.encoding(node, ref);
            if (nextNode.length >= 32) revert BadNode();
            return (false, false, bytes(""), nextNode);
        }
        bytes memory raw = RLP.payload(node, ref);
        if (raw.length == 0) {
            return (true, false, bytes(""), bytes(""));
        }
        if (raw.length == 32) {
            nextNode = _nodeFor(proof, _toBytes32(raw));
            return (false, false, bytes(""), nextNode);
        }
        if (raw.length < 32) {
            // Embedded node stored as a byte string.
            nextNode = raw;
            return (false, false, bytes(""), nextNode);
        }
        revert BadNode();
    }

    function _branchValue(bytes memory node, RLP.Item memory item)
        private
        pure
        returns (bool found, bytes memory value)
    {
        if (item.isList) revert BadNode();
        value = RLP.payload(node, item);
        if (value.length == 0) return (false, bytes(""));
        return (true, value);
    }

    function _nodeFor(bytes[] memory proof, bytes32 expected) private pure returns (bytes memory) {
        for (uint256 i = 0; i < proof.length; i++) {
            if (keccak256(proof[i]) == expected) return proof[i];
        }
        revert BadProof();
    }

    function _nibbles(bytes32 hash) private pure returns (bytes memory out) {
        out = new bytes(64);
        for (uint256 i = 0; i < 32; i++) {
            out[2 * i] = bytes1(uint8(hash[i]) >> 4);
            out[2 * i + 1] = bytes1(uint8(hash[i]) & 0x0f);
        }
    }

    function _decodeCompact(bytes memory compact) private pure returns (bytes memory decoded, bool isLeaf) {
        if (compact.length == 0) revert BadNode();
        bytes memory ns = _nibblesRaw(compact);
        uint8 flag = uint8(ns[0]);
        if (flag > 3) revert BadNode();
        isLeaf = flag >= 2;
        uint256 start = (flag & 1) == 1 ? 1 : 2;
        if (start > ns.length) revert BadNode();
        decoded = new bytes(ns.length - start);
        for (uint256 i = start; i < ns.length; i++) {
            decoded[i - start] = ns[i];
        }
    }

    function _nibblesRaw(bytes memory data) private pure returns (bytes memory out) {
        out = new bytes(data.length * 2);
        for (uint256 i = 0; i < data.length; i++) {
            out[2 * i] = bytes1(uint8(data[i]) >> 4);
            out[2 * i + 1] = bytes1(uint8(data[i]) & 0x0f);
        }
    }

    function _prefixMatch(bytes memory path, uint256 offset, bytes memory prefix) private pure returns (bool) {
        if (offset + prefix.length > path.length) return false;
        for (uint256 i = 0; i < prefix.length; i++) {
            if (path[offset + i] != prefix[i]) return false;
        }
        return true;
    }

    function _toBytes32(bytes memory raw) private pure returns (bytes32 out) {
        assembly {
            out := mload(add(raw, 32))
        }
    }
}
