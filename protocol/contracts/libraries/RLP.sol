// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

/// @notice Minimal RLP reader for block headers and Merkle-Patricia nodes.
library RLP {
    error Truncated();
    error BadLength();
    error NotAList();
    error NotBytes();
    error TrailingBytes();

    struct Item {
        uint256 start;
        uint256 payloadOffset;
        uint256 payloadLength;
        bool isList;
        uint256 next;
    }

    function decodeItem(bytes memory data, uint256 offset) internal pure returns (Item memory item) {
        if (offset >= data.length) revert Truncated();
        item.start = offset;
        uint8 prefix = uint8(data[offset]);
        if (prefix < 0x80) {
            item.payloadOffset = offset;
            item.payloadLength = 1;
            item.isList = false;
            item.next = offset + 1;
            return item;
        }
        if (prefix <= 0xb7) {
            uint256 len = prefix - 0x80;
            uint256 payloadAt = offset + 1;
            if (payloadAt + len > data.length) revert Truncated();
            item.payloadOffset = payloadAt;
            item.payloadLength = len;
            item.isList = false;
            item.next = payloadAt + len;
            return item;
        }
        if (prefix <= 0xbf) {
            uint256 lenlen = prefix - 0xb7;
            uint256 lenAt = offset + 1;
            if (lenAt + lenlen > data.length) revert Truncated();
            uint256 len = _readLength(data, lenAt, lenlen);
            uint256 payloadAt = lenAt + lenlen;
            if (len < 56 || payloadAt + len > data.length) revert BadLength();
            item.payloadOffset = payloadAt;
            item.payloadLength = len;
            item.isList = false;
            item.next = payloadAt + len;
            return item;
        }
        if (prefix <= 0xf7) {
            uint256 len = prefix - 0xc0;
            uint256 payloadAt = offset + 1;
            if (payloadAt + len > data.length) revert Truncated();
            item.payloadOffset = payloadAt;
            item.payloadLength = len;
            item.isList = true;
            item.next = payloadAt + len;
            return item;
        }
        uint256 listLenLen = prefix - 0xf7;
        uint256 listLenAt = offset + 1;
        if (listLenAt + listLenLen > data.length) revert Truncated();
        uint256 listLen = _readLength(data, listLenAt, listLenLen);
        uint256 listPayloadAt = listLenAt + listLenLen;
        if (listLen < 56 || listPayloadAt + listLen > data.length) revert BadLength();
        item.payloadOffset = listPayloadAt;
        item.payloadLength = listLen;
        item.isList = true;
        item.next = listPayloadAt + listLen;
    }

    function decodeList(bytes memory data) internal pure returns (Item[] memory items) {
        Item memory outer = decodeItem(data, 0);
        if (!outer.isList) revert NotAList();
        if (outer.next != data.length) revert TrailingBytes();
        uint256 count = itemCount(data, outer);
        items = new Item[](count);
        uint256 cursor = outer.payloadOffset;
        for (uint256 i = 0; i < count; i++) {
            items[i] = decodeItem(data, cursor);
            cursor = items[i].next;
        }
    }

    function itemCount(bytes memory data, Item memory list) internal pure returns (uint256 count) {
        if (!list.isList) revert NotAList();
        uint256 cursor = list.payloadOffset;
        uint256 end = list.payloadOffset + list.payloadLength;
        while (cursor < end) {
            Item memory childItem = decodeItem(data, cursor);
            if (childItem.next > end) revert Truncated();
            cursor = childItem.next;
            count += 1;
        }
        if (cursor != end) revert Truncated();
    }

    function encoding(bytes memory data, Item memory item) internal pure returns (bytes memory) {
        return slice(data, item.start, item.next - item.start);
    }

    function slice(bytes memory data, uint256 start, uint256 length) internal pure returns (bytes memory out) {
        if (start + length > data.length) revert Truncated();
        out = new bytes(length);
        for (uint256 i = 0; i < length; i++) {
            out[i] = data[start + i];
        }
    }

    function payload(bytes memory data, Item memory item) internal pure returns (bytes memory) {
        if (item.isList) revert NotBytes();
        return slice(data, item.payloadOffset, item.payloadLength);
    }

    function toUint(bytes memory raw) internal pure returns (uint256 value) {
        if (raw.length > 32) revert BadLength();
        if (raw.length > 1 && raw[0] == 0) revert BadLength();
        for (uint256 i = 0; i < raw.length; i++) {
            value = (value << 8) | uint8(raw[i]);
        }
    }

    function _readLength(bytes memory data, uint256 start, uint256 lenlen) private pure returns (uint256 len) {
        if (lenlen == 0 || lenlen > 8) revert BadLength();
        if (data[start] == 0) revert BadLength();
        for (uint256 i = 0; i < lenlen; i++) {
            len = (len << 8) | uint8(data[start + i]);
        }
    }
}
