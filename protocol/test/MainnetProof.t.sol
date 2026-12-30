// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

import {Test} from "forge-std/Test.sol";
import {L1Header} from "../contracts/libraries/L1Header.sol";
import {MerklePatricia} from "../contracts/libraries/MerklePatricia.sol";
import {RLP} from "../contracts/libraries/RLP.sol";

/// @notice Checks the header and Patricia libraries against a committed
/// Ethereum mainnet header and eth_getProof. The fixture is offline.
contract MainnetProofTest is Test {
    function test_mainnetHeaderAndProof() public view {
        string memory json = vm.readFile("test/fixtures/mainnet-proof.json");
        bytes memory rlpHeader = vm.parseJsonBytes(json, ".rlpHeader");
        bytes32 blockHash = vm.parseJsonBytes32(json, ".blockHash");
        uint256 blockNumber = vm.parseJsonUint(json, ".blockNumber");
        uint256 timestamp = vm.parseJsonUint(json, ".timestamp");
        bytes32 stateRoot = vm.parseJsonBytes32(json, ".stateRoot");
        address account = vm.parseJsonAddress(json, ".account");
        bytes[] memory accountProof = vm.parseJsonBytesArray(json, ".accountProof");
        bytes32 slot = vm.parseJsonBytes32(json, ".storageSlot");
        bytes[] memory storageProof = vm.parseJsonBytesArray(json, ".storageProof");
        bytes32 storageValue = vm.parseJsonBytes32(json, ".storageValue");
        bytes32 storageHash = vm.parseJsonBytes32(json, ".storageHash");

        assertEq(L1Header.hash(rlpHeader), blockHash);
        L1Header.Header memory header = L1Header.decode(rlpHeader);
        assertEq(header.number, blockNumber);
        assertEq(header.timestamp, timestamp);
        assertEq(header.stateRoot, stateRoot);

        (bool found, bytes memory accountRlp) =
            MerklePatricia.verify(stateRoot, abi.encodePacked(account), accountProof);
        assertTrue(found);
        RLP.Item[] memory fields = RLP.decodeList(accountRlp);
        assertEq(fields.length, 4);
        bytes memory rawRoot = RLP.payload(accountRlp, fields[2]);
        assertEq(rawRoot.length, 32);
        bytes32 provenStorageRoot;
        assembly {
            provenStorageRoot := mload(add(rawRoot, 32))
        }
        assertEq(provenStorageRoot, storageHash);

        (bool slotFound, bytes memory rawValue) =
            MerklePatricia.verify(provenStorageRoot, abi.encodePacked(slot), storageProof);
        assertTrue(slotFound);
        RLP.Item memory item = RLP.decodeItem(rawValue, 0);
        bytes memory payload = RLP.payload(rawValue, item);
        assertEq(payload.length, 32);
        bytes32 provenValue;
        assembly {
            provenValue := mload(add(payload, 32))
        }
        assertEq(provenValue, storageValue);
    }

    function test_mainnetTamperedHeaderRejected() public view {
        string memory json = vm.readFile("test/fixtures/mainnet-proof.json");
        bytes memory rlpHeader = vm.parseJsonBytes(json, ".rlpHeader");
        bytes32 blockHash = vm.parseJsonBytes32(json, ".blockHash");
        rlpHeader[rlpHeader.length - 1] = bytes1(uint8(rlpHeader[rlpHeader.length - 1]) ^ 1);
        assertTrue(L1Header.hash(rlpHeader) != blockHash);
    }

    function test_mainnetTamperedProofRejected() public {
        string memory json = vm.readFile("test/fixtures/mainnet-proof.json");
        bytes32 stateRoot = vm.parseJsonBytes32(json, ".stateRoot");
        address account = vm.parseJsonAddress(json, ".account");
        bytes[] memory accountProof = vm.parseJsonBytesArray(json, ".accountProof");
        accountProof[0][0] = bytes1(uint8(accountProof[0][0]) ^ 1);
        vm.expectRevert();
        this.verifyExternal(stateRoot, abi.encodePacked(account), accountProof);
    }

    function verifyExternal(bytes32 stateRoot, bytes memory key, bytes[] memory proof) external pure {
        MerklePatricia.verify(stateRoot, key, proof);
    }
}
