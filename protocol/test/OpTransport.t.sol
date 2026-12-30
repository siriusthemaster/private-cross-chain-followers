// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

import {Test} from "forge-std/Test.sol";
import {OpStackL1RootTransport} from "../contracts/OpStackL1RootTransport.sol";
import {MockL1Block} from "../contracts/MockL1Block.sol";
import {FollowerAccount} from "../contracts/FollowerAccount.sol";
import {IPolicyVerifier} from "../contracts/interfaces/IPolicyVerifier.sol";
import {L1Header} from "../contracts/libraries/L1Header.sol";
import {MerklePatricia} from "../contracts/libraries/MerklePatricia.sol";

contract AcceptOpVerifier is IPolicyVerifier {
    function verifierId() external pure returns (bytes32) {
        return bytes32(uint256(7));
    }

    function verify(bytes calldata, uint256[17] calldata) external pure {}
}

/// @notice Verifies the OP Stack transport against real eth_getProof data from anvil.
contract OpTransportTest is Test {
    OpStackL1RootTransport transport;
    address store;
    uint256 root;
    bytes rlpHeader;
    bytes32 blockHash;
    uint256 blockNumber;
    uint256 timestamp;
    bytes[] accountProof;
    bytes[] rootStorageProof;
    bytes32 policyKey;
    bytes[] commitmentAccountProof;
    bytes[] commitmentStorageProof;
    bytes32 nextBlockHash;
    uint256 nextBlockNumber;
    uint256 nextTimestamp;
    bytes nextRlpHeader;
    bytes[] nextAccountProof;
    bytes[] nextRootStorageProof;
    bytes[] nextCommitmentAccountProof;
    bytes[] nextCommitmentStorageProof;
    uint256 rotatedRoot;
    bytes32 rotatedBlockHash;
    uint256 rotatedBlockNumber;
    uint256 rotatedTimestamp;
    bytes rotatedRlpHeader;
    bytes[] rotatedAccountProof;
    bytes[] rotatedRootStorageProof;
    bytes[] rotatedCommitmentAccountProof;
    bytes[] rotatedCommitmentStorageProof;
    address constant L1_BLOCK = 0x4200000000000000000000000000000000000015;

    function setUp() public {
        string[] memory cmd = new string[](2);
        cmd[0] = "python3";
        cmd[1] = "scripts/l1-proof-fixture.py";
        vm.ffi(cmd);
        string memory json = vm.readFile("/tmp/ppk-l1-proof.json");
        store = vm.parseJsonAddress(json, ".store");
        root = vm.parseJsonUint(json, ".currentRoot");
        rlpHeader = vm.parseJsonBytes(json, ".rlpHeader");
        blockHash = vm.parseJsonBytes32(json, ".blockHash");
        blockNumber = vm.parseJsonUint(json, ".blockNumber");
        timestamp = vm.parseJsonUint(json, ".timestamp");
        accountProof = vm.parseJsonBytesArray(json, ".accountProof");
        rootStorageProof = vm.parseJsonBytesArray(json, ".rootStorageProof");
        policyKey = vm.parseJsonBytes32(json, ".policyKey");
        commitmentAccountProof = vm.parseJsonBytesArray(json, ".commitmentAccountProof");
        commitmentStorageProof = vm.parseJsonBytesArray(json, ".commitmentStorageProof");
        nextBlockHash = vm.parseJsonBytes32(json, ".nextBlockHash");
        nextBlockNumber = vm.parseJsonUint(json, ".nextBlockNumber");
        nextTimestamp = vm.parseJsonUint(json, ".nextTimestamp");
        nextRlpHeader = vm.parseJsonBytes(json, ".nextRlpHeader");
        nextAccountProof = vm.parseJsonBytesArray(json, ".nextAccountProof");
        nextRootStorageProof = vm.parseJsonBytesArray(json, ".nextRootStorageProof");
        nextCommitmentAccountProof = vm.parseJsonBytesArray(json, ".nextCommitmentAccountProof");
        nextCommitmentStorageProof = vm.parseJsonBytesArray(json, ".nextCommitmentStorageProof");
        rotatedRoot = vm.parseJsonUint(json, ".rotatedRoot");
        rotatedBlockHash = vm.parseJsonBytes32(json, ".rotatedBlockHash");
        rotatedBlockNumber = vm.parseJsonUint(json, ".rotatedBlockNumber");
        rotatedTimestamp = vm.parseJsonUint(json, ".rotatedTimestamp");
        rotatedRlpHeader = vm.parseJsonBytes(json, ".rotatedRlpHeader");
        rotatedAccountProof = vm.parseJsonBytesArray(json, ".rotatedAccountProof");
        rotatedRootStorageProof = vm.parseJsonBytesArray(json, ".rotatedRootStorageProof");
        rotatedCommitmentAccountProof = vm.parseJsonBytesArray(json, ".rotatedCommitmentAccountProof");
        rotatedCommitmentStorageProof = vm.parseJsonBytesArray(json, ".rotatedCommitmentStorageProof");

        MockL1Block mock = new MockL1Block();
        vm.etch(L1_BLOCK, address(mock).code);
        MockL1Block(L1_BLOCK).setL1BlockValues(
            uint64(blockNumber), uint64(timestamp), blockHash
        );
        vm.warp(timestamp);
        transport = new OpStackL1RootTransport(31337, store);
    }

    function test_headerHashMatchesFixture() public view {
        assertEq(L1Header.hash(rlpHeader), blockHash);
        L1Header.Header memory header = L1Header.decode(rlpHeader);
        assertEq(header.number, blockNumber);
        assertEq(header.timestamp, timestamp);
    }

    function test_submitRootFromRealProof() public {
        transport.submitRoot(rlpHeader, accountProof, rootStorageProof);
        assertEq(transport.currentRoot(), root);
        assertEq(transport.observedL1Block(), blockNumber);
        assertEq(transport.observedL1Timestamp(), timestamp);
        assertEq(transport.transportKind(), bytes32("OPSTACK"));
        transport.requireRecentRoot(root);
    }

    function test_tamperedHeaderRejected() public {
        bytes memory bad = rlpHeader;
        bad[bad.length - 1] = bytes1(uint8(bad[bad.length - 1]) ^ 1);
        vm.expectRevert(OpStackL1RootTransport.HeaderMismatch.selector);
        transport.submitRoot(bad, accountProof, rootStorageProof);
    }

    function test_tamperedAccountProofRejected() public {
        bytes[] memory bad = accountProof;
        bad[bad.length - 1][bad[bad.length - 1].length - 1] =
            bytes1(uint8(bad[bad.length - 1][bad[bad.length - 1].length - 1]) ^ 1);
        vm.expectRevert();
        transport.submitRoot(rlpHeader, bad, rootStorageProof);
    }

    function test_tamperedStorageProofRejected() public {
        bytes[] memory bad = rootStorageProof;
        bad[bad.length - 1][0] = bytes1(uint8(bad[bad.length - 1][0]) ^ 1);
        vm.expectRevert();
        transport.submitRoot(rlpHeader, accountProof, bad);
    }

    function test_wrongStoreRejected() public {
        OpStackL1RootTransport other = new OpStackL1RootTransport(31337, address(0xBEEF));
        vm.expectRevert();
        other.submitRoot(rlpHeader, accountProof, rootStorageProof);
    }

    function test_sameObservationCannotBeResubmitted() public {
        transport.submitRoot(rlpHeader, accountProof, rootStorageProof);
        vm.expectRevert(OpStackL1RootTransport.ObservationNotNewer.selector);
        transport.submitRoot(rlpHeader, accountProof, rootStorageProof);
    }

    function test_lateSubmissionDoesNotRefreshAge() public {
        vm.warp(timestamp + 100);
        transport.submitRoot(rlpHeader, accountProof, rootStorageProof);
        assertEq(transport.observedL1Timestamp(), timestamp);
        vm.warp(timestamp + transport.maxRootAge());
        transport.requireRecentRoot(root);
        vm.warp(timestamp + transport.maxRootAge() + 1);
        vm.expectRevert();
        transport.requireRecentRoot(root);
    }

    function test_provenEmptyCommitment() public {
        transport.submitRoot(rlpHeader, accountProof, rootStorageProof);
        bytes32 stored = transport.provenPolicyCommitment(
            policyKey, rlpHeader, commitmentAccountProof, commitmentStorageProof
        );
        assertEq(stored, bytes32(0));
    }

    function test_escapeSurvivesL1BlockAdvanceInsideBound() public {
        transport.submitRoot(rlpHeader, accountProof, rootStorageProof);
        MockL1Block(L1_BLOCK).setL1BlockValues(uint64(nextBlockNumber), uint64(nextTimestamp), nextBlockHash);
        AcceptOpVerifier verifier = new AcceptOpVerifier();
        FollowerAccount account = new FollowerAccount(transport, verifier, bytes32(uint256(0xA11CE)));
        vm.deal(address(account), 1 ether);
        account.escape(
            address(0xBEEF),
            1,
            "",
            address(0),
            0,
            type(uint64).max,
            policyKey,
            rlpHeader,
            commitmentAccountProof,
            commitmentStorageProof,
            hex"01"
        );
        assertEq(account.nonce(), 1);

        vm.warp(timestamp + transport.maxRootAge() + 1);
        vm.deal(address(account), 1 ether);
        vm.expectRevert();
        account.escape(
            address(0xBEEF),
            1,
            "",
            address(0),
            0,
            type(uint64).max,
            policyKey,
            rlpHeader,
            commitmentAccountProof,
            commitmentStorageProof,
            hex"01"
        );
    }

    function test_escapeSurvivesSubmitRootOfSameRoot() public {
        transport.submitRoot(rlpHeader, accountProof, rootStorageProof);
        MockL1Block(L1_BLOCK).setL1BlockValues(uint64(nextBlockNumber), uint64(nextTimestamp), nextBlockHash);
        vm.warp(nextTimestamp);
        transport.submitRoot(nextRlpHeader, nextAccountProof, nextRootStorageProof);
        assertEq(transport.currentRoot(), root);

        AcceptOpVerifier verifier = new AcceptOpVerifier();
        FollowerAccount account = new FollowerAccount(transport, verifier, bytes32(uint256(0xA11CE)));
        vm.deal(address(account), 1 ether);
        // The earlier observation is still retained and still names the current root.
        account.escape(
            address(0xBEEF),
            1,
            "",
            address(0),
            0,
            type(uint64).max,
            policyKey,
            rlpHeader,
            commitmentAccountProof,
            commitmentStorageProof,
            hex"01"
        );
        // A fresh proof of the live L1Block also works in the same call path.
        account.escape(
            address(0xBEEF),
            1,
            "",
            address(0),
            0,
            type(uint64).max,
            policyKey,
            nextRlpHeader,
            nextCommitmentAccountProof,
            nextCommitmentStorageProof,
            hex"01"
        );
        assertEq(account.nonce(), 2);
        transport.requireRecentRoot(root);
    }

    function test_escapeAcceptsLiveProofAfterL1BlockAdvance() public {
        transport.submitRoot(rlpHeader, accountProof, rootStorageProof);
        MockL1Block(L1_BLOCK).setL1BlockValues(uint64(nextBlockNumber), uint64(nextTimestamp), nextBlockHash);
        vm.warp(nextTimestamp);
        AcceptOpVerifier verifier = new AcceptOpVerifier();
        FollowerAccount account = new FollowerAccount(transport, verifier, bytes32(uint256(0xA11CE)));
        vm.deal(address(account), 1 ether);
        account.escape(
            address(0xBEEF),
            1,
            "",
            address(0),
            0,
            type(uint64).max,
            policyKey,
            nextRlpHeader,
            nextCommitmentAccountProof,
            nextCommitmentStorageProof,
            hex"01"
        );
        assertEq(account.nonce(), 1);
    }

    function test_recordedObservationRejectedAfterRootRotation() public {
        transport.submitRoot(rlpHeader, accountProof, rootStorageProof);
        MockL1Block(L1_BLOCK).setL1BlockValues(
            uint64(rotatedBlockNumber), uint64(rotatedTimestamp), rotatedBlockHash
        );
        vm.warp(rotatedTimestamp);
        transport.submitRoot(rotatedRlpHeader, rotatedAccountProof, rotatedRootStorageProof);
        assertEq(transport.currentRoot(), rotatedRoot);
        vm.expectRevert(OpStackL1RootTransport.ObservationMismatch.selector);
        transport.provenPolicyCommitment(
            policyKey, rlpHeader, commitmentAccountProof, commitmentStorageProof
        );
        vm.expectRevert();
        transport.requireRecentRoot(root);
        transport.requireRecentRoot(rotatedRoot);
    }

    function test_escapeUnsupportedOnSimulatedPathIsSeparate() public {
        transport.submitRoot(rlpHeader, accountProof, rootStorageProof);
        AcceptOpVerifier verifier = new AcceptOpVerifier();
        FollowerAccount account = new FollowerAccount(transport, verifier, bytes32(uint256(0xA11CE)));
        vm.deal(address(account), 1 ether);
        account.escape(
            address(0xBEEF),
            1,
            "",
            address(0),
            0,
            type(uint64).max,
            policyKey,
            rlpHeader,
            commitmentAccountProof,
            commitmentStorageProof,
            hex"01"
        );
        assertEq(account.nonce(), 1);
        assertEq(address(0xBEEF).balance, 1);
    }

    function test_patriciaRejectsTamperedNode() public {
        L1Header.Header memory header = L1Header.decode(rlpHeader);
        (bool found,) = MerklePatricia.verify(header.stateRoot, abi.encodePacked(store), accountProof);
        assertTrue(found);
        bytes[] memory bad = accountProof;
        bad[0][0] = bytes1(uint8(bad[0][0]) ^ 1);
        vm.expectRevert();
        this.verifyExternal(header.stateRoot, abi.encodePacked(store), bad);
    }

    function verifyExternal(bytes32 stateRoot, bytes memory key, bytes[] memory proof) external pure {
        MerklePatricia.verify(stateRoot, key, proof);
    }
}
