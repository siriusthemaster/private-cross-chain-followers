// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

import {IL1RootTransport} from "./interfaces/IL1RootTransport.sol";
import {IL1Block} from "./interfaces/IL1Block.sol";
import {RootAge} from "./libraries/RootAge.sol";
import {L1Header} from "./libraries/L1Header.sol";
import {MerklePatricia} from "./libraries/MerklePatricia.sol";
import {RLP} from "./libraries/RLP.sol";

/// @title OpStackL1RootTransport
/// @notice Permissionless OP Stack style transport for an L1 policy root.
/// @dev Reads the L1 block hash, number, and timestamp from the L1Block
/// predeploy at 0x4200000000000000000000000000000000000015. Anyone may submit
/// the RLP header of that block plus Merkle-Patricia proofs of the PolicyStore
/// account and of `currentRoot` at storage slot 5.
///
/// The local demo etches a mock predeploy at that address and writes the hash
/// of an anvil L1 block. A real OP Stack chain updates the predeploy itself.
/// This contract does not implement an Arbitrum path. Arbitrum contracts can
/// read an approximate L1 block number, but they cannot read an L1 block hash
/// or an L1 state root.
contract OpStackL1RootTransport is IL1RootTransport {
    bytes32 public constant KIND = "OPSTACK";
    address public constant L1_BLOCK = 0x4200000000000000000000000000000000000015;
    uint256 public constant CURRENT_ROOT_SLOT = 5;
    uint256 public constant POLICY_COMMITMENTS_SLOT = 0;

    uint256 public immutable l1ChainId_;
    address public immutable l1Store_;

    uint256 public constant MAX_OBSERVATIONS = 128;

    struct Observation {
        uint64 number;
        uint64 timestamp;
        uint256 root;
        bool known;
    }

    uint256 public currentRoot_;
    uint256 public observedL1Block_;
    uint256 public observedL1Timestamp_;
    bytes32 public observedL1Hash_;
    uint256 public observationCount;
    mapping(bytes32 => Observation) public observations;
    mapping(uint256 => bytes32) public observationHashAt;

    error ZeroStore();
    error ZeroRoot();
    error HeaderMismatch();
    error ObservationNotNewer();
    error NoRoot();
    error UnknownRoot();
    error BadAccountProof();
    error BadStorageProof();
    error ObservationMismatch();

    event RootObserved(uint256 indexed root, uint256 l1Block, uint256 l1Timestamp, bytes32 l1Hash);

    constructor(uint256 l1ChainId__, address l1Store__) {
        if (l1Store__ == address(0)) revert ZeroStore();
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

    function observedL1Hash() external view returns (bytes32) {
        return observedL1Hash_;
    }

    function maxRootAge() external pure returns (uint256) {
        return RootAge.MAX_ROOT_AGE_SECONDS;
    }

    function supportsProvenEscape() external pure returns (bool) {
        return true;
    }

    /// @notice Prove and record the PolicyStore root at the current L1Block view.
    function submitRoot(bytes calldata rlpHeader, bytes[] calldata accountProof, bytes[] calldata storageProof)
        external
    {
        (bytes32 blockHash, L1Header.Header memory header) = _checkedHeader(rlpHeader);
        if (header.number <= observedL1Block_) revert ObservationNotNewer();
        RootAge.requireFresh(header.timestamp, block.timestamp);

        bytes32 storageRoot = _accountStorageRoot(header.stateRoot, accountProof);
        uint256 root = _storageUint(storageRoot, bytes32(CURRENT_ROOT_SLOT), storageProof);
        if (root == 0) revert ZeroRoot();

        currentRoot_ = root;
        observedL1Block_ = header.number;
        observedL1Timestamp_ = header.timestamp;
        observedL1Hash_ = blockHash;
        _remember(blockHash, header.number, header.timestamp, root);
        emit RootObserved(root, header.number, header.timestamp, blockHash);
    }

    /// @inheritdoc IL1RootTransport
    function requireRecentRoot(uint256 root) external view {
        if (currentRoot_ == 0) revert NoRoot();
        if (root != currentRoot_) revert UnknownRoot();
        RootAge.requireFresh(observedL1Timestamp_, block.timestamp);
    }

    /// @inheritdoc IL1RootTransport
    /// @dev A header is accepted when it matches the live L1Block view, or when
    /// it matches a retained observation whose root is still the current root.
    /// The live path lets escape carry a fresh proof in the same transaction,
    /// so a concurrent `submitRoot` cannot invalidate that proof. A retained
    /// observation remains usable after L1Block advances, until its own L1
    /// timestamp ages out. An observation whose root is no longer current is
    /// rejected, so a recorded rotation still ends the old policy.
    function provenPolicyCommitment(
        bytes32 policyKey,
        bytes calldata rlpHeader,
        bytes[] calldata accountProof,
        bytes[] calldata storageProof
    ) external view returns (bytes32 stored) {
        (, L1Header.Header memory header) = _headerMatchingLiveOrRetained(rlpHeader);
        RootAge.requireFresh(header.timestamp, block.timestamp);

        bytes32 storageRoot = _accountStorageRoot(header.stateRoot, accountProof);
        bytes32 slot = keccak256(abi.encode(policyKey, POLICY_COMMITMENTS_SLOT));
        (bool found, bytes memory raw) = MerklePatricia.verify(storageRoot, abi.encodePacked(slot), storageProof);
        if (!found) return bytes32(0);
        return bytes32(_rlpUint(raw));
    }

    function _checkedHeader(bytes calldata rlpHeader)
        private
        view
        returns (bytes32 blockHash, L1Header.Header memory header)
    {
        IL1Block l1 = IL1Block(L1_BLOCK);
        blockHash = L1Header.hash(rlpHeader);
        if (blockHash != l1.hash()) revert HeaderMismatch();
        header = L1Header.decode(rlpHeader);
        if (header.number != uint256(l1.number()) || header.timestamp != uint256(l1.timestamp())) {
            revert HeaderMismatch();
        }
    }

    function _headerMatchingLiveOrRetained(bytes calldata rlpHeader)
        private
        view
        returns (bytes32 blockHash, L1Header.Header memory header)
    {
        blockHash = L1Header.hash(rlpHeader);
        header = L1Header.decode(rlpHeader);
        IL1Block l1 = IL1Block(L1_BLOCK);
        bool live = blockHash == l1.hash() && header.number == uint256(l1.number())
            && header.timestamp == uint256(l1.timestamp());
        if (live) return (blockHash, header);

        Observation memory seen = observations[blockHash];
        if (
            seen.known && seen.number == header.number && seen.timestamp == header.timestamp
                && seen.root == currentRoot_ && currentRoot_ != 0
        ) {
            return (blockHash, header);
        }
        revert ObservationMismatch();
    }

    function _remember(bytes32 blockHash, uint256 number, uint256 timestamp, uint256 root) private {
        observations[blockHash] = Observation({
            number: uint64(number),
            timestamp: uint64(timestamp),
            root: root,
            known: true
        });
        observationHashAt[observationCount] = blockHash;
        observationCount += 1;
        if (observationCount > MAX_OBSERVATIONS) {
            bytes32 stale = observationHashAt[observationCount - MAX_OBSERVATIONS - 1];
            delete observations[stale];
        }
    }

    function _accountStorageRoot(bytes32 stateRoot, bytes[] calldata accountProof)
        private
        view
        returns (bytes32 storageRoot)
    {
        (bool found, bytes memory accountRlp) =
            MerklePatricia.verify(stateRoot, abi.encodePacked(l1Store_), accountProof);
        if (!found) revert BadAccountProof();
        RLP.Item[] memory fields = RLP.decodeList(accountRlp);
        if (fields.length != 4) revert BadAccountProof();
        bytes memory raw = RLP.payload(accountRlp, fields[2]);
        if (raw.length != 32) revert BadAccountProof();
        assembly {
            storageRoot := mload(add(raw, 32))
        }
        if (storageRoot == bytes32(0)) revert BadAccountProof();
    }

    function _storageUint(bytes32 storageRoot, bytes32 slot, bytes[] calldata storageProof)
        private
        pure
        returns (uint256)
    {
        (bool found, bytes memory raw) = MerklePatricia.verify(storageRoot, abi.encodePacked(slot), storageProof);
        if (!found) revert BadStorageProof();
        return _rlpUint(raw);
    }

    function _rlpUint(bytes memory raw) private pure returns (uint256) {
        RLP.Item memory item = RLP.decodeItem(raw, 0);
        if (item.isList || item.next != raw.length) revert BadStorageProof();
        return RLP.toUint(RLP.payload(raw, item));
    }
}
