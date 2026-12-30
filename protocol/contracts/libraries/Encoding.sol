// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

/// @notice Encodings pinned to draft ERC commit b17f7a06bac755084d5754d37ee1e22674d8dd0a.
/// The spend sighash adds a relayer fee and an expiry. The update sighash is
/// the draft encoding.
library Encoding {
    function policyKey(bytes32 secret, bytes32 programHash) internal pure returns (bytes32) {
        return keccak256(abi.encodePacked(secret, programHash));
    }

    function salt(bytes32 secret, uint64 index) internal pure returns (bytes32) {
        return keccak256(abi.encodePacked(secret, bytes8(index)));
    }

    function senderPolicyHash(bytes32 salt_, bytes32 policyKey_) internal pure returns (bytes32) {
        return keccak256(abi.encodePacked(salt_, policyKey_));
    }

    function senderCommitment(uint256 chainId, bytes32 accountOrNote) internal pure returns (bytes32) {
        return keccak256(abi.encodePacked(bytes8(uint64(chainId)), accountOrNote));
    }

    function senderCommitment(uint256 chainId, address account) internal pure returns (bytes32) {
        return keccak256(abi.encodePacked(bytes8(uint64(chainId)), account));
    }

    /// @notice Draft update sighash, used by `PolicyStore.set`.
    function updateSighash(
        uint256 chainId,
        address store,
        bytes32 policyKey_,
        uint64 nonce,
        bytes32 newCommitment
    ) internal pure returns (bytes32) {
        return keccak256(abi.encodePacked(bytes8(uint64(chainId)), store, policyKey_, bytes8(nonce), newCommitment));
    }

    function spendSighash(
        uint256 chainId,
        address account,
        address recipient,
        uint256 amount,
        bytes32 calldataHash,
        uint64 nonce,
        address feeRecipient,
        uint256 feeAmount,
        uint64 expiry
    ) internal pure returns (bytes32) {
        return keccak256(abi.encodePacked(
            bytes32("PPK_SPEND_V2"),
            bytes8(uint64(chainId)),
            account,
            recipient,
            amount,
            calldataHash,
            bytes8(nonce),
            feeRecipient,
            feeAmount,
            bytes8(expiry)
        ));
    }

    /// @notice Sender commitment for a follower spend.
    /// Binds the L1 source store, the destination chain, and the destination account.
    /// Chain ids are full uint256 values. The L1 encodings above keep the draft's 8-byte form.
    function followerSenderCommitment(
        uint256 l1ChainId,
        address l1Store,
        uint256 destChainId,
        address destAccount
    ) internal pure returns (bytes32) {
        return keccak256(abi.encodePacked(
            bytes32("PPK_FOLLOW_SENDER_V1"),
            l1ChainId,
            l1Store,
            destChainId,
            destAccount
        ));
    }

    /// @notice Sighash for a follower spend.
    /// Domain-separated from an L1 spend. Binds source store, destination chain,
    /// destination account, nonce, and the cited L1 root.
    function followerSpendSighash(
        uint256 l1ChainId,
        address l1Store,
        uint256 destChainId,
        address destAccount,
        address recipient,
        uint256 amount,
        bytes32 calldataHash,
        uint64 nonce,
        address feeRecipient,
        uint256 feeAmount,
        uint64 expiry,
        uint256 root
    ) internal pure returns (bytes32) {
        return keccak256(abi.encodePacked(
            bytes32("PPK_FOLLOW_SPEND_V1"),
            l1ChainId,
            l1Store,
            destChainId,
            destAccount,
            recipient,
            amount,
            calldataHash,
            bytes8(nonce),
            feeRecipient,
            feeAmount,
            bytes8(expiry),
            root
        ));
    }

    /// @notice Sighash for a follower escape.
    /// Domain-separated from a private follower spend. It does not bind the
    /// transported root. The public path binds the policy key and the proven
    /// L1 commitment instead, so a later root observation does not by itself
    /// invalidate an escape approval.
    function followerEscapeSighash(
        uint256 l1ChainId,
        address l1Store,
        uint256 destChainId,
        address destAccount,
        address recipient,
        uint256 amount,
        bytes32 calldataHash,
        uint64 nonce,
        address feeRecipient,
        uint256 feeAmount,
        uint64 expiry
    ) internal pure returns (bytes32) {
        return keccak256(abi.encodePacked(
            bytes32("PPK_FOLLOW_ESCAPE_V1"),
            l1ChainId,
            l1Store,
            destChainId,
            destAccount,
            recipient,
            amount,
            calldataHash,
            bytes8(nonce),
            feeRecipient,
            feeAmount,
            bytes8(expiry)
        ));
    }

    function limbs(bytes32 word) internal pure returns (uint256 hi, uint256 lo) {
        hi = uint256(word) >> 128;
        lo = uint256(word) & type(uint128).max;
    }
}
