// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

import {IPolicyVerifier} from "./interfaces/IPolicyVerifier.sol";
import {IL1RootTransport} from "./interfaces/IL1RootTransport.sol";
import {Encoding} from "./libraries/Encoding.sol";

/// @title FollowerAccount
/// @notice Holds funds on a follower chain and a salted commitment to an L1 policy.
/// @dev The account stores no spending key, no policy key, and no L1 user account.
/// A spend is accepted only with a proof that the L1 policy approved this action
/// on this chain, against an L1 root the transport still considers recent.
/// Approvals are domain-separated by source store, destination chain, and account.
///
/// The escape hatch reveals the policy key. That links every follower that
/// committed to the same key. Escape uses the same L1-timestamp age bound as a
/// private spend, so it does not extend revocation.
contract FollowerAccount {
    IL1RootTransport public immutable transport;
    IPolicyVerifier public immutable verifier;
    bytes32 public immutable senderPolicyHash;

    uint64 public nonce;

    error ZeroPolicyHash();
    error CallFailed();
    error Expired();
    error BadFee();
    error EscapeUnsupported();
    error ZeroPolicyKey();

    event Spent(address indexed recipient, uint256 amount, uint64 nonce, bool escape);

    constructor(IL1RootTransport transport_, IPolicyVerifier verifier_, bytes32 senderPolicyHash_) {
        if (senderPolicyHash_ == bytes32(0)) revert ZeroPolicyHash();
        transport = transport_;
        verifier = verifier_;
        senderPolicyHash = senderPolicyHash_;
    }

    receive() external payable {}

    /// @notice Private follower spend against a transported L1 root.
    function spend(
        address recipient,
        uint256 amount,
        bytes calldata data,
        address feeRecipient,
        uint256 feeAmount,
        uint64 expiry,
        uint256 root,
        bytes calldata proof
    ) external {
        transport.requireRecentRoot(root);
        _authorize(recipient, amount, data, feeRecipient, feeAmount, expiry, root, proof, false, bytes32(0), bytes32(0));
        emit Spent(recipient, amount, nonce - 1, false);
        _pay(recipient, amount, data);
        _payFee(feeRecipient, feeAmount);
    }

    /// @notice Public exit that does not need the private tree path.
    /// @dev The caller reveals `policyKey`. The transport proves the L1
    /// commitment at that key against a fresh header: the recorded observation,
    /// or the live L1Block view in this same transaction. An empty slot means
    /// the default policy. The escape sighash does not bind the transported
    /// root. The same age bound applies, so a stopped L1 view still freezes
    /// funds after that bound. Revealing the policy key links accounts that
    /// share it.
    function escape(
        address recipient,
        uint256 amount,
        bytes calldata data,
        address feeRecipient,
        uint256 feeAmount,
        uint64 expiry,
        bytes32 policyKey,
        bytes calldata rlpHeader,
        bytes[] calldata accountProof,
        bytes[] calldata storageProof,
        bytes calldata proof
    ) external {
        if (!transport.supportsProvenEscape()) revert EscapeUnsupported();
        if (policyKey == bytes32(0)) revert ZeroPolicyKey();
        // An empty slot stays zero. The circuit treats zero as the default policy.
        bytes32 stored = transport.provenPolicyCommitment(policyKey, rlpHeader, accountProof, storageProof);
        _authorize(recipient, amount, data, feeRecipient, feeAmount, expiry, 0, proof, true, policyKey, stored);
        emit Spent(recipient, amount, nonce - 1, true);
        _pay(recipient, amount, data);
        _payFee(feeRecipient, feeAmount);
    }

    function _authorize(
        address recipient,
        uint256 amount,
        bytes calldata data,
        address feeRecipient,
        uint256 feeAmount,
        uint64 expiry,
        uint256 root,
        bytes calldata proof,
        bool publicPath,
        bytes32 policyKey,
        bytes32 stored
    ) internal {
        if (block.timestamp > expiry) revert Expired();
        if (feeAmount != 0 && feeRecipient == address(0)) revert BadFee();

        uint256 l1ChainId = transport.l1ChainId();
        address l1Store = transport.l1Store();
        bytes32 sighash;
        if (!publicPath) {
            sighash = Encoding.followerSpendSighash(
                l1ChainId,
                l1Store,
                block.chainid,
                address(this),
                recipient,
                amount,
                keccak256(data),
                nonce,
                feeRecipient,
                feeAmount,
                expiry,
                root
            );
        } else {
            sighash = Encoding.followerEscapeSighash(
                l1ChainId,
                l1Store,
                block.chainid,
                address(this),
                recipient,
                amount,
                keccak256(data),
                nonce,
                feeRecipient,
                feeAmount,
                expiry
            );
        }
        bytes32 sender = Encoding.followerSenderCommitment(
            l1ChainId, l1Store, block.chainid, address(this)
        );

        uint256[17] memory input;
        (input[0], input[1]) = Encoding.limbs(sender);
        (input[2], input[3]) = Encoding.limbs(sighash);
        (input[4], input[5]) = Encoding.limbs(publicPath ? bytes32(0) : bytes32(root));
        (input[6], input[7]) = Encoding.limbs(senderPolicyHash);
        if (publicPath) {
            (input[8], input[9]) = Encoding.limbs(policyKey);
            (input[10], input[11]) = Encoding.limbs(stored);
        }
        (input[12], input[13]) = Encoding.limbs(verifier.verifierId());
        input[14] = 1;
        input[15] = publicPath ? 1 : 0;
        input[16] = 0;
        verifier.verify(proof, input);
        nonce += 1;
    }

    function _pay(address recipient, uint256 amount, bytes calldata data) internal {
        (bool ok,) = recipient.call{value: amount}(data);
        if (!ok) revert CallFailed();
    }

    function _payFee(address feeRecipient, uint256 feeAmount) internal {
        if (feeAmount == 0) return;
        (bool ok,) = feeRecipient.call{value: feeAmount}("");
        if (!ok) revert CallFailed();
    }
}
