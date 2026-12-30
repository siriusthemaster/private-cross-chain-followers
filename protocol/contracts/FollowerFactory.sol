// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

import {FollowerAccount} from "./FollowerAccount.sol";
import {IL1RootTransport} from "./interfaces/IL1RootTransport.sol";
import {IPolicyVerifier} from "./interfaces/IPolicyVerifier.sol";
import {Encoding} from "./libraries/Encoding.sol";

/// @notice CREATE2 factory for follower accounts.
/// The address depends on `senderPolicyHash` and on the transport and verifier
/// this factory was deployed with. The policy itself is not an input.
contract FollowerFactory {
    IL1RootTransport public immutable transport;
    IPolicyVerifier public immutable verifier;

    error ZeroPolicyHash();
    error PredictMismatch();

    event FollowerCreated(address indexed account, bytes32 indexed senderPolicyHash);

    constructor(IL1RootTransport transport_, IPolicyVerifier verifier_) {
        transport = transport_;
        verifier = verifier_;
    }

    function create(bytes32 senderPolicyHash) public returns (address account) {
        if (senderPolicyHash == bytes32(0)) revert ZeroPolicyHash();
        account = predict(senderPolicyHash);
        if (account.code.length == 0) {
            address deployed = address(new FollowerAccount{salt: senderPolicyHash}(transport, verifier, senderPolicyHash));
            if (deployed != account) revert PredictMismatch();
            emit FollowerCreated(account, senderPolicyHash);
        }
    }

    /// @notice Deploy a funded counterfactual follower if needed, then spend.
    function createAndSpend(
        bytes32 senderPolicyHash,
        address recipient,
        uint256 amount,
        bytes calldata data,
        address feeRecipient,
        uint256 feeAmount,
        uint64 expiry,
        uint256 root,
        bytes calldata proof
    ) external returns (address account) {
        account = create(senderPolicyHash);
        FollowerAccount(payable(account)).spend(
            recipient, amount, data, feeRecipient, feeAmount, expiry, root, proof
        );
    }

    /// @notice Deploy a funded counterfactual follower if needed, then escape.
    /// The policy key is revealed by this call.
    function createAndEscape(
        bytes32 senderPolicyHash,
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
    ) external returns (address account) {
        account = create(senderPolicyHash);
        FollowerAccount(payable(account)).escape(
            recipient,
            amount,
            data,
            feeRecipient,
            feeAmount,
            expiry,
            policyKey,
            rlpHeader,
            accountProof,
            storageProof,
            proof
        );
    }

    function predict(bytes32 senderPolicyHash) public view returns (address) {
        bytes32 initHash = keccak256(
            abi.encodePacked(
                type(FollowerAccount).creationCode,
                abi.encode(transport, verifier, senderPolicyHash)
            )
        );
        return address(uint160(uint256(keccak256(abi.encodePacked(bytes1(0xff), address(this), senderPolicyHash, initHash)))));
    }

    function policyHashFor(bytes32 secret, uint64 index, bytes32 policyKey) external pure returns (bytes32) {
        return Encoding.senderPolicyHash(Encoding.salt(secret, index), policyKey);
    }
}
