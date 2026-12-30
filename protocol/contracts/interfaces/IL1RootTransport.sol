// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

/// @notice How a follower chain learns the L1 policy-tree root.
/// @dev Age is measured in seconds from the L1 timestamp of the observed state.
/// Only the latest accepted root is spendable. A replaced root is unusable as
/// soon as a newer observation is recorded.
interface IL1RootTransport {
    /// @notice Label of this transport.
    function transportKind() external view returns (bytes32);

    /// @notice L1 chain id of the policy store this transport follows.
    function l1ChainId() external view returns (uint256);

    /// @notice L1 PolicyStore address this transport follows.
    function l1Store() external view returns (address);

    /// @notice Latest root accepted from L1, or zero before the first update.
    function currentRoot() external view returns (uint256);

    /// @notice L1 block number of the latest accepted observation.
    function observedL1Block() external view returns (uint256);

    /// @notice L1 timestamp of the latest accepted observation.
    function observedL1Timestamp() external view returns (uint256);

    /// @notice Maximum age, in seconds from the observed L1 timestamp.
    function maxRootAge() external view returns (uint256);

    /// @notice Revert unless `root` is the current root and that observation is
    /// still inside the age bound measured from its L1 timestamp.
    function requireRecentRoot(uint256 root) external view;

    /// @notice True when this transport can prove an L1 policy commitment.
    function supportsProvenEscape() external view returns (bool);

    /// @notice Prove `policyCommitments[policyKey]` against a fresh L1 header.
    /// The header may be the latest recorded observation, an earlier retained
    /// observation whose root is still current, or the live L1Block view.
    /// Returns zero when the slot is empty, which means the default policy.
    /// Reverts if the transport cannot prove L1 storage.
    function provenPolicyCommitment(
        bytes32 policyKey,
        bytes calldata rlpHeader,
        bytes[] calldata accountProof,
        bytes[] calldata storageProof
    ) external view returns (bytes32 stored);
}
