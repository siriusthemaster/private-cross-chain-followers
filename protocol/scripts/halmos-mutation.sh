#!/usr/bin/env bash
# Each Halmos check must fail when the guarded contract check is removed.
set -euo pipefail
cd "$(dirname "$0")/.."
export PATH="${HOME}/.foundry/bin:${HOME}/.local/bin:${PATH}"

run_halmos() {
  local contract="$1"
  local fn="$2"
  halmos --contract "$contract" --function "$fn" --solver-timeout-assertion 0
}

forge build --ast --force >/dev/null

echo "baseline store checks"
run_halmos PolicyStoreHalmosTest check_zeroCommitmentReverts
run_halmos PolicyStoreHalmosTest check_defaultPolicyRestoreReverts
run_halmos PolicyStoreHalmosTest check_staleRootReverts
run_halmos PolicyStoreHalmosTest check_nonceIncrements
run_halmos PolicyStoreHalmosTest check_rootValidAtAge64AndStaleAt65
run_halmos PolicyStoreHalmosTest check_replayReverts
run_halmos PolicyStoreHalmosTest check_sighashBindsRecipient

echo "baseline follower checks"
run_halmos FollowerHalmosTest check_staleViewReverts
run_halmos FollowerHalmosTest check_replacedRootReverts
run_halmos FollowerHalmosTest check_viewValidAtAge768AndStaleAt769
run_halmos FollowerHalmosTest check_sameL1BlockCannotRefresh
run_halmos FollowerHalmosTest check_replayReverts
run_halmos FollowerHalmosTest check_sighashBindsRecipient
run_halmos FollowerHalmosTest check_sighashBindsDestinationChain
run_halmos FollowerHalmosTest check_unknownRootReverts

mutate_and_expect_failure() {
  local file="$1"
  local from="$2"
  local to="$3"
  local contract="$4"
  local check="$5"
  cp "$file" "$file.bak"
  python3 - "$file" "$from" "$to" << 'PY'
import pathlib, sys
path = pathlib.Path(sys.argv[1])
text = path.read_text()
old, new = sys.argv[2], sys.argv[3]
if old not in text:
    raise SystemExit(f"mutation target missing in {path}")
path.write_text(text.replace(old, new, 1))
PY
  forge build --ast --force >/dev/null
  set +e
  run_halmos "$contract" "$check"
  status=$?
  set -e
  mv "$file.bak" "$file"
  forge build --ast --force >/dev/null
  if [[ $status -eq 0 ]]; then
    echo "mutation of $check did not fail"
    exit 1
  fi
  echo "mutation of $check failed as required"
}

mutate_and_expect_failure \
  contracts/PolicyStore.sol \
  'if (newCommitment == bytes32(0)) revert ZeroCommitment();' \
  'if (false && newCommitment == bytes32(0)) revert ZeroCommitment();' \
  PolicyStoreHalmosTest \
  check_zeroCommitmentReverts

mutate_and_expect_failure \
  contracts/PolicyStore.sol \
  'if (newCommitment == policyKey) revert DefaultPolicyRestore();' \
  'if (false && newCommitment == policyKey) revert DefaultPolicyRestore();' \
  PolicyStoreHalmosTest \
  check_defaultPolicyRestoreReverts

mutate_and_expect_failure \
  contracts/PolicyStore.sol \
  'if (replaced == 0 || block.number < replaced || block.number - replaced > MAX_ROOT_AGE) {' \
  'if (false && (replaced == 0 || block.number < replaced || block.number - replaced > MAX_ROOT_AGE)) {' \
  PolicyStoreHalmosTest \
  check_staleRootReverts

mutate_and_expect_failure \
  contracts/PolicyStore.sol \
  'nonces[policyKey] = nonce;' \
  'nonces[policyKey] = nonce - 1;' \
  PolicyStoreHalmosTest \
  check_nonceIncrements

mutate_and_expect_failure \
  contracts/PolicyStore.sol \
  'block.number - replaced > MAX_ROOT_AGE' \
  'block.number - replaced > MAX_ROOT_AGE + 1' \
  PolicyStoreHalmosTest \
  check_rootValidAtAge64AndStaleAt65

mutate_and_expect_failure \
  contracts/StealthAccount.sol \
  'nonce += 1;' \
  'nonce += 0;' \
  PolicyStoreHalmosTest \
  check_replayReverts

mutate_and_expect_failure \
  contracts/StealthAccount.sol \
  $'            recipient,\n            amount,\n            keccak256(data),' \
  $'            address(0),\n            amount,\n            keccak256(data),' \
  PolicyStoreHalmosTest \
  check_sighashBindsRecipient

mutate_and_expect_failure \
  contracts/libraries/RootAge.sol \
  'if (nowTimestamp - observedL1Timestamp > MAX_ROOT_AGE_SECONDS) revert StaleObservation();' \
  'if (false && nowTimestamp - observedL1Timestamp > MAX_ROOT_AGE_SECONDS) revert StaleObservation();' \
  FollowerHalmosTest \
  check_staleViewReverts

mutate_and_expect_failure \
  contracts/SimulatedL1RootTransport.sol \
  'if (root != currentRoot_) revert UnknownRoot();' \
  'if (false && root != currentRoot_) revert UnknownRoot();' \
  FollowerHalmosTest \
  check_replacedRootReverts

mutate_and_expect_failure \
  contracts/libraries/RootAge.sol \
  'nowTimestamp - observedL1Timestamp > MAX_ROOT_AGE_SECONDS' \
  'nowTimestamp - observedL1Timestamp > MAX_ROOT_AGE_SECONDS + 1' \
  FollowerHalmosTest \
  check_viewValidAtAge768AndStaleAt769

mutate_and_expect_failure \
  contracts/SimulatedL1RootTransport.sol \
  'if (l1Block <= observedL1Block_) revert ObservationNotNewer();' \
  'if (false && l1Block <= observedL1Block_) revert ObservationNotNewer();' \
  FollowerHalmosTest \
  check_sameL1BlockCannotRefresh

mutate_and_expect_failure \
  contracts/FollowerAccount.sol \
  'nonce += 1;' \
  'nonce += 0;' \
  FollowerHalmosTest \
  check_replayReverts

mutate_and_expect_failure \
  contracts/FollowerAccount.sol \
  $'                recipient,\n                amount,\n                keccak256(data),' \
  $'                address(0),\n                amount,\n                keccak256(data),' \
  FollowerHalmosTest \
  check_sighashBindsRecipient

mutate_and_expect_failure \
  contracts/FollowerAccount.sol \
  'block.chainid,' \
  'block.chainid + 1,' \
  FollowerHalmosTest \
  check_sighashBindsDestinationChain

mutate_and_expect_failure \
  contracts/FollowerAccount.sol \
  'transport.requireRecentRoot(root);' \
  'if (false) transport.requireRecentRoot(root);' \
  FollowerHalmosTest \
  check_unknownRootReverts

echo "halmos mutation checks passed"
