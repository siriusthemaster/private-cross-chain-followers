// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

import {Test} from "forge-std/Test.sol";
import {SimulatedL1RootTransport} from "../contracts/SimulatedL1RootTransport.sol";
import {FollowerFactory} from "../contracts/FollowerFactory.sol";
import {FollowerAccount} from "../contracts/FollowerAccount.sol";
import {IPolicyVerifier} from "../contracts/interfaces/IPolicyVerifier.sol";
import {Encoding} from "../contracts/libraries/Encoding.sol";

contract RecoveryFollowerVerifier is IPolicyVerifier {
    function verifierId() external pure returns (bytes32) {
        return bytes32(uint256(1));
    }

    function verify(bytes calldata, uint256[17] calldata) external pure {}
}

/// @notice Recovers follower addresses from the secret alone after a long gap.
contract FollowerRecoveryTest is Test {
    function test_recoverFollowersFromSecretAfterLongGap() public {
        RecoveryFollowerVerifier verifier = new RecoveryFollowerVerifier();
        SimulatedL1RootTransport transport = new SimulatedL1RootTransport(address(this), 31337, address(0x1111));
        FollowerFactory factory = new FollowerFactory(transport, verifier);

        bytes32 secret = bytes32(uint256(0x1111));
        bytes32 policyKey = Encoding.policyKey(secret, bytes32(uint256(0x2222)));
        address[3] memory created;
        for (uint64 i = 0; i < 3; i++) {
            bytes32 sph = factory.policyHashFor(secret, i, policyKey);
            created[i] = factory.create(sph);
            vm.deal(created[i], 1 ether);
        }

        bytes32 pendingHash = factory.policyHashFor(secret, 3, policyKey);
        address pending = factory.predict(pendingHash);
        vm.deal(pending, 2 ether);
        assertEq(pending.code.length, 0);

        vm.roll(vm.getBlockNumber() + 2001);

        for (uint64 i = 0; i < 3; i++) {
            bytes32 salt = Encoding.salt(secret, i);
            bytes32 sph = Encoding.senderPolicyHash(salt, policyKey);
            address recovered = factory.predict(sph);
            assertEq(recovered, created[i]);
            assertGt(recovered.code.length, 0);
            assertEq(FollowerAccount(payable(recovered)).senderPolicyHash(), sph);
            assertEq(recovered.balance, 1 ether);
        }

        bytes32 pendingSalt = Encoding.salt(secret, 3);
        address recoveredPending = factory.predict(Encoding.senderPolicyHash(pendingSalt, policyKey));
        assertEq(recoveredPending, pending);
        assertEq(recoveredPending.code.length, 0);
        assertEq(recoveredPending.balance, 2 ether);

        bytes32 foreign = bytes32(uint256(0x9999));
        bytes32 foreignKey = Encoding.policyKey(foreign, bytes32(uint256(0x2222)));
        bytes32 foreignHash = factory.policyHashFor(foreign, 0, foreignKey);
        address foreignAddr = factory.predict(foreignHash);
        assertEq(foreignAddr.code.length, 0);
        assertTrue(foreignAddr != created[0]);
    }
}
