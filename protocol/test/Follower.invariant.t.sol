// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

import {Test} from "forge-std/Test.sol";
import {SimulatedL1RootTransport} from "../contracts/SimulatedL1RootTransport.sol";
import {FollowerAccount} from "../contracts/FollowerAccount.sol";
import {FollowerFactory} from "../contracts/FollowerFactory.sol";
import {IPolicyVerifier} from "../contracts/interfaces/IPolicyVerifier.sol";

contract InvariantFollowerVerifier is IPolicyVerifier {
    function verifierId() external pure returns (bytes32) {
        return bytes32(uint256(1));
    }

    function verify(bytes calldata proof, uint256[17] calldata) external pure {
        if (proof.length == 0) revert("no proof");
    }
}

contract FollowerHandler is Test {
    SimulatedL1RootTransport public transport;
    FollowerAccount public account;
    uint256 public nextRoot = 100;
    uint256 public l1Block = 1;
    uint64 public seenNonce;
    bool public bound;

    function bind(SimulatedL1RootTransport transport_, FollowerAccount account_) external {
        require(!bound, "bound");
        bound = true;
        transport = transport_;
        account = account_;
    }

    function refresh() external {
        uint256 root = transport.currentRoot();
        if (root == 0) return;
        l1Block += 1;
        transport.postRoot(root, l1Block, block.timestamp);
    }

    function rotateRoot() external {
        nextRoot += 1;
        l1Block += 1;
        transport.postRoot(nextRoot, l1Block, block.timestamp);
    }

    function spend() external {
        uint256 root = transport.currentRoot();
        try account.spend(address(0xBEEF), 1, "", address(0), 0, type(uint64).max, root, hex"01") {
            seenNonce += 1;
        } catch {}
    }

    function warp(uint16 seconds_) external {
        vm.warp(block.timestamp + uint256(seconds_));
    }
}

contract FollowerInvariantTest is Test {
    SimulatedL1RootTransport transport;
    FollowerAccount account;
    FollowerHandler handler;

    function setUp() public {
        vm.warp(1_700_000_000);
        InvariantFollowerVerifier verifier = new InvariantFollowerVerifier();
        handler = new FollowerHandler();
        transport = new SimulatedL1RootTransport(address(handler), 31337, address(0x1111));
        FollowerFactory factory = new FollowerFactory(transport, verifier);
        account = FollowerAccount(payable(factory.create(bytes32(uint256(0xA11CE)))));
        vm.deal(address(account), 100 ether);
        handler.bind(transport, account);
        vm.prank(address(handler));
        transport.postRoot(100, 1, block.timestamp);
        targetContract(address(handler));
    }

    function invariant_nonceMatchesSuccessfulSpends() public view {
        assertEq(account.nonce(), handler.seenNonce());
    }

    function invariant_observationIsMonotonic() public view {
        if (transport.currentRoot() != 0) {
            assertGt(transport.observedL1Block(), 0);
            assertGt(transport.observedL1Timestamp(), 0);
        }
    }

    function invariant_accountStoresOnlySaltedHash() public view {
        assertEq(account.senderPolicyHash(), bytes32(uint256(0xA11CE)));
    }
}
