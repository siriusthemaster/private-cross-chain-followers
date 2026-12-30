// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

import {Test} from "forge-std/Test.sol";
import {SimulatedL1RootTransport} from "../contracts/SimulatedL1RootTransport.sol";
import {FollowerAccount} from "../contracts/FollowerAccount.sol";
import {FollowerFactory} from "../contracts/FollowerFactory.sol";
import {IPolicyVerifier} from "../contracts/interfaces/IPolicyVerifier.sol";
import {Encoding} from "../contracts/libraries/Encoding.sol";
import {RootAge} from "../contracts/libraries/RootAge.sol";

contract AcceptFollowerVerifier is IPolicyVerifier {
    function verifierId() external pure returns (bytes32) {
        return bytes32(uint256(7));
    }

    function verify(bytes calldata, uint256[17] calldata) external pure {}
}

/// @notice Binding verifier: accepts only when the public sighash limbs match.
contract BindingFollowerVerifier is IPolicyVerifier {
    bytes32 public expectedSighash;
    bytes32 public expectedSender;

    function bind(bytes32 sender, bytes32 sighash) external {
        expectedSender = sender;
        expectedSighash = sighash;
    }

    function verifierId() external pure returns (bytes32) {
        return bytes32(uint256(7));
    }

    function verify(bytes calldata proof, uint256[17] calldata input) external view {
        if (proof.length != 1 || proof[0] != 0x01) revert("proof");
        (uint256 sHi, uint256 sLo) = Encoding.limbs(expectedSender);
        (uint256 hHi, uint256 hLo) = Encoding.limbs(expectedSighash);
        if (input[0] != sHi || input[1] != sLo) revert("sender");
        if (input[2] != hHi || input[3] != hLo) revert("sighash");
    }
}

contract FollowerTest is Test {
    AcceptFollowerVerifier verifier;
    SimulatedL1RootTransport transport;
    FollowerFactory factory;
    FollowerAccount account;
    FollowerAccount sibling;

    uint256 constant L1_CHAIN = 31337;
    address constant L1_STORE = address(0x1111);
    bytes32 constant SPH = bytes32(uint256(0xA11CE));
    bytes32 constant SPH2 = bytes32(uint256(0xB0B));
    uint64 constant EXPIRY = type(uint64).max;
    uint256 constant ROOT = 0x1234;
    uint256 constant START = 1_700_000_000;

    function setUp() public {
        vm.warp(START);
        verifier = new AcceptFollowerVerifier();
        transport = new SimulatedL1RootTransport(address(this), L1_CHAIN, L1_STORE);
        factory = new FollowerFactory(transport, verifier);
        transport.postRoot(ROOT, 1, START);
        account = FollowerAccount(payable(factory.create(SPH)));
        sibling = FollowerAccount(payable(factory.create(SPH2)));
        vm.deal(address(account), 1 ether);
        vm.deal(address(sibling), 1 ether);
    }

    function test_transportIsLabeledSimulated() public view {
        assertEq(transport.transportKind(), bytes32("SIMULATED"));
        assertEq(transport.l1ChainId(), L1_CHAIN);
        assertEq(transport.l1Store(), L1_STORE);
        assertEq(transport.maxRootAge(), 768);
        assertFalse(transport.supportsProvenEscape());
    }

    function test_spendPaysRecipient() public {
        account.spend(address(0xBEEF), 0.01 ether, "", address(0), 0, EXPIRY, ROOT, hex"01");
        assertEq(address(0xBEEF).balance, 0.01 ether);
        assertEq(account.nonce(), 1);
    }

    function test_unknownRootRejected() public {
        vm.expectRevert(SimulatedL1RootTransport.UnknownRoot.selector);
        account.spend(address(0xBEEF), 1, "", address(0), 0, EXPIRY, 99, hex"01");
    }

    function test_rootBeforeAnyPostRejected() public {
        SimulatedL1RootTransport empty = new SimulatedL1RootTransport(address(this), L1_CHAIN, L1_STORE);
        FollowerAccount fresh = new FollowerAccount(empty, verifier, SPH);
        vm.deal(address(fresh), 1 ether);
        vm.expectRevert(SimulatedL1RootTransport.NoRoot.selector);
        fresh.spend(address(0xBEEF), 1, "", address(0), 0, EXPIRY, ROOT, hex"01");
    }

    function test_replacedRootIsImmediatelyUnusable() public {
        transport.postRoot(0x2222, 2, START);
        vm.expectRevert(SimulatedL1RootTransport.UnknownRoot.selector);
        transport.requireRecentRoot(ROOT);
        vm.expectRevert(SimulatedL1RootTransport.UnknownRoot.selector);
        account.spend(address(0xBEEF), 1, "", address(0), 0, EXPIRY, ROOT, hex"01");
        transport.requireRecentRoot(0x2222);
    }

    function test_rootValidAtAgeBoundAndStaleAfter() public {
        vm.warp(START + transport.maxRootAge());
        transport.requireRecentRoot(ROOT);
        account.spend(address(0xBEEF), 1, "", address(0), 0, EXPIRY, ROOT, hex"01");
        vm.warp(START + transport.maxRootAge() + 1);
        vm.expectRevert(RootAge.StaleObservation.selector);
        transport.requireRecentRoot(ROOT);
        vm.expectRevert(RootAge.StaleObservation.selector);
        account.spend(address(0xBEEF), 1, "", address(0), 0, EXPIRY, ROOT, hex"01");
    }

    function test_lateDeliveryDoesNotOpenAFreshWindow() public {
        SimulatedL1RootTransport late = new SimulatedL1RootTransport(address(this), L1_CHAIN, L1_STORE);
        vm.warp(START + 100);
        late.postRoot(ROOT, 1, START);
        assertEq(late.observedL1Timestamp(), START);
        vm.warp(START + late.maxRootAge());
        late.requireRecentRoot(ROOT);
        vm.warp(START + late.maxRootAge() + 1);
        vm.expectRevert(RootAge.StaleObservation.selector);
        late.requireRecentRoot(ROOT);
    }

    function test_sameL1BlockCannotRefreshAge() public {
        vm.warp(START + 100);
        vm.expectRevert(SimulatedL1RootTransport.ObservationNotNewer.selector);
        transport.postRoot(ROOT, 1, START + 100);
        assertEq(transport.observedL1Timestamp(), START);
    }

    function test_newerObservationOfSameRootUpdatesTimestamp() public {
        vm.warp(START + 100);
        transport.postRoot(ROOT, 2, START + 100);
        assertEq(transport.observedL1Timestamp(), START + 100);
        vm.warp(START + 100 + transport.maxRootAge());
        transport.requireRecentRoot(ROOT);
    }

    function test_alreadyStaleObservationRejected() public {
        SimulatedL1RootTransport late = new SimulatedL1RootTransport(address(this), L1_CHAIN, L1_STORE);
        vm.warp(START + late.maxRootAge() + 1);
        vm.expectRevert(RootAge.StaleObservation.selector);
        late.postRoot(ROOT, 1, START);
    }

    function test_onlyPosterCanPost() public {
        vm.prank(address(0xBAD));
        vm.expectRevert(SimulatedL1RootTransport.NotPoster.selector);
        transport.postRoot(0x3333, 3, START);
    }

    function test_l1BlockMustBeStrictlyNewer() public {
        transport.postRoot(0x2222, 5, START);
        vm.expectRevert(SimulatedL1RootTransport.ObservationNotNewer.selector);
        transport.postRoot(0x3333, 5, START);
        vm.expectRevert(SimulatedL1RootTransport.ObservationNotNewer.selector);
        transport.postRoot(0x3333, 4, START);
    }

    function test_escapeRejectedOnSimulatedTransport() public {
        bytes[] memory empty;
        vm.expectRevert(FollowerAccount.EscapeUnsupported.selector);
        account.escape(
            address(0xBEEF), 1, "", address(0), 0, EXPIRY, bytes32(uint256(1)), "", empty, empty, hex"01"
        );
    }

    function test_expiredSpendRejected() public {
        vm.warp(START + 50);
        vm.expectRevert(FollowerAccount.Expired.selector);
        account.spend(address(0xBEEF), 1, "", address(0), 0, uint64(START + 49), ROOT, hex"01");
    }

    function test_zeroPolicyHashRejected() public {
        vm.expectRevert(FollowerAccount.ZeroPolicyHash.selector);
        new FollowerAccount(transport, verifier, bytes32(0));
    }

    function test_factoryPredictMatchesCreate() public {
        bytes32 sph = Encoding.senderPolicyHash(bytes32(uint256(1)), bytes32(uint256(2)));
        address predicted = factory.predict(sph);
        address created = factory.create(sph);
        assertEq(created, predicted);
        assertEq(FollowerAccount(payable(created)).senderPolicyHash(), sph);
        assertEq(factory.create(sph), created);
    }

    function test_domainSeparationChangesWithChainStoreAndAccount() public view {
        bytes32 a = Encoding.followerSenderCommitment(L1_CHAIN, L1_STORE, 31338, address(account));
        bytes32 otherChain = Encoding.followerSenderCommitment(L1_CHAIN, L1_STORE, 31339, address(account));
        bytes32 otherStore = Encoding.followerSenderCommitment(L1_CHAIN, address(0x2222), 31338, address(account));
        bytes32 otherAccount = Encoding.followerSenderCommitment(L1_CHAIN, L1_STORE, 31338, address(sibling));
        bytes32 otherL1 = Encoding.followerSenderCommitment(1, L1_STORE, 31338, address(account));
        assertTrue(a != otherChain);
        assertTrue(a != otherStore);
        assertTrue(a != otherAccount);
        assertTrue(a != otherL1);

        bytes32 sighash = Encoding.followerSpendSighash(
            L1_CHAIN, L1_STORE, 31338, address(account), address(0xBEEF), 1, keccak256(""), 0, address(0), 0, EXPIRY, ROOT
        );
        bytes32 otherSighash = Encoding.followerSpendSighash(
            L1_CHAIN, L1_STORE, 31339, address(account), address(0xBEEF), 1, keccak256(""), 0, address(0), 0, EXPIRY, ROOT
        );
        assertTrue(sighash != otherSighash);
        bytes32 l1Spend = Encoding.spendSighash(
            31338, address(account), address(0xBEEF), 1, keccak256(""), 0, address(0), 0, EXPIRY
        );
        assertTrue(sighash != l1Spend);
    }

    function test_replayRejectedByNonce() public {
        BindingFollowerVerifier binding = new BindingFollowerVerifier();
        SimulatedL1RootTransport local = new SimulatedL1RootTransport(address(this), L1_CHAIN, L1_STORE);
        local.postRoot(ROOT, 1, block.timestamp);
        FollowerAccount acct = new FollowerAccount(local, binding, SPH);
        vm.deal(address(acct), 1 ether);
        bytes32 sender = Encoding.followerSenderCommitment(L1_CHAIN, L1_STORE, block.chainid, address(acct));
        bytes32 sighash = Encoding.followerSpendSighash(
            L1_CHAIN, L1_STORE, block.chainid, address(acct), address(0xBEEF), 1, keccak256(""), 0, address(0), 0, EXPIRY, ROOT
        );
        binding.bind(sender, sighash);
        acct.spend(address(0xBEEF), 1, "", address(0), 0, EXPIRY, ROOT, hex"01");
        vm.expectRevert();
        acct.spend(address(0xBEEF), 1, "", address(0), 0, EXPIRY, ROOT, hex"01");
        assertEq(acct.nonce(), 1);
    }

    function test_sighashBindsRecipientAndRoot() public {
        BindingFollowerVerifier binding = new BindingFollowerVerifier();
        SimulatedL1RootTransport local = new SimulatedL1RootTransport(address(this), L1_CHAIN, L1_STORE);
        local.postRoot(ROOT, 1, block.timestamp);
        FollowerAccount acct = new FollowerAccount(local, binding, SPH);
        vm.deal(address(acct), 1 ether);
        bytes32 sender = Encoding.followerSenderCommitment(L1_CHAIN, L1_STORE, block.chainid, address(acct));
        bytes32 sighash = Encoding.followerSpendSighash(
            L1_CHAIN, L1_STORE, block.chainid, address(acct), address(0xBEEF), 1, keccak256(""), 0, address(0), 0, EXPIRY, ROOT
        );
        binding.bind(sender, sighash);
        vm.expectRevert();
        acct.spend(address(0xB0B), 1, "", address(0), 0, EXPIRY, ROOT, hex"01");
        local.postRoot(0x2222, 2, block.timestamp);
        vm.expectRevert();
        acct.spend(address(0xBEEF), 1, "", address(0), 0, EXPIRY, 0x2222, hex"01");
        vm.expectRevert(SimulatedL1RootTransport.UnknownRoot.selector);
        acct.spend(address(0xBEEF), 1, "", address(0), 0, EXPIRY, ROOT, hex"01");
        assertEq(acct.nonce(), 0);
    }

    function test_chainIdChangeRejectsBoundSpend() public {
        BindingFollowerVerifier binding = new BindingFollowerVerifier();
        SimulatedL1RootTransport local = new SimulatedL1RootTransport(address(this), L1_CHAIN, L1_STORE);
        local.postRoot(ROOT, 1, block.timestamp);
        FollowerAccount acct = new FollowerAccount(local, binding, SPH);
        vm.deal(address(acct), 1 ether);
        uint256 home = 31338;
        vm.chainId(home);
        bytes32 sender = Encoding.followerSenderCommitment(L1_CHAIN, L1_STORE, home, address(acct));
        bytes32 sighash = Encoding.followerSpendSighash(
            L1_CHAIN, L1_STORE, home, address(acct), address(0xBEEF), 1, keccak256(""), 0, address(0), 0, EXPIRY, ROOT
        );
        binding.bind(sender, sighash);
        vm.chainId(31339);
        vm.expectRevert();
        acct.spend(address(0xBEEF), 1, "", address(0), 0, EXPIRY, ROOT, hex"01");
        vm.chainId(home);
        acct.spend(address(0xBEEF), 1, "", address(0), 0, EXPIRY, ROOT, hex"01");
    }

    function test_linkingStorageHidesPolicyKeyAndL1Account() public {
        bytes32 secret = bytes32(uint256(0x1111));
        bytes32 policyKey = Encoding.policyKey(secret, bytes32(uint256(0x2222)));
        bytes32 salt = Encoding.salt(secret, 0);
        bytes32 sph = Encoding.senderPolicyHash(salt, policyKey);
        FollowerAccount follower = FollowerAccount(payable(factory.create(sph)));

        assertEq(follower.senderPolicyHash(), sph);
        assertTrue(sph != policyKey);
        assertTrue(sph != secret);

        // Walk the first 16 storage slots. The policy key, salt, secret, and a
        // stand-in L1 user account must not appear. nonce lives in slot 0.
        address l1User = address(0xA11CE);
        for (uint256 slot = 0; slot < 16; slot++) {
            bytes32 word = vm.load(address(follower), bytes32(slot));
            assertTrue(word != policyKey);
            assertTrue(word != salt);
            assertTrue(word != secret);
            assertTrue(word != bytes32(uint256(uint160(l1User))));
        }
        assertEq(uint256(vm.load(address(follower), bytes32(0))), 0);
    }

    function testFuzz_staleObservationAlwaysRejected(uint16 extra) public {
        vm.warp(START + transport.maxRootAge() + 1 + uint256(extra));
        vm.expectRevert(RootAge.StaleObservation.selector);
        transport.requireRecentRoot(ROOT);
    }

    function testFuzz_zeroRootRejected(uint256 l1Block) public {
        vm.assume(l1Block > 1);
        vm.expectRevert(SimulatedL1RootTransport.ZeroRoot.selector);
        transport.postRoot(0, l1Block, block.timestamp);
    }
}
