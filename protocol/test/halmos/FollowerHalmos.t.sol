// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

import {Test} from "forge-std/Test.sol";
import {SimulatedL1RootTransport} from "../../contracts/SimulatedL1RootTransport.sol";
import {FollowerAccount} from "../../contracts/FollowerAccount.sol";
import {IPolicyVerifier} from "../../contracts/interfaces/IPolicyVerifier.sol";
import {Encoding} from "../../contracts/libraries/Encoding.sol";

contract HalmosFollowerVerifier is IPolicyVerifier {
    function verifierId() external pure returns (bytes32) {
        return bytes32(uint256(7));
    }

    function verify(bytes calldata, uint256[17] calldata) external pure {}
}

contract BindingHalmosVerifier is IPolicyVerifier {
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

/// @notice Symbolic checks against the real follower contracts.
/// The accepting verifier lets the guarded checks be the only reason a call
/// can revert. Each check is paired with a mutation run that removes the guard
/// and must then fail.
contract FollowerHalmosTest is Test {
    SimulatedL1RootTransport transport;
    HalmosFollowerVerifier verifier;
    uint256 constant ROOT = 0x1234;
    uint256 constant L1_CHAIN = 31337;
    address constant L1_STORE = address(0x1111);
    bytes32 constant SPH = bytes32(uint256(0xA11CE));
    uint256 constant START = 1_700_000_000;

    function setUp() public {
        vm.warp(START);
        verifier = new HalmosFollowerVerifier();
        transport = new SimulatedL1RootTransport(address(this), L1_CHAIN, L1_STORE);
        transport.postRoot(ROOT, 1, START);
    }

    function check_staleViewReverts(uint256 age) public {
        vm.assume(age > transport.maxRootAge());
        vm.assume(age < 10_000);
        vm.warp(START + age);
        try transport.requireRecentRoot(ROOT) {
            assert(false);
        } catch {}
    }

    function check_replacedRootReverts(uint256 root) public {
        vm.assume(root != 0 && root != ROOT);
        transport.postRoot(root, 2, START);
        try transport.requireRecentRoot(ROOT) {
            assert(false);
        } catch {}
    }

    function check_viewValidAtAge768AndStaleAt769() public {
        vm.warp(START + 768);
        transport.requireRecentRoot(ROOT);
        vm.warp(START + 769);
        try transport.requireRecentRoot(ROOT) {
            assert(false);
        } catch {}
    }

    function check_sameL1BlockCannotRefresh() public {
        vm.warp(START + 100);
        try transport.postRoot(ROOT, 1, START + 100) {
            assert(false);
        } catch {
            assert(transport.observedL1Timestamp() == START);
        }
    }

    function check_replayReverts() public {
        BindingHalmosVerifier binding = new BindingHalmosVerifier();
        SimulatedL1RootTransport local = new SimulatedL1RootTransport(address(this), L1_CHAIN, L1_STORE);
        local.postRoot(ROOT, 1, block.timestamp);
        FollowerAccount account = new FollowerAccount(local, binding, SPH);
        uint64 expiry = type(uint64).max;
        bytes32 sender = Encoding.followerSenderCommitment(L1_CHAIN, L1_STORE, block.chainid, address(account));
        bytes32 sighash = Encoding.followerSpendSighash(
            L1_CHAIN, L1_STORE, block.chainid, address(account), address(0xBEEF), 1, keccak256(""), 0, address(0), 0, expiry, ROOT
        );
        binding.bind(sender, sighash);
        vm.deal(address(account), 1 ether);
        account.spend(address(0xBEEF), 1, "", address(0), 0, expiry, ROOT, hex"01");
        assert(account.nonce() == 1);
        try account.spend(address(0xBEEF), 1, "", address(0), 0, expiry, ROOT, hex"01") {
            assert(false);
        } catch {
            assert(account.nonce() == 1);
        }
    }

    function check_sighashBindsRecipient() public {
        BindingHalmosVerifier binding = new BindingHalmosVerifier();
        SimulatedL1RootTransport local = new SimulatedL1RootTransport(address(this), L1_CHAIN, L1_STORE);
        local.postRoot(ROOT, 1, block.timestamp);
        FollowerAccount account = new FollowerAccount(local, binding, SPH);
        uint64 expiry = type(uint64).max;
        bytes32 sender = Encoding.followerSenderCommitment(L1_CHAIN, L1_STORE, block.chainid, address(account));
        bytes32 sighash = Encoding.followerSpendSighash(
            L1_CHAIN, L1_STORE, block.chainid, address(account), address(0xBEEF), 1, keccak256(""), 0, address(0), 0, expiry, ROOT
        );
        binding.bind(sender, sighash);
        vm.deal(address(account), 1 ether);
        try account.spend(address(0xB0B), 1, "", address(0), 0, expiry, ROOT, hex"01") {
            assert(false);
        } catch {
            assert(account.nonce() == 0);
        }
        account.spend(address(0xBEEF), 1, "", address(0), 0, expiry, ROOT, hex"01");
        assert(account.nonce() == 1);
    }

    function check_sighashBindsDestinationChain() public {
        BindingHalmosVerifier binding = new BindingHalmosVerifier();
        SimulatedL1RootTransport local = new SimulatedL1RootTransport(address(this), L1_CHAIN, L1_STORE);
        local.postRoot(ROOT, 1, block.timestamp);
        FollowerAccount account = new FollowerAccount(local, binding, SPH);
        uint64 expiry = type(uint64).max;
        uint256 home = 31338;
        vm.chainId(home);
        bytes32 sender = Encoding.followerSenderCommitment(L1_CHAIN, L1_STORE, home, address(account));
        bytes32 sighash = Encoding.followerSpendSighash(
            L1_CHAIN, L1_STORE, home, address(account), address(0xBEEF), 1, keccak256(""), 0, address(0), 0, expiry, ROOT
        );
        binding.bind(sender, sighash);
        vm.deal(address(account), 1 ether);
        vm.chainId(31339);
        try account.spend(address(0xBEEF), 1, "", address(0), 0, expiry, ROOT, hex"01") {
            assert(false);
        } catch {
            assert(account.nonce() == 0);
        }
        vm.chainId(home);
        account.spend(address(0xBEEF), 1, "", address(0), 0, expiry, ROOT, hex"01");
        assert(account.nonce() == 1);
    }

    function check_unknownRootReverts() public {
        FollowerAccount account = new FollowerAccount(transport, verifier, SPH);
        vm.deal(address(account), 1 ether);
        try account.spend(address(0xBEEF), 1, "", address(0), 0, type(uint64).max, 99, hex"01") {
            assert(false);
        } catch {
            assert(account.nonce() == 0);
        }
    }
}
