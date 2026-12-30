// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

import {Test} from "forge-std/Test.sol";
import {PolicyStore} from "../contracts/PolicyStore.sol";
import {PolicyVerifier} from "../contracts/PolicyVerifier.sol";
import {Verifier} from "../contracts/verifier/Groth16Verifier.sol";
import {SimulatedL1RootTransport} from "../contracts/SimulatedL1RootTransport.sol";
import {FollowerFactory} from "../contracts/FollowerFactory.sol";
import {FollowerAccount} from "../contracts/FollowerAccount.sol";
import {Encoding} from "../contracts/libraries/Encoding.sol";

/// @notice Generates a real Groth16 proof and verifies it on a follower account.
contract FollowerProofTest is Test {
    PolicyStore store;
    PolicyVerifier verifierContract;
    SimulatedL1RootTransport transport;
    SimulatedL1RootTransport otherStoreTransport;
    FollowerFactory factory;
    FollowerAccount account;
    FollowerAccount sibling;
    bytes32 policyKey;
    bytes32 verifierId;
    bytes32 secret = bytes32(uint256(0x11) * _repeat());
    bytes[] spendSecrets;
    bytes[] updateSecrets;
    bytes[] guardianSecrets;
    bytes policy;
    uint64 expiry;
    uint256 constant L1_CHAIN = 31337;

    function setUp() public {
        if (!vm.exists("prover/keys/proving.key")) vm.skip(true);
        vm.chainId(L1_CHAIN);
        verifierContract = new PolicyVerifier(new Verifier());
        store = new PolicyStore(verifierContract);
        verifierId = verifierContract.verifierId();
        expiry = uint64(block.timestamp + 1 days);
        _loadKeys();
        policy = _policy();
        policyKey = Encoding.policyKey(secret, keccak256(policy));

        // Followers live on a destination chain id distinct from L1.
        vm.chainId(31338);
        transport = new SimulatedL1RootTransport(address(this), L1_CHAIN, address(store));
        otherStoreTransport = new SimulatedL1RootTransport(address(this), L1_CHAIN, address(0x2222));
        factory = new FollowerFactory(transport, verifierContract);
        transport.postRoot(store.currentRoot(), 1, block.timestamp);
        otherStoreTransport.postRoot(store.currentRoot(), 1, block.timestamp);
        account = FollowerAccount(payable(factory.create(_sph(0))));
        sibling = FollowerAccount(payable(factory.create(_sph(1))));
        vm.deal(address(account), 1 ether);
        vm.deal(address(sibling), 1 ether);
    }

    function test_realFollowerProofSpendsAndRejectsReplaySiblingChainAndStore() public {
        if (!vm.exists("prover/keys/proving.key")) return;
        uint256 root = store.currentRoot();
        bytes memory proof = _proveFollower(address(account), 0, _sighash(address(account), 0, root));
        _logVerifyGas(address(account), root, proof);

        vm.expectRevert();
        sibling.spend(address(0xBEEF), 0.01 ether, "", address(0), 0, expiry, root, proof);

        vm.expectRevert();
        account.spend(address(0xB0B), 0.01 ether, "", address(0), 0, expiry, root, proof);

        uint256 before = address(0xBEEF).balance;
        uint256 gasBefore = gasleft();
        account.spend(address(0xBEEF), 0.01 ether, "", address(0), 0, expiry, root, proof);
        emit log_named_uint("follower spend gas", gasBefore - gasleft());
        assertEq(address(0xBEEF).balance - before, 0.01 ether);

        vm.expectRevert();
        account.spend(address(0xBEEF), 0.01 ether, "", address(0), 0, expiry, root, proof);

        bytes memory fresh = _proveFollower(address(account), 0, _sighash(address(account), account.nonce(), root));
        uint256 home = block.chainid;
        vm.chainId(31339);
        vm.expectRevert();
        account.spend(address(0xBEEF), 0.01 ether, "", address(0), 0, expiry, root, fresh);
        vm.chainId(home);

        // A follower bound to a different L1 store must reject the same proof.
        FollowerAccount foreign = new FollowerAccount(otherStoreTransport, verifierContract, _sph(0));
        vm.deal(address(foreign), 1 ether);
        bytes memory storeBound = _proveFollower(address(account), 0, _sighash(address(account), account.nonce(), root));
        vm.expectRevert();
        foreign.spend(address(0xBEEF), 0.01 ether, "", address(0), 0, expiry, root, storeBound);
    }

    function test_spendCalldataHidesPolicyKeyAndL1Account() public {
        if (!vm.exists("prover/keys/proving.key")) return;
        uint256 root = store.currentRoot();
        bytes memory proof = _proveFollower(address(account), 0, _sighash(address(account), 0, root));
        bytes memory call = abi.encodeCall(
            FollowerAccount.spend,
            (address(0xBEEF), 0.01 ether, "", address(0), 0, expiry, root, proof)
        );
        assertFalse(_contains(call, abi.encodePacked(policyKey)));
        assertFalse(_contains(call, abi.encodePacked(secret)));
        assertFalse(_contains(call, abi.encodePacked(Encoding.salt(secret, 0))));
        // The L1 store address is public configuration, not a user account.
        // A stand-in L1 user account is not an input to the spend.
        assertFalse(_contains(call, abi.encodePacked(address(0xA11CE))));

        uint256[17] memory input = _publicInputs(address(account), root, account.nonce());
        assertEq(input[8], 0);
        assertEq(input[9], 0);
        assertEq(input[10], 0);
        assertEq(input[11], 0);
        assertEq(input[15], 0);
        (uint256 sphHi, uint256 sphLo) = Encoding.limbs(_sph(0));
        assertEq(input[6], sphHi);
        assertEq(input[7], sphLo);
    }

    function _publicInputs(address account_, uint256 root, uint64 nonce) internal view returns (uint256[17] memory input) {
        bytes32 sighash = _sighash(account_, nonce, root);
        bytes32 sender = Encoding.followerSenderCommitment(L1_CHAIN, address(store), block.chainid, account_);
        (input[0], input[1]) = Encoding.limbs(sender);
        (input[2], input[3]) = Encoding.limbs(sighash);
        (input[4], input[5]) = Encoding.limbs(bytes32(root));
        (input[6], input[7]) = Encoding.limbs(FollowerAccount(payable(account_)).senderPolicyHash());
        (input[12], input[13]) = Encoding.limbs(verifierId);
        input[14] = 1;
    }

    function _logVerifyGas(address account_, uint256 root, bytes memory proof) internal {
        uint256[17] memory input = _publicInputs(account_, root, FollowerAccount(payable(account_)).nonce());
        uint256 before = gasleft();
        verifierContract.verify(proof, input);
        emit log_named_uint("groth16 verify gas", before - gasleft());
    }

    function _sighash(address account_, uint64 nonce, uint256 root) internal view returns (bytes32) {
        return Encoding.followerSpendSighash(
            L1_CHAIN,
            address(store),
            block.chainid,
            account_,
            address(0xBEEF),
            0.01 ether,
            keccak256(""),
            nonce,
            address(0),
            0,
            expiry,
            root
        );
    }

    function _proveFollower(address account_, uint64 index, bytes32 sighash) internal returns (bytes memory) {
        bytes32 salt = Encoding.salt(secret, index);
        bytes32 sender = Encoding.followerSenderCommitment(L1_CHAIN, address(store), block.chainid, account_);
        string memory sigs = _signRole(spendSecrets, sender, sighash, 2);
        string memory req = string.concat(
            '{"secret":"', vm.toString(secret),
            '","salt":"', vm.toString(salt),
            '","policyKey":"', vm.toString(policyKey),
            '","policy":"', vm.toString(policy),
            '","stored":"', vm.toString(bytes32(0)),
            '","senderCommitment":"', vm.toString(sender),
            '","sighash":"', vm.toString(sighash),
            '","root":"', vm.toString(bytes32(store.currentRoot())),
            '","senderPolicyHash":"', vm.toString(_sph(index)),
            '","policyKeyPublic":"', vm.toString(bytes32(0)),
            '","policyHashPublic":"', vm.toString(bytes32(0)),
            '","verifierId":"', vm.toString(verifierId),
            '","senderPolicyPresent":1,"publicPath":0,"isUpdate":0,"recovery":0',
            ',"authUsed":[1,1,0],"authSig":', sigs,
            ',"treeOps":[]}'
        );
        return _prove(req);
    }

    function _prove(string memory req) internal returns (bytes memory) {
        string memory path = string.concat("cache/prove-", vm.toString(keccak256(bytes(req))), ".json");
        vm.writeFile(path, req);
        string[] memory cmd = new string[](2);
        cmd[0] = "scripts/prove-ffi.sh";
        cmd[1] = path;
        return vm.parseJsonBytes(string(vm.ffi(cmd)), ".proofHex");
    }

    function _signRole(bytes[] storage keys, bytes32 sender, bytes32 sighash, uint256 used) internal returns (string memory) {
        string memory out = "[";
        for (uint256 i = 0; i < 3; i++) {
            if (i > 0) out = string.concat(out, ",");
            if (i < used) {
                out = string.concat(out, '"', _sign(keys[i], sender, sighash), '"');
            } else {
                out = string.concat(out, '""');
            }
        }
        return string.concat(out, "]");
    }

    function _sign(bytes memory key, bytes32 sender, bytes32 sighash) internal returns (string memory) {
        string memory body = string.concat(
            '{"secret":"', vm.toString(key),
            '","sender":"', vm.toString(sender),
            '","sighash":"', vm.toString(sighash),
            '"}'
        );
        string memory path = string.concat("cache/sign-", vm.toString(keccak256(bytes(body))), ".json");
        vm.writeFile(path, body);
        string[] memory cmd = new string[](3);
        cmd[0] = "scripts/ppk-ffi.sh";
        cmd[1] = "sign";
        cmd[2] = path;
        return vm.parseJsonString(string(vm.ffi(cmd)), ".signature");
    }

    function _loadKeys() internal {
        for (uint256 i = 0; i < 3; i++) spendSecrets.push(_keygen());
        for (uint256 i = 0; i < 3; i++) updateSecrets.push(_keygen());
        for (uint256 i = 0; i < 3; i++) guardianSecrets.push(_keygen());
    }

    function _keygen() internal returns (bytes memory) {
        string[] memory cmd = new string[](2);
        cmd[0] = "scripts/ppk-ffi.sh";
        cmd[1] = "keygen";
        string memory json = string(vm.ffi(cmd));
        bytes memory secretKey = vm.parseJsonBytes(json, ".secret");
        _pubs.push(vm.parseJsonBytes(json, ".public"));
        return secretKey;
    }

    bytes[] _pubs;

    function _policy() internal view returns (bytes memory out) {
        out = new bytes(328);
        out[0] = 0x01;
        out[1] = 0x01;
        out[2] = 0x02;
        out[3] = 0x02;
        out[4] = 0x02;
        out[5] = 0x03;
        out[6] = 0x03;
        out[7] = 0x03;
        for (uint256 i = 0; i < 9; i++) {
            _put(out, 8 + i * 32, _pubs[i]);
        }
        _put32(out, 296, verifierId);
    }

    function _put(bytes memory policy_, uint256 offset, bytes memory key) internal pure {
        for (uint256 i = 0; i < 32; i++) policy_[offset + i] = key[i];
    }

    function _put32(bytes memory policy_, uint256 offset, bytes32 key) internal pure {
        for (uint256 i = 0; i < 32; i++) policy_[offset + i] = key[i];
    }

    function _sph(uint64 index) internal view returns (bytes32) {
        return Encoding.senderPolicyHash(Encoding.salt(secret, index), policyKey);
    }

    function _repeat() internal pure returns (uint256) {
        return 0x0101010101010101010101010101010101010101010101010101010101010101;
    }

    function _contains(bytes memory haystack, bytes memory needle) internal pure returns (bool) {
        if (needle.length == 0 || haystack.length < needle.length) return false;
        for (uint256 i = 0; i <= haystack.length - needle.length; i++) {
            bool match_ = true;
            for (uint256 j = 0; j < needle.length; j++) {
                if (haystack[i + j] != needle[j]) {
                    match_ = false;
                    break;
                }
            }
            if (match_) return true;
        }
        return false;
    }
}
