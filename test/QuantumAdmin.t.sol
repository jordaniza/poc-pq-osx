// SPDX-License-Identifier: AGPL-3.0-or-later
pragma solidity ^0.8.24;

import {QuantumAdmin} from "../contracts/QuantumAdmin.sol";
import {PQRegistry} from "../contracts/PQRegistry.sol";
import {PQPermissionCondition} from "../contracts/PQPermissionCondition.sol";
import {MockPQVerifier} from "../contracts/MockPQVerifier.sol";
import {IPQVerifier} from "../contracts/IPQVerifier.sol";
import {Admin} from "../contracts/Admin.sol";
import {IDAO} from "@aragon/osx-commons-contracts/src/dao/IDAO.sol";
import {IExecutor, Action} from "@aragon/osx-commons-contracts/src/executors/IExecutor.sol";
import {IPlugin} from "@aragon/osx-commons-contracts/src/plugin/IPlugin.sol";
import {DaoUnauthorized} from "@aragon/osx-commons-contracts/src/permission/auth/auth.sol";
import {IPermissionCondition} from "@aragon/osx-commons-contracts/src/permission/condition/IPermissionCondition.sol";
import {PermissionManager} from "@aragon/osx/core/permission/PermissionManager.sol";
import {Clones} from "@openzeppelin/contracts/proxy/Clones.sol";

// Foundry cheatcodes declared locally; Aragon/OZ imports use existing workspace files.
interface Vm {
    function expectRevert(bytes4) external;
    function expectRevert(bytes calldata) external;
    function prank(address) external;
    function warp(uint256) external;
    function chainId(uint256) external;
}

// Uses the actual OSx permission manager; only the action executor is a test stub.
contract ExecutorStub is IExecutor, PermissionManager {
    bytes32 public constant EXECUTE_PERMISSION_ID = keccak256("EXECUTE_PERMISSION");

    constructor() initializer {
        __PermissionManager_init(msg.sender);
        _grant(address(this), address(this), ROOT_PERMISSION_ID);
    }

    function hasPermission(address where, address who, bytes32 permissionId, bytes calldata data)
        external
        view
        returns (bool)
    {
        return isGranted(where, who, permissionId, data);
    }

    function supportsInterface(bytes4) external pure returns (bool) {
        return false;
    }

    uint256 public executions;
    bytes32 public lastCallId;
    error ActionFailed();

    function execute(bytes32 callId, Action[] calldata actions, uint256 allowFailureMap)
        external
        auth(EXECUTE_PERMISSION_ID)
        returns (bytes[] memory results, uint256 failureMap)
    {
        ++executions;
        lastCallId = callId;
        results = new bytes[](actions.length);
        for (uint256 i; i < actions.length; ++i) {
            bool success;
            (success, results[i]) = actions[i].to.call{value: actions[i].value}(actions[i].data);
            if (!success) {
                if ((allowFailureMap & (uint256(1) << i)) == 0) revert ActionFailed();
                failureMap |= uint256(1) << i;
            }
        }
    }
}

contract TargetStub {
    address public lastCaller;
    uint256 public value;
    bool public fail;

    function setFail(bool fail_) external {
        fail = fail_;
    }

    function set(uint256 value_) external {
        require(!fail, "target failed");
        lastCaller = msg.sender;
        value = value_;
    }
}

contract RevertingVerifier is IPQVerifier {
    function verify(bytes calldata, bytes32, bytes calldata) external pure returns (bool) {
        revert("malformed signature");
    }
}

/// @dev These test authorization plumbing only, never PQ security: signatures are forgeable.
contract QuantumAdminTest {
    Vm private constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));
    ExecutorStub private dao;
    TargetStub private target;
    MockPQVerifier private verifier;
    QuantumAdmin private admin;
    PQRegistry private registry;
    PQPermissionCondition private condition;
    bytes private constant KEY = hex"aabbcc";
    bytes private constant METADATA = "ipfs://proposal";
    uint256 private constant DEADLINE = 2000;

    function setUp() public {
        vm.warp(1000);
        dao = new ExecutorStub();
        target = new TargetStub();
        verifier = new MockPQVerifier();
        registry = new PQRegistry(IDAO(address(dao)), address(this), KEY);
        admin = deployAdmin(dao, verifier);
        condition = new PQPermissionCondition(registry);
        dao.grant(address(registry), address(dao), registry.SET_QUANTUM_ADMIN_PERMISSION_ID());
        dao.grant(address(dao), address(admin), dao.EXECUTE_PERMISSION_ID());
        dao.grantWithCondition(address(admin), address(this), admin.EXECUTE_PROPOSAL_PERMISSION_ID(), condition);
        // End bootstrap: only DAO actions can manage permissions from here.
        dao.revoke(address(dao), address(this), dao.ROOT_PERMISSION_ID());
    }

    function actions() private view returns (Action[] memory result) {
        result = new Action[](1);
        result[0] = Action(address(target), 0, abi.encodeCall(TargetStub.set, (42)));
    }

    function signature(uint256 map, uint256 n) private view returns (bytes memory) {
        bytes32 hash = admin.hashProposal(METADATA, actions(), map, n, DEADLINE);
        return verifier.mockSign(KEY, admin.signingDigest(address(this), hash));
    }

    function testRegisteredCallerExecutesAsDAOAndCannotReplay() public {
        bytes memory sig = signature(0, 0);
        bytes32 hash = admin.hashProposal(METADATA, actions(), 0, 0, DEADLINE);
        Action[] memory batch = actions();
        uint256 id = admin.executeSignedProposal(METADATA, batch, 0, 0, DEADLINE, sig);
        require(
            id
                == uint256(
                    keccak256(
                        abi.encode(block.chainid, block.number, address(admin), keccak256(abi.encode(batch, METADATA)))
                    )
                ),
            "inherited Admin proposal id"
        );
        require(dao.lastCallId() == bytes32(id), "call id");
        require(target.value() == 42 && target.lastCaller() == address(dao), "DAO execution");
        require(admin.nonce() == 1 && dao.executions() == 1, "execution count");
        require(admin.isValidSignature(hash, sig) == 0x1626ba7e, "1271 remains read-only");
        vm.expectRevert(QuantumAdmin.InvalidNonce.selector);
        admin.executeSignedProposal(METADATA, batch, 0, 0, DEADLINE, sig);
    }

    function testRejectsEveryChangedProposalField() public {
        bytes memory sig = signature(0, 0);
        Action[] memory batch = actions();
        vm.expectRevert(QuantumAdmin.InvalidSignature.selector);
        admin.executeSignedProposal("different metadata", batch, 0, 0, DEADLINE, sig);
        vm.expectRevert(QuantumAdmin.InvalidSignature.selector);
        admin.executeSignedProposal(METADATA, batch, 1, 0, DEADLINE, sig);
        vm.expectRevert(QuantumAdmin.InvalidSignature.selector);
        admin.executeSignedProposal(METADATA, batch, 0, 0, DEADLINE + 1, sig);
        batch[0].to = address(0x1234);
        vm.expectRevert(QuantumAdmin.InvalidSignature.selector);
        admin.executeSignedProposal(METADATA, batch, 0, 0, DEADLINE, sig);
        batch = actions();
        batch[0].value = 1;
        vm.expectRevert(QuantumAdmin.InvalidSignature.selector);
        admin.executeSignedProposal(METADATA, batch, 0, 0, DEADLINE, sig);
        batch = actions();
        batch[0].data = abi.encodeCall(TargetStub.set, (43));
        vm.expectRevert(QuantumAdmin.InvalidSignature.selector);
        admin.executeSignedProposal(METADATA, batch, 0, 0, DEADLINE, sig);
        require(admin.nonce() == 0, "invalid proposals consumed nonce");
    }

    function testRejectsExpiryAndFutureNonce() public {
        bytes memory sig = signature(0, 0);
        bytes memory futureSig = signature(0, 1);
        Action[] memory batch = actions();
        vm.expectRevert(QuantumAdmin.InvalidNonce.selector);
        admin.executeSignedProposal(METADATA, batch, 0, 1, DEADLINE, futureSig);
        vm.warp(DEADLINE + 1);
        vm.expectRevert(QuantumAdmin.Expired.selector);
        admin.executeSignedProposal(METADATA, batch, 0, 0, DEADLINE, sig);
    }

    function testDomainAndKeySeparation() public {
        bytes32 hash = admin.hashProposal(METADATA, actions(), 0, 0, DEADLINE);
        bytes memory sig = signature(0, 0);
        QuantumAdmin other = deployAdmin(dao, verifier);
        grantConditional(other, address(this), condition);
        require(other.isValidSignature(hash, sig) == 0xffffffff, "cross-plugin replay");
        bytes memory wrongKey = verifier.mockSign(hex"ddeeff", admin.signingDigest(address(this), hash));
        require(admin.isValidSignature(hash, wrongKey) == 0xffffffff, "wrong key accepted");
        vm.chainId(block.chainid + 1);
        require(admin.isValidSignature(hash, sig) == 0xffffffff, "cross-chain replay");
    }

    function testRevertingVerifierFailsClosed() public {
        QuantumAdmin other = deployAdmin(dao, new RevertingVerifier());
        grantConditional(other, address(this), condition);
        require(other.isValidSignature(bytes32(0), hex"00") == 0xffffffff, "verifier revert");
        Action[] memory batch = actions();
        vm.expectRevert(QuantumAdmin.InvalidSignature.selector);
        other.executeSignedProposal(METADATA, batch, 0, 0, DEADLINE, hex"00");
    }

    function testDAOPermissionIsStillRequired() public {
        bytes memory sig = signature(0, 0);
        Action[] memory batch = actions();
        bytes32 permissionId = dao.EXECUTE_PERMISSION_ID();
        vm.prank(address(dao));
        dao.revoke(address(dao), address(admin), permissionId);
        vm.expectRevert(
            abi.encodeWithSelector(PermissionManager.Unauthorized.selector, address(dao), address(admin), permissionId)
        );
        admin.executeSignedProposal(METADATA, batch, 0, 0, DEADLINE, sig);
        require(admin.nonce() == 0, "permission failure consumed nonce");
    }

    function testExecutionFailureRollsBackAndCanRetry() public {
        bytes memory sig = signature(0, 0);
        Action[] memory batch = actions();
        target.setFail(true);
        vm.expectRevert(ExecutorStub.ActionFailed.selector);
        admin.executeSignedProposal(METADATA, batch, 0, 0, DEADLINE, sig);
        require(admin.nonce() == 0 && dao.executions() == 0, "rollback");
        target.setFail(false);
        admin.executeSignedProposal(METADATA, batch, 0, 0, DEADLINE, sig);
        require(admin.nonce() == 1 && target.value() == 42, "retry");
    }

    function testSignedAllowedFailureConsumesNonce() public {
        bytes memory sig = signature(1, 0);
        target.setFail(true);
        admin.executeSignedProposal(METADATA, actions(), 1, 0, DEADLINE, sig);
        require(admin.nonce() == 1 && dao.executions() == 1, "allowed failure");
        require(target.value() == 0, "failed action changed target");
    }

    function testInheritedUnsignedPathsAreClosedEvenWithPermission() public {
        // Explicitly replace the conditional grant to prove legacy paths stay disabled.
        bytes32 permissionId = admin.EXECUTE_PROPOSAL_PERMISSION_ID();
        vm.prank(address(dao));
        dao.revoke(address(admin), address(this), permissionId);
        grant(address(admin), address(this), permissionId);
        Action[] memory batch = actions();
        vm.expectRevert(QuantumAdmin.SignatureRequired.selector);
        Admin(address(admin)).executeProposal(METADATA, batch, 0);
        vm.expectRevert(QuantumAdmin.SignatureRequired.selector);
        admin.createProposal(METADATA, batch, 0, 0, abi.encode(uint256(0)));
        vm.expectRevert(Admin.FunctionNotSupported.selector);
        admin.execute(0);
        require(admin.nonce() == 0 && dao.executions() == 0, "unsigned execution");
    }

    function testLegacyInitializerIsClosed() public {
        QuantumAdmin fresh = QuantumAdmin(Clones.clone(address(new QuantumAdmin())));
        require(fresh.isValidSignature(bytes32(0), hex"00") == 0xffffffff, "uninitialized signature");
        IPlugin.TargetConfig memory config = IPlugin.TargetConfig(address(dao), IPlugin.Operation.Call);
        vm.expectRevert(QuantumAdmin.UsePQInitializer.selector);
        Admin(address(fresh)).initialize(IDAO(address(dao)), config);
        fresh.initialize(IDAO(address(dao)), registry, verifier);
        require(address(fresh.dao()) == address(dao), "PQ initializer");
    }

    function testImplementationLockedAndCloneCannotReinitialize() public {
        QuantumAdmin implementation = new QuantumAdmin();
        bytes memory initializedError =
            abi.encodeWithSignature("Error(string)", "Initializable: contract is already initialized");
        vm.expectRevert(initializedError);
        implementation.initialize(IDAO(address(dao)), registry, verifier);
        vm.expectRevert(initializedError);
        admin.initialize(IDAO(address(dao)), registry, verifier);
    }

    function testCannotChangeExecutionTargetOrUseDelegatecall() public {
        grant(address(admin), address(this), admin.SET_TARGET_CONFIG_PERMISSION_ID());
        IPlugin.TargetConfig memory config = IPlugin.TargetConfig(address(target), IPlugin.Operation.Call);
        vm.expectRevert(Admin.FunctionNotSupported.selector);
        admin.setTargetConfig(config);
        config = IPlugin.TargetConfig(address(dao), IPlugin.Operation.DelegateCall);
        vm.expectRevert(Admin.FunctionNotSupported.selector);
        admin.setTargetConfig(config);
        config = IPlugin.TargetConfig(address(dao), IPlugin.Operation.Call);
        vm.expectRevert(Admin.FunctionNotSupported.selector);
        admin.setTargetConfig(config);
        require(admin.getTargetConfig().target == address(dao), "target changed");
        require(admin.getTargetConfig().operation == IPlugin.Operation.Call, "operation changed");
        require(admin.getCurrentTargetConfig().target == address(0), "unnecessary stored target");
    }

    function testCopiedClassicalAdminStillRequiresPermissionAndExecutes() public {
        Admin classical = Admin(Clones.clone(address(new Admin())));
        classical.initialize(IDAO(address(dao)), IPlugin.TargetConfig(address(dao), IPlugin.Operation.Call));
        grant(address(dao), address(classical), dao.EXECUTE_PERMISSION_ID());
        Action[] memory batch = actions();
        vm.expectRevert(
            abi.encodeWithSelector(
                DaoUnauthorized.selector,
                address(dao),
                address(classical),
                address(this),
                keccak256("EXECUTE_PROPOSAL_PERMISSION")
            )
        );
        classical.executeProposal(METADATA, batch, 0);
        grant(address(classical), address(this), classical.EXECUTE_PROPOSAL_PERMISSION_ID());
        classical.executeProposal(METADATA, batch, 0);
        classical.createProposal(METADATA, batch, 0, 0, abi.encode(uint256(0)));
        require(dao.executions() == 2 && target.lastCaller() == address(dao), "classical execution");
    }

    function testRegistryEnrollsExplicitAdminNotFactory() public {
        address initialAdmin = address(0xbeef);
        PQRegistry fresh = new PQRegistry(IDAO(address(dao)), initialAdmin, KEY);
        require(keccak256(fresh.publicKeys(initialAdmin)) == keccak256(KEY), "initial pair");
        require(fresh.publicKeys(address(this)).length == 0, "factory enrolled");
    }

    function testUnregisteredCallerCannotRelayCapturedSignatureOrSelfRegister() public {
        bytes memory sig = signature(0, 0);
        Action[] memory batch = actions();
        bytes32 hash = admin.hashProposal(METADATA, batch, 0, 0, DEADLINE);
        address outsider = address(0xbeef);
        vm.prank(outsider);
        require(admin.isValidSignature(hash, sig) == 0xffffffff, "outsider validated");
        expectUnauthorized(admin, outsider);
        vm.prank(outsider);
        admin.executeSignedProposal(METADATA, batch, 0, 0, DEADLINE, sig);
        expectRegistryUnauthorized(outsider);
        vm.prank(outsider);
        registry.setQuantumAdmin(outsider, KEY);
        require(admin.nonce() == 0 && dao.executions() == 0, "outsider executed");
    }

    function testRegisteredAddressStillNeedsItsPQSignature() public {
        Action[] memory batch = actions();
        bytes32 hash = admin.hashProposal(METADATA, batch, 0, 0, DEADLINE);
        bytes memory attackerSig = verifier.mockSign(hex"badbad", admin.signingDigest(address(this), hash));
        vm.expectRevert(QuantumAdmin.InvalidSignature.selector);
        admin.executeSignedProposal(METADATA, batch, 0, 0, DEADLINE, attackerSig);
        vm.expectRevert(QuantumAdmin.InvalidSignature.selector);
        admin.executeSignedProposal(METADATA, batch, 0, 0, DEADLINE, "");
        // Being an enrolled caller does not authorize direct registry writes.
        expectRegistryUnauthorized(address(this));
        registry.setQuantumAdmin(address(this), hex"badbad");
        require(admin.nonce() == 0, "invalid signature consumed nonce");
    }

    function testSignedDAOActionAddsAdminWhoCanAddAnotherAdmin() public {
        address bob = address(0xb0b);
        bytes memory bobKey = hex"112233";
        setAdminThroughDAO(bob, bobKey);
        require(keccak256(registry.publicKeys(bob)) == keccak256(bobKey), "Bob not registered");

        address carol = address(0xca401);
        Action[] memory batch = enrollmentActions(carol, hex"445566");
        bytes32 hash = admin.hashProposal(METADATA, batch, 0, 1, DEADLINE);
        bytes memory sig = verifier.mockSign(bobKey, admin.signingDigest(bob, hash));
        // Alice cannot submit Bob's signature, even though both are registered.
        vm.expectRevert(QuantumAdmin.InvalidSignature.selector);
        admin.executeSignedProposal(METADATA, batch, 0, 1, DEADLINE, sig);
        vm.prank(bob);
        admin.executeSignedProposal(METADATA, batch, 0, 1, DEADLINE, sig);
        require(keccak256(registry.publicKeys(carol)) == keccak256(hex"445566"), "Carol not registered");
        require(admin.nonce() == 2 && dao.executions() == 2, "registry execution count");
    }

    function testRegistrationSignatureBindsNewAddressAndKey() public {
        address bob = address(0xb0b);
        Action[] memory batch = registryAction(bob, hex"112233");
        bytes32 hash = admin.hashProposal(METADATA, batch, 0, 0, DEADLINE);
        bytes memory sig = verifier.mockSign(KEY, admin.signingDigest(address(this), hash));
        Action[] memory wrongKey = registryAction(bob, hex"badbad");
        Action[] memory wrongAddress = registryAction(address(0xbad), hex"112233");
        vm.expectRevert(QuantumAdmin.InvalidSignature.selector);
        admin.executeSignedProposal(METADATA, wrongKey, 0, 0, DEADLINE, sig);
        vm.expectRevert(QuantumAdmin.InvalidSignature.selector);
        admin.executeSignedProposal(METADATA, wrongAddress, 0, 0, DEADLINE, sig);
        require(registry.publicKeys(bob).length == 0 && admin.nonce() == 0, "tampered registration");
        admin.executeSignedProposal(METADATA, batch, 0, 0, DEADLINE, sig);
    }

    function testDigestBindsCallerEvenWhenTwoAdminsShareKey() public {
        address bob = address(0xb0b);
        setAdminThroughDAO(bob, KEY);
        Action[] memory batch = actions();
        bytes32 hash = admin.hashProposal(METADATA, batch, 0, 1, DEADLINE);
        bytes memory aliceSig = signature(0, 1);
        bytes memory bobSig = verifier.mockSign(KEY, admin.signingDigest(bob, hash));
        vm.expectRevert(QuantumAdmin.InvalidSignature.selector);
        vm.prank(bob);
        admin.executeSignedProposal(METADATA, batch, 0, 1, DEADLINE, aliceSig);
        vm.prank(bob);
        admin.executeSignedProposal(METADATA, batch, 0, 1, DEADLINE, bobSig);
        require(target.value() == 42, "Bob execution");
    }

    function testSignedRotationRejectsOldKeyAndAcceptsNewKey() public {
        bytes memory newKey = hex"778899";
        setAdminThroughDAO(address(this), newKey);
        Action[] memory batch = actions();
        bytes32 hash = admin.hashProposal(METADATA, batch, 0, 1, DEADLINE);
        // Use the current nonce so failure demonstrates key revocation, not replay rejection.
        bytes memory oldSig = signature(0, 1);
        bytes memory newSig = verifier.mockSign(newKey, admin.signingDigest(address(this), hash));
        vm.expectRevert(QuantumAdmin.InvalidSignature.selector);
        admin.executeSignedProposal(METADATA, batch, 0, 1, DEADLINE, oldSig);
        admin.executeSignedProposal(METADATA, batch, 0, 1, DEADLINE, newSig);
        require(admin.nonce() == 2, "rotated key did not execute");
    }

    function testSignedRemovalDisablesRegisteredCaller() public {
        address bob = address(0xb0b);
        setAdminThroughDAO(bob, KEY);
        setAdminThroughDAO(bob, "");
        require(registry.publicKeys(bob).length == 0, "key not removed");
        Action[] memory batch = actions();
        bytes32 hash = admin.hashProposal(METADATA, batch, 0, 2, DEADLINE);
        bytes memory sig = verifier.mockSign(KEY, admin.signingDigest(bob, hash));
        expectUnauthorized(admin, bob);
        vm.prank(bob);
        admin.executeSignedProposal(METADATA, batch, 0, 2, DEADLINE, sig);
    }

    function testConditionChecksWhoWithoutInspectingSignatureData() public view {
        bytes32 permissionId = admin.EXECUTE_PROPOSAL_PERMISSION_ID();
        require(condition.isGranted(address(admin), address(this), permissionId, ""), "registered caller denied");
        require(!condition.isGranted(address(admin), address(dao), permissionId, ""), "DAO confused with caller");
        require(admin.isMember(address(this)), "conditional membership");
        require(!admin.isMember(address(0xbeef)), "outsider membership");
        require(admin.isValidSignature(bytes32(0), "") == 0xffffffff, "membership treated as signature");
    }

    function testRegistryKeyAloneDoesNotGrantPermission() public {
        address bob = address(0xb0b);
        executeAsInitialAdmin(registryAction(bob, KEY));
        Action[] memory batch = actions();
        bytes32 hash = admin.hashProposal(METADATA, batch, 0, 1, DEADLINE);
        bytes memory sig = verifier.mockSign(KEY, admin.signingDigest(bob, hash));
        vm.prank(bob);
        require(admin.isValidSignature(hash, sig) == 0x1626ba7e, "valid PQ signature");
        expectUnauthorized(admin, bob);
        vm.prank(bob);
        admin.executeSignedProposal(METADATA, batch, 0, 1, DEADLINE, sig);
        require(admin.nonce() == 1, "denied execution consumed nonce");
    }

    function testConditionalPermissionAloneDoesNotRegisterKey() public {
        address bob = address(0xb0b);
        grantConditional(admin, bob, condition);
        Action[] memory batch = actions();
        bytes32 hash = admin.hashProposal(METADATA, batch, 0, 0, DEADLINE);
        bytes memory sig = verifier.mockSign(KEY, admin.signingDigest(bob, hash));
        require(!admin.isMember(bob), "grant without registry key");
        expectUnauthorized(admin, bob);
        vm.prank(bob);
        admin.executeSignedProposal(METADATA, batch, 0, 0, DEADLINE, sig);
    }

    function testSignedPermissionRevocationDisablesAdminWithKeyStillRegistered() public {
        address bob = address(0xb0b);
        setAdminThroughDAO(bob, KEY);
        Action[] memory revokeActions = new Action[](1);
        revokeActions[0] = Action(
            address(dao),
            0,
            abi.encodeCall(PermissionManager.revoke, (address(admin), bob, admin.EXECUTE_PROPOSAL_PERMISSION_ID()))
        );
        executeAsInitialAdmin(revokeActions);
        require(keccak256(registry.publicKeys(bob)) == keccak256(KEY), "revocation erased key");
        require(!admin.isMember(bob), "revoked permission still active");
        Action[] memory batch = actions();
        bytes32 hash = admin.hashProposal(METADATA, batch, 0, 2, DEADLINE);
        bytes memory sig = verifier.mockSign(KEY, admin.signingDigest(bob, hash));
        expectUnauthorized(admin, bob);
        vm.prank(bob);
        admin.executeSignedProposal(METADATA, batch, 0, 2, DEADLINE, sig);
    }

    function testSignedKeyRemovalDisablesConditionWithoutRevokingGrant() public {
        address bob = address(0xb0b);
        setAdminThroughDAO(bob, KEY);
        executeAsInitialAdmin(registryAction(bob, ""));
        require(!admin.isMember(bob), "removed key still a member");
        Action[] memory batch = actions();
        bytes32 hash = admin.hashProposal(METADATA, batch, 0, 2, DEADLINE);
        bytes memory sig = verifier.mockSign(KEY, admin.signingDigest(bob, hash));
        expectUnauthorized(admin, bob);
        vm.prank(bob);
        admin.executeSignedProposal(METADATA, batch, 0, 2, DEADLINE, sig);
    }

    function testUnconditionalGrantStillCannotBypassSignatureVerification() public {
        bytes32 permissionId = admin.EXECUTE_PROPOSAL_PERMISSION_ID();
        vm.prank(address(dao));
        dao.revoke(address(admin), address(this), permissionId);
        grant(address(admin), address(this), permissionId);
        Action[] memory batch = actions();
        vm.expectRevert(QuantumAdmin.InvalidSignature.selector);
        admin.executeSignedProposal(METADATA, batch, 0, 0, DEADLINE, "");
        admin.executeSignedProposal(METADATA, batch, 0, 0, DEADLINE, signature(0, 0));
        require(target.value() == 42, "valid signature rejected");
    }

    function testBootstrapOwnerCannotDirectlyGrantNewPermissions() public {
        bytes32 permissionId = admin.EXECUTE_PROPOSAL_PERMISSION_ID();
        vm.expectRevert(
            abi.encodeWithSelector(
                PermissionManager.Unauthorized.selector, address(dao), address(this), dao.ROOT_PERMISSION_ID()
            )
        );
        dao.grantWithCondition(address(admin), address(0xbeef), permissionId, condition);
    }

    function testRegistryWritesRequireRevocableDAOPermission() public {
        bytes32 permissionId = registry.SET_QUANTUM_ADMIN_PERMISSION_ID();
        vm.prank(address(dao));
        dao.revoke(address(registry), address(dao), permissionId);
        expectRegistryUnauthorized(address(dao));
        vm.prank(address(dao));
        registry.setQuantumAdmin(address(0xb0b), KEY);

        Action[] memory batch = registryAction(address(0xb0b), KEY);
        bytes32 hash = admin.hashProposal(METADATA, batch, 0, 0, DEADLINE);
        bytes memory sig = verifier.mockSign(KEY, admin.signingDigest(address(this), hash));
        vm.expectRevert(ExecutorStub.ActionFailed.selector);
        admin.executeSignedProposal(METADATA, batch, 0, 0, DEADLINE, sig);
        require(admin.nonce() == 0 && registry.publicKeys(address(0xb0b)).length == 0, "failed update persisted");

        grant(address(registry), address(dao), permissionId);
        admin.executeSignedProposal(METADATA, batch, 0, 0, DEADLINE, sig);
        require(keccak256(registry.publicKeys(address(0xb0b))) == keccak256(KEY), "authorized update failed");
    }

    function registryAction(address account, bytes memory key) private view returns (Action[] memory batch) {
        batch = new Action[](1);
        batch[0] = Action(address(registry), 0, abi.encodeCall(PQRegistry.setQuantumAdmin, (account, key)));
    }

    function setAdminThroughDAO(address account, bytes memory key) private {
        executeAsInitialAdmin(enrollmentActions(account, key));
    }

    function executeAsInitialAdmin(Action[] memory batch) private {
        uint256 n = admin.nonce();
        bytes32 hash = admin.hashProposal(METADATA, batch, 0, n, DEADLINE);
        bytes memory sig = verifier.mockSign(KEY, admin.signingDigest(address(this), hash));
        admin.executeSignedProposal(METADATA, batch, 0, n, DEADLINE, sig);
    }

    // This test contract acts as a minimal factory: clone + initialize in ONE transaction.
    function deployAdmin(ExecutorStub dao_, IPQVerifier verifier_) private returns (QuantumAdmin instance) {
        instance = QuantumAdmin(Clones.clone(address(new QuantumAdmin())));
        instance.initialize(IDAO(address(dao_)), registry, verifier_);
    }

    function enrollmentActions(address account, bytes memory key) private view returns (Action[] memory batch) {
        batch = new Action[](2);
        batch[0] = registryAction(account, key)[0];
        bytes memory permissionCall = key.length == 0
            ? abi.encodeCall(
                PermissionManager.revoke, (address(admin), account, admin.EXECUTE_PROPOSAL_PERMISSION_ID())
            )
            : abi.encodeCall(
                    PermissionManager.grantWithCondition,
                    (address(admin), account, admin.EXECUTE_PROPOSAL_PERMISSION_ID(), IPermissionCondition(condition))
                );
        batch[1] = Action(address(dao), 0, permissionCall);
    }

    function expectUnauthorized(QuantumAdmin plugin, address who) private {
        vm.expectRevert(
            abi.encodeWithSelector(
                DaoUnauthorized.selector, address(dao), address(plugin), who, plugin.EXECUTE_PROPOSAL_PERMISSION_ID()
            )
        );
    }

    function expectRegistryUnauthorized(address who) private {
        vm.expectRevert(
            abi.encodeWithSelector(
                DaoUnauthorized.selector,
                address(dao),
                address(registry),
                who,
                registry.SET_QUANTUM_ADMIN_PERMISSION_ID()
            )
        );
    }

    // Test setup utilities: impersonate the DAO, whose ROOT permission was granted at bootstrap.
    function grant(address where, address who, bytes32 permissionId) private {
        vm.prank(address(dao));
        dao.grant(where, who, permissionId);
    }

    function grantConditional(QuantumAdmin plugin, address who, IPermissionCondition pqCondition) private {
        bytes32 permissionId = plugin.EXECUTE_PROPOSAL_PERMISSION_ID();
        vm.prank(address(dao));
        dao.grantWithCondition(address(plugin), who, permissionId, pqCondition);
    }
}
