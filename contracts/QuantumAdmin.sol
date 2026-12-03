// SPDX-License-Identifier: AGPL-3.0-or-later
pragma solidity ^0.8.24;

import {Admin} from "./Admin.sol";
import {PQRegistry} from "./PQRegistry.sol";
import {IPQVerifier} from "./IPQVerifier.sol";
import {IERC1271} from "@openzeppelin/contracts/interfaces/IERC1271.sol";
import {IDAO} from "@aragon/osx-commons-contracts/src/dao/IDAO.sol";
import {Action} from "@aragon/osx-commons-contracts/src/executors/IExecutor.sol";

/// @notice Aragon Admin execution requiring the caller's registered PQ signature.
/// @dev See Admin.sol's LOCAL POC FORK note for the small base refactor.
/// Deploy an ERC-1167 clone and initialize it atomically, as shown in the tests.
/// Grant EXECUTE_PERMISSION_ID on the DAO to the clone. Grant each admin this
/// plugin's EXECUTE_PROPOSAL_PERMISSION_ID WITH PQPermissionCondition. The condition
/// checks registry membership; this plugin checks signatures. Registry changes require a DAO call; all DAO
/// execution/permission-management routes must enforce the intended PQ policy.
/// The original AdminSetup is NOT compatible with this initializer.
/// MockPQVerifier is forgeable: this remains an authorization-flow PoC only.
/// The original threshold TS demo remains an independent in-memory illustration.
contract QuantumAdmin is Admin, IERC1271 {
    PQRegistry public registry;
    IPQVerifier public verifier;
    // Shared across admins: each successful proposal consumes the next nonce.
    uint256 public nonce;

    bytes4 private constant VALID = 0x1626ba7e;
    bytes4 private constant INVALID = 0xffffffff;
    // Custom PoC domain tags and hash format, not Aragon or EIP-712 definitions.
    bytes32 private constant DOMAIN = keccak256("QuantumAdmin.signature.v2");
    bytes32 private constant EXECUTION = keccak256("QuantumAdmin.execute.v1");

    function initialize(IDAO dao_, PQRegistry registry_, IPQVerifier verifier_) external initializer {
        __Admin_init(dao_);
        registry = registry_;
        verifier = verifier_;
    }

    function hashProposal(
        bytes calldata metadata,
        Action[] calldata actions,
        uint256 allowFailureMap,
        uint256 operationNonce,
        uint256 deadline
    ) public pure returns (bytes32) {
        return keccak256(abi.encode(EXECUTION, metadata, actions, allowFailureMap, operationNonce, deadline));
    }

    /// @notice Sign raw digest bytes; no personal_sign prefix. Match verifier's PQ scheme/context.
    function signingDigest(address admin_, bytes32 hash) public view returns (bytes32) {
        return keccak256(abi.encode(DOMAIN, block.chainid, address(dao()), address(this), admin_, hash));
    }

    /// @dev Caller-bound ERC-1271: verifies against the caller's registered key.
    /// Execution separately checks OSx permission, nonce and expiry; arbitrary relayers are unsupported.
    function isValidSignature(bytes32 hash, bytes calldata signature) public view override returns (bytes4) {
        if (address(registry) == address(0) || address(verifier) == address(0)) return INVALID;
        bytes memory publicKey = registry.publicKeys(msg.sender);
        if (publicKey.length == 0) return INVALID;
        bytes32 digest = signingDigest(msg.sender, hash);
        try verifier.verify(publicKey, digest, signature) returns (bool valid) {
            return valid ? VALID : INVALID;
        } catch {
            return INVALID;
        }
    }

    /// @notice A registered caller executes a PQ-signed proposal using Admin's execution body.
    /// @dev auth checks the OSx grant and registry condition before signature verification.
    /// Proposal IDs/events follow Admin; replay protection uses nonce, not proposalId.
    function executeSignedProposal(
        bytes calldata metadata,
        Action[] calldata actions,
        uint256 allowFailureMap,
        uint256 operationNonce,
        uint256 deadline,
        bytes calldata signature
    ) external auth(EXECUTE_PROPOSAL_PERMISSION_ID) returns (uint256 proposalId) {
        if (operationNonce != nonce) revert InvalidNonce();
        if (block.timestamp > deadline) revert Expired();
        bytes32 hash = hashProposal(metadata, actions, allowFailureMap, operationNonce, deadline);
        if (isValidSignature(hash, signature) != VALID) revert InvalidSignature();

        nonce = operationNonce + 1; // Rolls back with the transaction on execution failure.
        return _executeProposal(metadata, actions, allowFailureMap);
    }

    // --- Admin initialization, errors and disabled inherited paths ---

    function __Admin_init(IDAO dao_) private {
        __PluginCloneable_init(dao_);
        emit MembershipContractAnnounced({definingContract: address(dao_)});
    }

    error UsePQInitializer();
    error SignatureRequired();
    error InvalidNonce();
    error Expired();
    error InvalidSignature();

    // Close the inherited initializer: it cannot configure the PQ signer.
    function initialize(IDAO, TargetConfig calldata) external pure override {
        revert UsePQInitializer();
    }

    // Blocks both direct unsigned calls and inherited createProposal(), which
    // dispatches here. Even a legacy EXECUTE_PROPOSAL permission cannot bypass PQ.
    function executeProposal(bytes calldata, Action[] calldata, uint256) public pure override returns (uint256) {
        revert SignatureRequired();
    }

    // The inherited default is DAO + Call. Disable configuration entirely so
    // even a permissioned caller cannot change what a signed proposal executes on.
    function _setTargetConfig(TargetConfig memory) internal pure override {
        revert FunctionNotSupported();
    }
}
