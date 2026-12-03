// SPDX-License-Identifier: AGPL-3.0-or-later
pragma solidity ^0.8.24;

import {IDAO} from "@aragon/osx-commons-contracts/src/dao/IDAO.sol";
import {DaoAuthorizable} from "@aragon/osx-commons-contracts/src/permission/auth/DaoAuthorizable.sol";

/// @notice Address-to-PQ-key bindings. OSx permissions are managed separately.
/// @dev Bootstrap with a trusted initial pair. Grant SET_QUANTUM_ADMIN_PERMISSION_ID
/// on this registry to the DAO so subsequent changes go through DAO.execute.
contract PQRegistry is DaoAuthorizable {
    bytes32 public constant SET_QUANTUM_ADMIN_PERMISSION_ID = keccak256("SET_QUANTUM_ADMIN_PERMISSION");
    mapping(address admin => bytes publicKey) public publicKeys;

    constructor(IDAO dao_, address initialAdmin_, bytes memory publicKey_) DaoAuthorizable(dao_) {
        publicKeys[initialAdmin_] = publicKey_;
        emit AdminKeySet(initialAdmin_, publicKey_);
    }

    /// @notice Add/rotate a key, or remove it by passing an empty key.
    /// @dev Adding a key does not grant permission; revoking permission does not erase a key.
    function setQuantumAdmin(address admin_, bytes calldata publicKey_) external auth(SET_QUANTUM_ADMIN_PERMISSION_ID) {
        publicKeys[admin_] = publicKey_;
        emit AdminKeySet(admin_, publicKey_);
    }

    // --- Events ---

    event AdminKeySet(address indexed admin, bytes publicKey);
}
