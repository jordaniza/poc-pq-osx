// SPDX-License-Identifier: AGPL-3.0-or-later
pragma solidity ^0.8.24;

import {IDAO} from "@aragon/osx-commons-contracts/src/dao/IDAO.sol";

/// @notice Address-to-PQ-key bindings. OSx permissions are managed separately.
/// @dev Bootstrap with a trusted initial pair. Later changes must come through
/// DAO.execute, whose execution and permission-management routes must be secured.
contract PQRegistry {
    IDAO public immutable dao;
    mapping(address admin => bytes publicKey) public publicKeys;

    constructor(IDAO dao_, address initialAdmin_, bytes memory publicKey_) {
        if (initialAdmin_ == address(0) || publicKey_.length == 0) revert InvalidConfiguration();
        dao = dao_;
        publicKeys[initialAdmin_] = publicKey_;
        emit AdminKeySet(initialAdmin_, publicKey_);
    }

    /// @notice Add/rotate a key, or remove it by passing an empty key.
    /// @dev Adding a key does not grant permission; revoking permission does not erase a key.
    function setAdmin(address admin_, bytes calldata publicKey_) external {
        if (msg.sender != address(dao)) revert OnlyDAO();
        if (admin_ == address(0)) revert InvalidConfiguration();
        publicKeys[admin_] = publicKey_;
        emit AdminKeySet(admin_, publicKey_);
    }

    // --- Events and errors ---

    event AdminKeySet(address indexed admin, bytes publicKey);

    error InvalidConfiguration();
    error OnlyDAO();
}
