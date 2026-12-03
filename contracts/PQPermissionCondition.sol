// SPDX-License-Identifier: AGPL-3.0-or-later
pragma solidity ^0.8.24;

import {PQRegistry} from "./PQRegistry.sol";
import {PermissionCondition} from "@aragon/osx-commons-contracts/src/permission/condition/PermissionCondition.sol";

/// @notice An OSx grant is usable only while its holder has a registered PQ key.
/// @dev OSx supplies the original caller as _who; msg.sender here is the DAO.
/// QuantumAdmin separately verifies the signature. This condition checks membership only.
contract PQPermissionCondition is PermissionCondition {
    PQRegistry public immutable registry;

    constructor(PQRegistry registry_) {
        registry = registry_;
    }

    function isGranted(address, address _who, bytes32, bytes calldata) external view override returns (bool) {
        return registry.publicKeys(_who).length != 0;
    }
}
