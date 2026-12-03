// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @notice Algorithm-specific verification boundary; ERC-1271 does not define the PQ scheme.
interface IPQVerifier {
    function verify(bytes calldata publicKey, bytes32 digest, bytes calldata signature) external view returns (bool);
}
