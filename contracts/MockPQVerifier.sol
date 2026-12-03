// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {IPQVerifier} from "./IPQVerifier.sol";

/// @notice INSECURE TEST STUB. This is not post-quantum cryptography.
/// @dev Anyone can forge a passing signature from public data. Never authorize
/// real funds with this contract. Replace with an audited concrete algorithm.
contract MockPQVerifier is IPQVerifier {
    function verify(bytes calldata publicKey, bytes32 digest, bytes calldata signature)
        external pure override returns (bool)
    {
        return publicKey.length != 0
            && signature.length == publicKey.length + 32
            && keccak256(signature) == keccak256(abi.encodePacked(publicKey, digest));
    }

    /// @notice Makes the insecurity explicit: no private key is required.
    function mockSign(bytes calldata publicKey, bytes32 digest)
        external pure returns (bytes memory)
    {
        return abi.encodePacked(publicKey, digest);
    }
}
