//===----------------------------------------------------------------------===//
//
// This source file is part of the Swift WebAuthn open source project
//
// Copyright (c) 2022 the Swift WebAuthn project authors
// Licensed under Apache License v2.0
//
// See LICENSE.txt for license information
//
// SPDX-License-Identifier: Apache-2.0
//
//===----------------------------------------------------------------------===//

import Crypto

#if canImport(FoundationEssentials)
import FoundationEssentials
#else
import Foundation
#endif

/// COSEAlgorithmIdentifier From §5.10.5. A number identifying a cryptographic algorithm. The algorithm
/// identifiers SHOULD be values registered in the IANA COSE Algorithms registry
/// [https://www.w3.org/TR/webauthn/#biblio-iana-cose-algs-reg], for instance, -7 for "ES256" and -257 for "RS256".
@nonexhaustive
public enum COSEAlgorithmIdentifier: Int, RawRepresentable, CaseIterable, Codable, Sendable {
    /// AlgES256 ECDSA with SHA-256
    case algES256 = -7
    /// AlgES384 ECDSA with SHA-384
    case algES384 = -35
    /// AlgES512 ECDSA with SHA-512
    case algES512 = -36

    /// AlgRS1 RSASSA-PKCS1-v1_5 with SHA-1
    case algRS1 = -65535
    /// AlgRS256 RSASSA-PKCS1-v1_5 with SHA-256
    case algRS256 = -257
    /// AlgRS384 RSASSA-PKCS1-v1_5 with SHA-384
    case algRS384 = -258
    /// AlgRS512 RSASSA-PKCS1-v1_5 with SHA-512
    case algRS512 = -259
    /// AlgPS256 RSASSA-PSS with SHA-256
    case algPS256 = -37
    /// AlgPS384 RSASSA-PSS with SHA-384
    case algPS384 = -38
    /// AlgPS512 RSASSA-PSS with SHA-512
    case algPS512 = -39
    /// AlgMLDSA65 ML-DSA-65 (FIPS 204), (draft-ietf-cose-dilithium)
    case algMLDSA65 = -49
    /// AlgMLDSA87 ML-DSA-87 (FIPS 204), (draft-ietf-cose-dilithium)
    case algMLDSA87 = -50
    // /// AlgEdDSA EdDSA
    // case algEdDSA = -8

    func hashAndCompare(data: Data, to compareHash: Data) -> Bool {
        switch self {
        case .algES256, .algRS256, .algPS256:
            return SHA256.hash(data: data) == compareHash
        case .algES384, .algRS384, .algPS384:
            return SHA384.hash(data: data) == compareHash
        case .algES512, .algRS512, .algPS512:
            return SHA512.hash(data: data) == compareHash
        case .algRS1:
            return Insecure.SHA1.hash(data: data) == compareHash
        case .algMLDSA65, .algMLDSA87:
            // ML-DSA signs the message directly and has no associated hash function.
            return false
        }
    }

    /// Whether this algorithm can be verified on the current platform.
    ///
    /// ML-DSA is provided by CryptoKit on Apple platforms, which requires the 26 releases of each OS.
    var isAvailable: Bool {
        switch self {
        case .algMLDSA65, .algMLDSA87:
            #if canImport(CryptoKit)
            if #available(macOS 26.0, iOS 26.0, tvOS 26.0, watchOS 26.0, visionOS 26.0, macCatalyst 26.0, *) {
                return true
            }
            return false
            #else
            return true
            #endif
        default:
            return true
        }
    }
}
