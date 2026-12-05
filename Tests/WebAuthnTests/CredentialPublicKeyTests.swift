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

import CBOR
import Crypto
import Testing

@testable import WebAuthn

struct CredentialPublicKeyTests {
    // Every input of up to two bytes, which is where a short-input indexing bug
    // like the old U2F branch (a one-byte 0x04 key sliced as if it were 65 bytes)
    // lives. None is a valid COSE key, so each must throw; a trap instead takes
    // the whole test run down, which is the point.
    @Test
    func shortInputsAreRejectedWithoutTrapping() {
        var accepted: [[UInt8]] = []
        func check(_ input: [UInt8]) {
            if (try? CredentialPublicKey(publicKeyBytes: input)) != nil { accepted.append(input) }
        }
        check([])
        for first in UInt8.min...UInt8.max {
            check([first])
            for second in UInt8.min...UInt8.max {
                check([first, second])
            }
        }
        #expect(accepted.isEmpty, "accepted as keys: \(accepted.prefix(5))")
    }
}

#if canImport(FoundationEssentials)
import FoundationEssentials
#else
import Foundation
#endif

struct MLDSACredentialPublicKeyTests {
    private func coseKey(alg: COSEAlgorithmIdentifier, pub: some DataProtocol) -> [UInt8] {
        CBOR.map([
            COSEKey.kty.cbor: .unsignedInt(COSEKeyType.algorithmKeyPair.rawValue),
            COSEKey.alg.cbor: .negativeInt(UInt64(-1 - alg.rawValue)),
            COSEKey.pub.cbor: .byteString(Array(pub)),
        ]).encode()
    }

    @Test
    @available(macOS 26.0, iOS 26.0, tvOS 26.0, watchOS 26.0, visionOS 26.0, macCatalyst 26.0, *)
    func mldsa65SignatureVerifies() throws {
        let privateKey = try MLDSA65.PrivateKey()
        let data = Data("webauthn".utf8)
        let signature = try privateKey.signature(for: data)
        let key = try CredentialPublicKey(publicKeyBytes: coseKey(alg: .algMLDSA65, pub: privateKey.publicKey.rawRepresentation))
        try key.verify(signature: signature, data: data)
        #expect(throws: WebAuthnError.invalidSignature) {
            try key.verify(signature: signature, data: Data("tampered".utf8))
        }
    }

    @Test
    @available(macOS 26.0, iOS 26.0, tvOS 26.0, watchOS 26.0, visionOS 26.0, macCatalyst 26.0, *)
    func mldsa87SignatureVerifies() throws {
        let privateKey = try MLDSA87.PrivateKey()
        let data = Data("webauthn".utf8)
        let signature = try privateKey.signature(for: data)
        let key = try CredentialPublicKey(publicKeyBytes: coseKey(alg: .algMLDSA87, pub: privateKey.publicKey.rawRepresentation))
        try key.verify(signature: signature, data: data)
    }

    @Test
    func akpKeyWithNonMLDSAAlgorithmIsRejected() {
        #expect(throws: WebAuthnError.unsupportedCOSEAlgorithmForAKPPublicKey) {
            try CredentialPublicKey(publicKeyBytes: coseKey(alg: .algES256, pub: [0x00]))
        }
    }

    @Test
    func akpKeyWithoutPublicKeyIsRejected() {
        let bytes = CBOR.map([
            COSEKey.kty.cbor: .unsignedInt(COSEKeyType.algorithmKeyPair.rawValue),
            COSEKey.alg.cbor: .negativeInt(UInt64(-1 - COSEAlgorithmIdentifier.algMLDSA65.rawValue)),
        ]).encode()
        #expect(throws: WebAuthnError.invalidPublicKey) {
            try CredentialPublicKey(publicKeyBytes: bytes)
        }
    }
}
