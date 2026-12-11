// SPDX-FileCopyrightText: 2022 Profian Inc. <opensource@profian.com>
// SPDX-License-Identifier: Apache-2.0 OR MIT

#![doc = include_str!("../README.md")]
#![no_std]
#![cfg_attr(docsrs, feature(doc_auto_cfg))]
#![doc(
    html_logo_url = "https://raw.githubusercontent.com/RustCrypto/media/6ee8e381/logo.svg",
    html_favicon_url = "https://raw.githubusercontent.com/RustCrypto/media/6ee8e381/logo.svg"
)]
#![forbid(unsafe_code)]
#![warn(
    clippy::panic,
    clippy::panic_in_result_fn,
    clippy::unwrap_used,
    missing_docs,
    rust_2018_idioms,
    unused_lifetimes,
    unused_qualifications
)]

use core::fmt;

use serde::{Deserialize, Serialize};

/// Possible types of algorithms that can exist in an "alg" descriptor.
///
/// A JWK can also use a content encryption algorithm as its "alg" value.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[allow(missing_docs)]
#[serde(untagged)]
#[non_exhaustive]
pub enum Algorithm {
    /// Algorithms used for digital signatures and MACs
    Signing(Signing),

    /// Algorithms used to encrypt or agree upon the content encryption key
    KeyManagement(KeyManagement),

    /// Algorithms used to encrypt content
    ContentEncryption(ContentEncryption),
}

impl From<Signing> for Algorithm {
    #[inline(always)]
    fn from(alg: Signing) -> Self {
        Self::Signing(alg)
    }
}

impl From<KeyManagement> for Algorithm {
    #[inline(always)]
    fn from(alg: KeyManagement) -> Self {
        Self::KeyManagement(alg)
    }
}

impl From<ContentEncryption> for Algorithm {
    #[inline(always)]
    fn from(alg: ContentEncryption) -> Self {
        Self::ContentEncryption(alg)
    }
}

/// Algorithms used for signing, as defined in [RFC7518] section 3.1.
///
/// [RFC7518]: https://www.rfc-editor.org/rfc/rfc7518
#[non_exhaustive]
#[derive(Copy, Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum Signing {
    /// EdDSA signature algorithms (Deprecated)
    ///
    /// [RFC9864] replaces this identifier with [`Signing::Ed25519`] and
    /// [`Signing::Ed448`].
    ///
    /// [RFC9864]: https://www.rfc-editor.org/rfc/rfc9864
    #[deprecated(note = "use `Ed25519` or `Ed448` (RFC 9864)")]
    #[serde(rename = "EdDSA")]
    EdDsa,

    /// EdDSA using Ed25519 (Optional)
    #[serde(rename = "Ed25519")]
    Ed25519,

    /// EdDSA using Ed448 (Optional)
    #[serde(rename = "Ed448")]
    Ed448,

    /// ECDSA using P-256 and SHA-256 (Recommended+)
    Es256,

    /// ECDSA using secp256k1 curve and SHA-256 (Optional)
    Es256K,

    /// ECDSA using P-384 and SHA-384 (Optional)
    Es384,

    /// ECDSA using P-521 and SHA-512 (Optional)
    Es512,

    /// HMAC using SHA-256 (Required)
    Hs256,

    /// HMAC using SHA-384 (Optional)
    Hs384,

    /// HMAC using SHA-512 (Optional)
    Hs512,

    /// RSASSA-PSS using SHA-256 and MGF1 with SHA-256 (Optional)
    Ps256,

    /// RSASSA-PSS using SHA-384 and MGF1 with SHA-384 (Optional)
    Ps384,

    /// RSASSA-PSS using SHA-512 and MGF1 with SHA-512 (Optional)
    Ps512,

    /// RSASSA-PKCS1-v1_5 using SHA-256 (Recommended)
    Rs256,

    /// RSASSA-PKCS1-v1_5 using SHA-384 (Optional)
    Rs384,

    /// RSASSA-PKCS1-v1_5 using SHA-512 (Optional)
    Rs512,

    /// No digital signature or MAC performed (Optional)
    ///
    /// This variant is renamed as `Null` to avoid colliding with `Option::None`.
    #[serde(rename = "none")]
    Null,
}

impl fmt::Display for Signing {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.serialize(f)
    }
}

/// Algorithms used for key management, as defined in [RFC7518] section 4.1.
///
/// [RFC7518]: https://www.rfc-editor.org/rfc/rfc7518
#[non_exhaustive]
#[derive(Copy, Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum KeyManagement {
    /// RSAES-PKCS1-v1_5 (Recommended-)
    #[serde(rename = "RSA1_5")]
    Rsa1_5,

    /// RSAES OAEP using default parameters (Recommended+)
    #[serde(rename = "RSA-OAEP")]
    RsaOaep,

    /// RSAES OAEP using SHA-256 and MGF1 with SHA-256 (Optional)
    #[serde(rename = "RSA-OAEP-256")]
    RsaOaep256,

    /// AES Key Wrap using 128-bit key (Recommended)
    #[serde(rename = "A128KW")]
    A128Kw,

    /// AES Key Wrap using 192-bit key (Optional)
    #[serde(rename = "A192KW")]
    A192Kw,

    /// AES Key Wrap using 256-bit key (Recommended)
    #[serde(rename = "A256KW")]
    A256Kw,

    /// Direct use of a shared symmetric key (Recommended)
    #[serde(rename = "dir")]
    Dir,

    /// ECDH-ES using Concat KDF (Recommended+)
    #[serde(rename = "ECDH-ES")]
    EcdhEs,

    /// ECDH-ES using Concat KDF and `A128KW` wrapping (Recommended)
    #[serde(rename = "ECDH-ES+A128KW")]
    EcdhEsA128Kw,

    /// ECDH-ES using Concat KDF and `A192KW` wrapping (Optional)
    #[serde(rename = "ECDH-ES+A192KW")]
    EcdhEsA192Kw,

    /// ECDH-ES using Concat KDF and `A256KW` wrapping (Recommended)
    #[serde(rename = "ECDH-ES+A256KW")]
    EcdhEsA256Kw,

    /// Key wrapping with AES GCM using 128-bit key (Optional)
    #[serde(rename = "A128GCMKW")]
    A128GcmKw,

    /// Key wrapping with AES GCM using 192-bit key (Optional)
    #[serde(rename = "A192GCMKW")]
    A192GcmKw,

    /// Key wrapping with AES GCM using 256-bit key (Optional)
    #[serde(rename = "A256GCMKW")]
    A256GcmKw,

    /// PBES2 with HMAC SHA-256 and `A128KW` wrapping (Optional)
    #[serde(rename = "PBES2-HS256+A128KW")]
    Pbes2Hs256A128Kw,

    /// PBES2 with HMAC SHA-384 and `A192KW` wrapping (Optional)
    #[serde(rename = "PBES2-HS384+A192KW")]
    Pbes2Hs384A192Kw,

    /// PBES2 with HMAC SHA-512 and `A256KW` wrapping (Optional)
    #[serde(rename = "PBES2-HS512+A256KW")]
    Pbes2Hs512A256Kw,
}

impl fmt::Display for KeyManagement {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.serialize(f)
    }
}

/// Algorithms used for content encryption, as defined in [RFC7518] section 5.1.
///
/// [RFC7518]: https://www.rfc-editor.org/rfc/rfc7518
#[non_exhaustive]
#[derive(Copy, Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ContentEncryption {
    /// AES-128-CBC and HMAC SHA-256 authenticated encryption (Required)
    #[serde(rename = "A128CBC-HS256")]
    A128CbcHs256,

    /// AES-192-CBC and HMAC SHA-384 authenticated encryption (Optional)
    #[serde(rename = "A192CBC-HS384")]
    A192CbcHs384,

    /// AES-256-CBC and HMAC SHA-512 authenticated encryption (Required)
    #[serde(rename = "A256CBC-HS512")]
    A256CbcHs512,

    /// AES GCM using 128-bit key (Recommended)
    #[serde(rename = "A128GCM")]
    A128Gcm,

    /// AES GCM using 192-bit key (Optional)
    #[serde(rename = "A192GCM")]
    A192Gcm,

    /// AES GCM using 256-bit key (Recommended)
    #[serde(rename = "A256GCM")]
    A256Gcm,
}

impl fmt::Display for ContentEncryption {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.serialize(f)
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use std::prelude::rust_2021::*;
    use std::vec;

    use super::*;

    #[test]
    #[allow(deprecated)]
    fn simple_roundtrip() {
        use Signing::*;

        let input = vec![
            EdDsa, Es256, Es256K, Es384, Es512, Hs256, Hs384, Hs512, Ps256, Ps384, Ps512, Rs256,
            Rs384, Rs512, Null,
        ];
        let ser = serde_json::to_string(&input).expect("serialization failed");

        assert_eq!(
            ser,
            r#"["EdDSA","ES256","ES256K","ES384","ES512","HS256","HS384","HS512","PS256","PS384","PS512","RS256","RS384","RS512","none"]"#
        );

        assert_eq!(
            serde_json::from_str::<Vec<Signing>>(&ser).expect("deserialization failed"),
            input
        );
    }

    /// The registrations of https://datatracker.ietf.org/doc/html/rfc9864#section-4.1.1
    #[test]
    fn fully_specified_eddsa() {
        use Signing::*;

        for (name, alg) in [("Ed25519", Ed25519), ("Ed448", Ed448)] {
            let json = std::format!("\"{name}\"");
            assert_eq!(
                serde_json::to_string(&alg).expect("serialization failed"),
                json
            );
            assert_eq!(
                serde_json::from_str::<Algorithm>(&json).expect("deserialization failed"),
                alg.into()
            );
        }
    }

    /// The table of https://datatracker.ietf.org/doc/html/rfc7518#section-4.1
    #[test]
    fn key_management() {
        use KeyManagement::*;

        for (name, alg) in [
            ("RSA1_5", Rsa1_5),
            ("RSA-OAEP", RsaOaep),
            ("RSA-OAEP-256", RsaOaep256),
            ("A128KW", A128Kw),
            ("A192KW", A192Kw),
            ("A256KW", A256Kw),
            ("dir", Dir),
            ("ECDH-ES", EcdhEs),
            ("ECDH-ES+A128KW", EcdhEsA128Kw),
            ("ECDH-ES+A192KW", EcdhEsA192Kw),
            ("ECDH-ES+A256KW", EcdhEsA256Kw),
            ("A128GCMKW", A128GcmKw),
            ("A192GCMKW", A192GcmKw),
            ("A256GCMKW", A256GcmKw),
            ("PBES2-HS256+A128KW", Pbes2Hs256A128Kw),
            ("PBES2-HS384+A192KW", Pbes2Hs384A192Kw),
            ("PBES2-HS512+A256KW", Pbes2Hs512A256Kw),
        ] {
            let json = std::format!("\"{name}\"");
            assert_eq!(
                serde_json::to_string(&alg).expect("serialization failed"),
                json
            );
            assert_eq!(
                serde_json::from_str::<Algorithm>(&json).expect("deserialization failed"),
                alg.into()
            );
        }
    }

    /// The table of https://datatracker.ietf.org/doc/html/rfc7518#section-5.1
    #[test]
    fn content_encryption() {
        use ContentEncryption::*;

        for (name, alg) in [
            ("A128CBC-HS256", A128CbcHs256),
            ("A192CBC-HS384", A192CbcHs384),
            ("A256CBC-HS512", A256CbcHs512),
            ("A128GCM", A128Gcm),
            ("A192GCM", A192Gcm),
            ("A256GCM", A256Gcm),
        ] {
            let json = std::format!("\"{name}\"");
            assert_eq!(
                serde_json::to_string(&alg).expect("serialization failed"),
                json
            );
            assert_eq!(
                serde_json::from_str::<Algorithm>(&json).expect("deserialization failed"),
                alg.into()
            );
        }
    }
}
