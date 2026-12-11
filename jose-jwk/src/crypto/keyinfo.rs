// SPDX-FileCopyrightText: 2022 Profian Inc. <opensource@profian.com>
// SPDX-License-Identifier: Apache-2.0 OR MIT

use core::ops::Deref;

use alloc::{boxed::Box, vec::Vec};
use jose_jwa::{
    Algorithm,
    Algorithm::{ContentEncryption, KeyManagement, Signing},
    ContentEncryption::*,
    KeyManagement::*,
    Signing::*,
};

use crate::{Ec, EcCurves, Jwk, Key, Oct, Okp, OkpCurves, Rsa};

/// Information about a cryptographic key.
pub trait KeyInfo {
    /// Returns the strength of the key
    ///
    /// The units here is the number of bytes of a symmetric key. For
    /// example, a P-256 elliptic curve key has an approximate strength of
    /// `16` since it is comparable to a 16-byte symmetric key.
    fn strength(&self) -> usize;

    /// Tests if the provide algorithm is supported.
    fn is_supported(&self, algo: &Algorithm) -> bool;
}

impl<T: KeyInfo + ?Sized> KeyInfo for &T {
    fn strength(&self) -> usize {
        (**self).strength()
    }

    fn is_supported(&self, algo: &Algorithm) -> bool {
        (**self).is_supported(algo)
    }
}

impl<T: KeyInfo + ?Sized> KeyInfo for &mut T {
    fn strength(&self) -> usize {
        (**self).strength()
    }

    fn is_supported(&self, algo: &Algorithm) -> bool {
        (**self).is_supported(algo)
    }
}

impl<T: KeyInfo + ?Sized> KeyInfo for Box<T> {
    fn strength(&self) -> usize {
        self.deref().strength()
    }

    fn is_supported(&self, algo: &Algorithm) -> bool {
        self.deref().is_supported(algo)
    }
}

impl KeyInfo for Vec<u8> {
    fn strength(&self) -> usize {
        self.deref().strength()
    }

    fn is_supported(&self, algo: &Algorithm) -> bool {
        self.deref().is_supported(algo)
    }
}

impl KeyInfo for [u8] {
    fn strength(&self) -> usize {
        self.len()
    }

    #[allow(clippy::match_like_matches_macro)]
    fn is_supported(&self, algo: &Algorithm) -> bool {
        match (algo, self.strength()) {
            // RFC 7518 Section 3.2: the key is not shorter than the hash output.
            (Signing(Hs256), 32..) => true,
            (Signing(Hs384), 48..) => true,
            (Signing(Hs512), 64..) => true,
            (KeyManagement(A128Kw | A128GcmKw), 16) => true,
            (KeyManagement(A192Kw | A192GcmKw), 24) => true,
            (KeyManagement(A256Kw | A256GcmKw), 32) => true,
            // The key is the content encryption key, so its size must be the
            // key size of a content encryption algorithm.
            (KeyManagement(Dir), 16 | 24 | 32 | 48 | 64) => true,
            // The key is a password.
            (KeyManagement(Pbes2Hs256A128Kw | Pbes2Hs384A192Kw | Pbes2Hs512A256Kw), 1..) => true,
            (ContentEncryption(A128Gcm), 16) => true,
            (ContentEncryption(A192Gcm), 24) => true,
            (ContentEncryption(A256Gcm), 32) => true,
            (ContentEncryption(A128CbcHs256), 32) => true,
            (ContentEncryption(A192CbcHs384), 48) => true,
            (ContentEncryption(A256CbcHs512), 64) => true,
            _ => false,
        }
    }
}

impl KeyInfo for Jwk {
    fn strength(&self) -> usize {
        self.key.strength()
    }

    fn is_supported(&self, algo: &Algorithm) -> bool {
        self.key.is_supported(algo)
            && self
                .prm
                .alg
                .as_ref()
                .is_none_or(|alg| alg_matches(alg, algo))
    }
}

/// Returns true if a key with the `alg` parameter `alg` can be used with `algo`.
///
/// The key itself must also support `algo`. That check selects the curve or the
/// key size, so this function only compares the algorithm identifiers.
#[allow(deprecated)]
fn alg_matches(alg: &Algorithm, algo: &Algorithm) -> bool {
    match (alg, algo) {
        // RFC 9864 replaces `EdDSA` with `Ed25519` and `Ed448`. Keys from before
        // RFC 9864 still have `EdDSA`.
        (Signing(EdDsa), Signing(Ed25519 | Ed448)) | (Signing(Ed25519 | Ed448), Signing(EdDsa)) => {
            true
        }
        // With `dir`, the key is the content encryption key. RFC 7520 Section 5.6
        // gives the content encryption algorithm as the `alg` of such a key.
        (ContentEncryption(_), KeyManagement(Dir)) | (KeyManagement(Dir), ContentEncryption(_)) => {
            true
        }
        _ => alg == algo,
    }
}

impl KeyInfo for Key {
    fn strength(&self) -> usize {
        match self {
            Key::Ec(x) => x.strength(),
            Key::Rsa(x) => x.strength(),
            Key::Oct(x) => x.strength(),
            Key::Okp(x) => x.strength(),
        }
    }

    fn is_supported(&self, algo: &Algorithm) -> bool {
        match self {
            Key::Ec(x) => x.is_supported(algo),
            Key::Rsa(x) => x.is_supported(algo),
            Key::Oct(x) => x.is_supported(algo),
            Key::Okp(x) => x.is_supported(algo),
        }
    }
}

impl KeyInfo for Ec {
    fn strength(&self) -> usize {
        match self.crv {
            EcCurves::P256 => 16,
            EcCurves::P256K => 16,
            EcCurves::P384 => 24,
            EcCurves::P521 => 32,
        }
    }

    #[allow(clippy::match_like_matches_macro)]
    fn is_supported(&self, algo: &Algorithm) -> bool {
        match (self.crv, algo) {
            (EcCurves::P256, Signing(Es256)) => true,
            (EcCurves::P256K, Signing(Es256K)) => true,
            (EcCurves::P384, Signing(Es384)) => true,
            (EcCurves::P521, Signing(Es512)) => true,
            // RFC 8812 Section 3.1 does not define ECDH-ES for secp256k1.
            (
                EcCurves::P256 | EcCurves::P384 | EcCurves::P521,
                KeyManagement(EcdhEs | EcdhEsA128Kw | EcdhEsA192Kw | EcdhEsA256Kw),
            ) => true,
            _ => false,
        }
    }
}

impl KeyInfo for Oct {
    fn strength(&self) -> usize {
        self.k.len()
    }

    fn is_supported(&self, algo: &Algorithm) -> bool {
        self.k.is_supported(algo)
    }
}

impl KeyInfo for Okp {
    fn strength(&self) -> usize {
        match self.crv {
            OkpCurves::Ed25519 => 16,
            OkpCurves::Ed448 => 24,
            OkpCurves::X25519 => 16,
            OkpCurves::X448 => 24,
        }
    }

    fn is_supported(&self, algo: &Algorithm) -> bool {
        match algo {
            // RFC 9864 deprecates EdDSA, but keys and tokens still use it.
            #[allow(deprecated)]
            Signing(EdDsa) => matches!(self.crv, OkpCurves::Ed25519 | OkpCurves::Ed448),
            Signing(Ed25519) => self.crv == OkpCurves::Ed25519,
            Signing(Ed448) => self.crv == OkpCurves::Ed448,
            KeyManagement(EcdhEs | EcdhEsA128Kw | EcdhEsA192Kw | EcdhEsA256Kw) => {
                matches!(self.crv, OkpCurves::X25519 | OkpCurves::X448)
            }
            _ => false,
        }
    }
}

impl KeyInfo for Rsa {
    fn strength(&self) -> usize {
        // Leading zero bytes do not make the modulus stronger.
        let zeros = self.n.iter().take_while(|b| **b == 0).count();
        (self.n.len() - zeros) / 16
    }

    #[allow(clippy::match_like_matches_macro)]
    fn is_supported(&self, algo: &Algorithm) -> bool {
        match (algo, self.strength()) {
            (Signing(Rs256), 16..) => true,
            (Signing(Rs384), 24..) => true,
            (Signing(Rs512), 32..) => true,
            (Signing(Ps256), 16..) => true,
            (Signing(Ps384), 24..) => true,
            (Signing(Ps512), 32..) => true,
            (KeyManagement(Rsa1_5 | RsaOaep | RsaOaep256), 16..) => true,
            _ => false,
        }
    }
}
