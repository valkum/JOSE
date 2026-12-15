// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Tests based on the Project Wycheproof test vectors.
//!
//! Source: <https://github.com/C2SP/wycheproof>, checked out as the git
//! submodule `thirdparty/wycheproof`. The vectors are licensed under
//! Apache-2.0.
//!
//! Vector files:
//! - `testvectors_v1/ecdh_secp256r1_webcrypto_test.json`
//! - `testvectors_v1/ecdh_secp384r1_webcrypto_test.json`
//! - `testvectors_v1/ecdh_secp521r1_webcrypto_test.json`
//! - `testvectors_v1/ecdh_secp256k1_webcrypto_test.json`
//! - `testvectors_v1/json_web_key_test.json`
//! - `testvectors_v1/json_web_signature_test.json` (only its RSA keys)
//! - `testvectors_v1/x25519_jwk_test.json`
//! - `testvectors_v1/x448_jwk_test.json`
//!
//! Some files also supply shared secrets. This crate has no key agreement, so
//! the tests check only the keys.
//!
//! These cases of `json_web_key_test.json` are not used, because this crate
//! has no API for what they test: tcId 1 to 4 (keyset policy, signature
//! verification), tcId 7 (the ROCA vulnerability) and tcId 21 (the `use` of a
//! key at verification time).
//!
//! The "public key too large" cases of `x448_jwk_test.json` (tcId 76 to 87)
//! are not used. A conversion to an X448 key must reject them, and this crate
//! has no such conversion.

// The helpers serve tests that need a curve or RSA feature. The `crypto`
// feature enables all of them.
#![cfg_attr(not(feature = "crypto"), allow(dead_code))]

use std::{fs, path::PathBuf};

use jose_b64::serde::{Bytes, Secret};
use jose_jwk::{Ec, EcCurves, Jwk, Key, OkpCurves};
use serde::Deserialize;
use serde_json::Value;

fn load(file: &str) -> Value {
    let path: PathBuf = [
        env!("CARGO_MANIFEST_DIR"),
        "..",
        "thirdparty",
        "wycheproof",
        "testvectors_v1",
        file,
    ]
    .iter()
    .collect();
    let data = fs::read_to_string(&path).unwrap_or_else(|e| {
        panic!(
            "cannot read {}: {e}. Run `git submodule update --init`.",
            path.display()
        )
    });
    serde_json::from_str(&data).unwrap()
}

/// The EC JWK fields that the Wycheproof files use.
#[derive(Deserialize)]
struct EcJwk {
    crv: String,
    x: Bytes,
    y: Bytes,
    d: Option<Secret>,
}

impl EcJwk {
    /// Converts to an `Ec`. Returns `None` if `crv` is not a curve of this crate.
    ///
    /// Wycheproof writes secp256k1 as `P-256K`, the name of the earlier drafts.
    /// RFC 8812 registered `secp256k1`, which this crate uses.
    fn to_ec(&self) -> Option<Ec> {
        let crv = match self.crv.as_str() {
            "P-256" => EcCurves::P256,
            "P-384" => EcCurves::P384,
            "P-521" => EcCurves::P521,
            "P-256K" | "secp256k1" => EcCurves::P256K,
            _ => return None,
        };
        Some(Ec {
            crv,
            x: self.x.clone(),
            y: self.y.clone(),
            d: self.d.clone(),
        })
    }
}

fn ec_jwk(value: &Value) -> EcJwk {
    serde_json::from_value(value.clone()).unwrap()
}

/// Runs an `ecdh_*_webcrypto_test.json` file against the key types of one curve.
macro_rules! ecdh_webcrypto_test {
    ($name:ident, $feature:literal, $krate:ident, $file:literal, $crv:expr) => {
        #[cfg(feature = $feature)]
        #[test]
        fn $name() {
            use jose_jwk::crypto::Error;
            use $krate::{PublicKey, SecretKey};

            let file = load($file);
            let mut checked = 0;
            for group in file["testGroups"].as_array().unwrap() {
                for test in group["tests"].as_array().unwrap() {
                    let id = test["tcId"].as_u64().unwrap();
                    let ctx = format!("{} tcId {id}: {}", $file, test["comment"]);
                    let public = ec_jwk(&test["public"]);
                    let private = ec_jwk(&test["private"]);

                    match test["result"].as_str().unwrap() {
                        "valid" => {
                            let public = public.to_ec().expect(&ctx);
                            let pk = PublicKey::try_from(&public).expect(&ctx);
                            assert_eq!(Ec::from(&pk), public, "{ctx}");

                            let private = private.to_ec().expect(&ctx);
                            let sk = SecretKey::try_from(&private).expect(&ctx);
                            let derived = Ec::from(sk.public_key());
                            assert_eq!(derived.x, private.x, "{ctx}");
                            assert_eq!(derived.y, private.y, "{ctx}");

                            // `crypto::Key` selects the key type from `crv`.
                            let key = jose_jwk::crypto::Key::try_from(&public).expect(&ctx);
                            assert_eq!(Key::from(&key), Key::Ec(public), "{ctx}");
                            jose_jwk::crypto::Key::try_from(&private).expect(&ctx);
                        }
                        "invalid" => {
                            // An invalid case has an invalid public key. If its
                            // `crv` is the curve of the file, the point is not on
                            // the curve. Else the key is for a different curve.
                            let expected = match public.to_ec() {
                                Some(ec) if ec.crv == $crv => Error::Invalid,
                                _ => Error::AlgMismatch,
                            };
                            match public.to_ec() {
                                Some(ec) => {
                                    assert_eq!(PublicKey::try_from(&ec), Err(expected), "{ctx}")
                                }
                                // A curve that this crate does not know.
                                None => assert_eq!(expected, Error::AlgMismatch, "{ctx}"),
                            }
                        }
                        other => panic!("{ctx}: unexpected result {other}"),
                    }
                    checked += 1;
                }
            }
            assert!(checked > 0, "no test cases in {}", $file);
        }
    };
}

ecdh_webcrypto_test!(
    ecdh_secp256r1_webcrypto,
    "p256",
    p256,
    "ecdh_secp256r1_webcrypto_test.json",
    EcCurves::P256
);
ecdh_webcrypto_test!(
    ecdh_secp384r1_webcrypto,
    "p384",
    p384,
    "ecdh_secp384r1_webcrypto_test.json",
    EcCurves::P384
);
ecdh_webcrypto_test!(
    ecdh_secp521r1_webcrypto,
    "p521",
    p521,
    "ecdh_secp521r1_webcrypto_test.json",
    EcCurves::P521
);
ecdh_webcrypto_test!(
    ecdh_secp256k1_webcrypto,
    "k256",
    k256,
    "ecdh_secp256k1_webcrypto_test.json",
    EcCurves::P256K
);

/// Returns the test group of `json_web_key_test.json` that holds `tc_id`.
fn jwk_test_group(tc_id: u64) -> Value {
    let file = load("json_web_key_test.json");
    file["testGroups"]
        .as_array()
        .unwrap()
        .iter()
        .find(|g| {
            g["tests"]
                .as_array()
                .unwrap()
                .iter()
                .any(|t| t["tcId"].as_u64() == Some(tc_id))
        })
        .unwrap_or_else(|| panic!("tcId {tc_id} is not in json_web_key_test.json"))
        .clone()
}

/// Returns the first key of the `private` or `public` keyset of a test group.
fn first_key(group: &Value, set: &str) -> Value {
    group[set]["keys"][0].clone()
}

/// Returns `true` if the key of test case `tc_id` supports the `alg` of the JWS.
fn jws_alg_supported(tc_id: u64) -> bool {
    use jose_jwk::crypto::KeyInfo;

    let group = jwk_test_group(tc_id);
    let mut tests = group["tests"].as_array().unwrap().iter();
    let test = tests.find(|t| t["tcId"] == tc_id).unwrap();
    let header = test["jws"].as_str().unwrap().split('.').next().unwrap();
    let header: Bytes = serde_json::from_value(header.into()).unwrap();
    let header: Value = serde_json::from_slice(&header).unwrap();
    let alg: jose_jwa::Algorithm = serde_json::from_value(header["alg"].clone()).unwrap();

    let jwk: jose_jwk::Jwk = serde_json::from_value(first_key(&group, "private")).unwrap();
    jwk.is_supported(&alg)
}

/// tcId 6, 25 and 26: the `alg` of the key is `RSA1_5`, `A256GCM` or `A256KW`,
/// but the JWS has a signature algorithm.
#[test]
fn json_web_key_encryption_key() {
    for tc_id in [6, 25, 26] {
        assert!(!jws_alg_supported(tc_id), "tcId {tc_id}");
    }
}

/// tcId 10 to 12: the MAC key is one byte shorter than the hash output.
#[test]
fn json_web_key_mac_key_too_short() {
    for tc_id in 10..=12 {
        assert!(!jws_alg_supported(tc_id), "tcId {tc_id}");
    }
}

/// tcId 13 to 15: the MAC key is longer than the hash output.
#[test]
fn json_web_key_mac_long_key() {
    for tc_id in 13..=15 {
        assert!(jws_alg_supported(tc_id), "tcId {tc_id}");
    }
}

/// tcId 16 to 18: the MAC key is empty.
#[test]
fn json_web_key_mac_empty_key() {
    for tc_id in 16..=18 {
        assert!(!jws_alg_supported(tc_id), "tcId {tc_id}");
    }
}

/// tcId 19 and 20: the `alg` values `ES521` and `ES224` are not registered.
#[test]
fn json_web_key_unregistered_alg() {
    for id in [19, 20] {
        let group = jwk_test_group(id);
        for set in ["private", "public"] {
            let keys = group[set].clone();
            assert!(
                serde_json::from_value::<jose_jwk::JwkSet>(keys).is_err(),
                "tcId {id} {set}"
            );
        }
    }
}

/// tcId 24: `kty` is `RSA`, but the key has EC fields.
#[test]
fn json_web_key_wrong_kty() {
    let group = jwk_test_group(24);
    for set in ["private", "public"] {
        let keys = group[set].clone();
        assert!(
            serde_json::from_value::<jose_jwk::JwkSet>(keys).is_err(),
            "tcId 24 {set}"
        );
    }
}

/// tcId 22: `y` is modified, so the point is not on the curve.
#[cfg(feature = "p256")]
#[test]
fn json_web_key_invalid_point_public() {
    use jose_jwk::crypto::Error;

    let group = jwk_test_group(22);
    let public = ec_jwk(&first_key(&group, "public")).to_ec().unwrap();
    assert_eq!(p256::PublicKey::try_from(&public), Err(Error::Invalid));
}

/// tcId 22: the private key has a valid `d`, but `y` is modified.
#[cfg(feature = "p256")]
#[test]
fn json_web_key_invalid_point_private() {
    let group = jwk_test_group(22);
    let private = ec_jwk(&first_key(&group, "private")).to_ec().unwrap();
    assert!(p256::SecretKey::try_from(&private).is_err());
}

/// tcId 23: `crv` is `P-384`, but the coordinates are P-256 coordinates.
#[cfg(all(feature = "p256", feature = "p384"))]
#[test]
fn json_web_key_wrong_curve() {
    use jose_jwk::crypto::Error;

    let group = jwk_test_group(23);
    let public = ec_jwk(&first_key(&group, "public")).to_ec().unwrap();
    assert_eq!(p384::PublicKey::try_from(&public), Err(Error::Invalid));
    assert_eq!(p256::PublicKey::try_from(&public), Err(Error::AlgMismatch));

    let private = ec_jwk(&first_key(&group, "private")).to_ec().unwrap();
    assert_eq!(p256::SecretKey::try_from(&private), Err(Error::AlgMismatch));
}

/// tcId 23: `crv` is `P-384`, but `d` has the 32 bytes of a P-256 key.
#[cfg(feature = "p384")]
#[test]
fn json_web_key_wrong_curve_private() {
    let group = jwk_test_group(23);
    let private = ec_jwk(&first_key(&group, "private")).to_ec().unwrap();
    assert!(p384::SecretKey::try_from(&private).is_err());
}

/// tcId 5: a valid RSA key pair.
#[cfg(feature = "rsa")]
#[test]
fn json_web_key_rsa_valid() {
    use jose_jwk::Rsa;

    let group = jwk_test_group(5);
    let public: Rsa = serde_json::from_value(first_key(&group, "public")).unwrap();
    let pk = rsa::PublicKey::try_from(&public).unwrap();
    assert_eq!(Rsa::from(&pk), public);

    let private: Rsa = serde_json::from_value(first_key(&group, "private")).unwrap();
    let sk = rsa::PrivateKey::try_from(&private).unwrap();
    assert_eq!(Rsa::from(&sk), private);
}

/// Returns `true` if the public RSA key of test case `tc_id` converts to `rsa::PublicKey`.
#[cfg(feature = "rsa")]
fn rsa_public_key_accepted(tc_id: u64) -> bool {
    let group = jwk_test_group(tc_id);
    let public: jose_jwk::Rsa = serde_json::from_value(first_key(&group, "public")).unwrap();
    rsa::PublicKey::try_from(&public).is_ok()
}

/// The RSA keys of all test groups. Each key pair is valid.
#[cfg(feature = "rsa")]
#[test]
fn json_web_signature_rsa_keys() {
    use jose_jwk::Rsa;

    let file = load("json_web_signature_test.json");
    let mut checked = 0;
    for group in file["testGroups"].as_array().unwrap() {
        for set in ["public", "private"] {
            let key = &group[set];
            if key["kty"] != "RSA" {
                continue;
            }
            let ctx = format!("{} {set} {}", group["comment"], key["kid"]);
            let rsa: Rsa = serde_json::from_value(key.clone()).expect(&ctx);
            if rsa.prv.is_some() {
                let sk = rsa::PrivateKey::try_from(&rsa).expect(&ctx);
                assert_eq!(Rsa::from(&sk), rsa, "{ctx}");
            } else {
                let pk = rsa::PublicKey::try_from(&rsa).expect(&ctx);
                assert_eq!(Rsa::from(&pk), rsa, "{ctx}");
            }
            checked += 1;
        }
    }
    assert!(checked > 0);
}

/// tcId 8: a 1024-bit RSA key.
///
/// RFC 7518 Sections 3.3 and 3.5 require 2048 bits or more for the signature
/// algorithms. The key itself is well-formed, so the conversion accepts it and
/// `KeyInfo::is_supported` rejects it.
#[cfg(feature = "rsa")]
#[test]
fn json_web_key_rsa_1024_bit() {
    use jose_jwa::Signing::*;
    use jose_jwk::{Rsa, crypto::KeyInfo};

    let group = jwk_test_group(8);
    let public: Rsa = serde_json::from_value(first_key(&group, "public")).unwrap();
    let private: Rsa = serde_json::from_value(first_key(&group, "private")).unwrap();
    let pk = rsa::PublicKey::try_from(&public).unwrap();
    let sk = rsa::PrivateKey::try_from(&private).unwrap();

    for alg in [Rs256, Rs384, Rs512, Ps256, Ps384, Ps512] {
        let alg = alg.into();
        assert!(!public.is_supported(&alg), "{alg:?}");
        assert!(!private.is_supported(&alg), "{alg:?}");
        assert!(!pk.is_supported(&alg), "{alg:?}");
        assert!(!sk.is_supported(&alg), "{alg:?}");
    }
}

/// tcId 9: an RSA key with the public exponent 1.
#[cfg(feature = "rsa")]
#[test]
fn json_web_key_rsa_exponent_one() {
    assert!(!rsa_public_key_accepted(9));
}

/// Runs an `x*_jwk_test.json` file.
fn okp_jwk_test(file_name: &str, crv: OkpCurves) {
    let is_okp_key = |jwk: &Value| {
        matches!(
            serde_json::from_value::<Jwk>(jwk.clone()),
            Ok(Jwk { key: Key::Okp(okp), .. }) if okp.crv == crv
        )
    };

    let file = load(file_name);
    let (mut valid, mut invalid) = (0, 0);
    for group in file["testGroups"].as_array().unwrap() {
        for test in group["tests"].as_array().unwrap() {
            let comment = test["comment"].as_str().unwrap();
            let ctx = format!("{file_name} tcId {}: {comment}", test["tcId"]);
            match test["result"].as_str().unwrap() {
                // An `acceptable` key is well-formed. The flags describe the
                // point or the shared secret.
                "valid" | "acceptable" => {
                    for set in ["public", "private"] {
                        let jwk = &test[set];
                        assert!(is_okp_key(jwk), "{ctx} ({set})");
                        let parsed: Jwk = serde_json::from_value(jwk.clone()).unwrap();
                        assert_eq!(
                            &serde_json::to_value(&parsed).unwrap(),
                            jwk,
                            "{ctx} ({set})"
                        );
                    }
                    valid += 1;
                }
                "invalid" if comment.starts_with("public key too large") => {}
                // The key is malformed, or it is a key for a different curve.
                "invalid" => {
                    assert!(!is_okp_key(&test["public"]), "{ctx}");
                    invalid += 1;
                }
                other => panic!("{ctx}: unexpected result {other}"),
            }
        }
    }
    assert!(valid > 0 && invalid > 0);
}

#[test]
fn x25519_jwk() {
    okp_jwk_test("x25519_jwk_test.json", OkpCurves::X25519);
}

#[test]
fn x448_jwk() {
    okp_jwk_test("x448_jwk_test.json", OkpCurves::X448);
}
