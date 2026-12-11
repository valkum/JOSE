// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Tests based on the Project Wycheproof test vectors.
//!
//! Source: <https://github.com/C2SP/wycheproof>, checked out as the git
//! submodule `thirdparty/wycheproof`. The vectors are licensed under
//! Apache-2.0.
//!
//! Vector file: `testvectors_v1/json_web_signature_test.json`. The `rfc7520`
//! groups of that file repeat RFC 7520 Figures 13, 20, 27 and 35.
//!
//! This crate parses and serializes a JWS, but does not verify signatures.
//! The tests use only the cases that a parser can decide:
//! - a valid compact JWS parses, and serializes to the same string;
//! - a compact JWS that does not have three parts, or that has an empty
//!   protected header, does not parse;
//! - a compact JWS with an invalid base64url encoding does not parse;
//! - the compact parser does not accept the JSON serialization.
//!
//! These cases are not used:
//! - Cases that are invalid only because the signature does not verify, or
//!   because of the key (for example `rejectsModifiedSignature`, `algIsNone`
//!   or `rejectWrongUse`).
//! - tcId 367 and 370 (`invalidBase64Padding*`). Their `jws` is the same
//!   string as the valid tcId 357, so a parser cannot tell them apart.
//! - tcId 372 and 373 (`InvalidCharacterInserted*`). Wycheproof accepts them
//!   because the MAC is calculated over the encoded text. But `?` is not in
//!   the base64url alphabet of RFC 7515, so a parser can reject them.

use std::{fs, path::PathBuf, str::FromStr};

use jose_jws::{Flattened, Jws};
use serde_json::Value;

const FILE: &str = "json_web_signature_test.json";

/// Cases that do not have the three parts of the compact serialization, or
/// that have an empty protected header.
const WRONG_STRUCTURE: &[&str] = &[
    "rejectsMissingSignatureAndSeparator",
    "rejectsMissingPayloadAndSeparator",
    "rejectsMissingHeader",
    "rejectsMissingHeaderAndSeparator",
    "rejectsMissingHeaderAndSignature",
    "rejectsMissingHeaderSignatureAndSeparator",
    "rejectsMissingHeaderSignatureAndSeparators",
    "rejectsEmptyString",
    "rejectsExtraEmptyComponent",
    "rejectsExtraComponent",
];

/// Cases of the `base64` group with an invalid base64url encoding.
const INVALID_BASE64: &[&str] = &[
    "rejectsSpacesInMac",
    "rejectsInvalidCharacterInsertedInMac",
    "rejects0ReplacedbyInvalidCharacter",
    "rejectsInvalidCharacters",
    "spacesInHeader",
    "invalidCharactersInHeader",
    "spacesInPayload",
    "invalidCharactersInPayload",
    "InvalidCharacterInPayload",
    "ModifiedUnusedBitsInPayload",
    "MacOfIncorrectlyEncodedMessage",
];

/// Cases that the module documentation explains.
const NOT_USED: &[u64] = &[367, 370, 372, 373];

struct Case {
    id: u64,
    comment: String,
    result: String,
    jws: String,
}

fn cases() -> Vec<Case> {
    let path: PathBuf = [
        env!("CARGO_MANIFEST_DIR"),
        "..",
        "thirdparty",
        "wycheproof",
        "testvectors_v1",
        FILE,
    ]
    .iter()
    .collect();
    let data = fs::read_to_string(&path).unwrap_or_else(|e| {
        panic!(
            "cannot read {}: {e}. Run `git submodule update --init`.",
            path.display()
        )
    });
    let file: Value = serde_json::from_str(&data).unwrap();

    let mut cases = Vec::new();
    for group in file["testGroups"].as_array().unwrap() {
        for test in group["tests"].as_array().unwrap() {
            let id = test["tcId"].as_u64().unwrap();
            if NOT_USED.contains(&id) {
                continue;
            }
            cases.push(Case {
                id,
                comment: test["comment"].as_str().unwrap().to_owned(),
                result: test["result"].as_str().unwrap().to_owned(),
                jws: test["jws"].as_str().unwrap().to_owned(),
            });
        }
    }
    cases
}

#[test]
fn valid_compact() {
    let mut checked = 0;
    for case in cases().iter().filter(|c| c.result == "valid") {
        let ctx = format!("{FILE} tcId {}: {}", case.id, case.comment);
        let jws = Flattened::from_str(&case.jws).unwrap_or_else(|e| panic!("{ctx}: {e:?}"));
        assert_eq!(jws.to_string(), case.jws, "{ctx}");
        checked += 1;
    }
    assert!(checked > 0);
}

#[test]
fn wrong_structure() {
    let mut checked = 0;
    for case in cases()
        .iter()
        .filter(|c| WRONG_STRUCTURE.contains(&c.comment.as_str()))
    {
        assert_eq!(case.result, "invalid");
        assert!(
            Flattened::from_str(&case.jws).is_err(),
            "{FILE} tcId {}: {}",
            case.id,
            case.comment
        );
        checked += 1;
    }
    assert!(checked > 0);
}

#[test]
fn invalid_base64() {
    let mut checked = 0;
    for case in cases()
        .iter()
        .filter(|c| INVALID_BASE64.contains(&c.comment.as_str()))
    {
        assert_eq!(case.result, "invalid");
        assert!(
            Flattened::from_str(&case.jws).is_err(),
            "{FILE} tcId {}: {}",
            case.id,
            case.comment
        );
        checked += 1;
    }
    assert!(checked > 0);
}

/// tcId 17 (`rejectsValidJsonSerialization`): a valid JWS in the JSON
/// serialization, given to an API for the compact serialization.
#[test]
#[ignore = "the Wycheproof test vector is broken: commit f38fca6 lost the closing `]}` of the JSON"]
fn json_serialization_is_not_compact() {
    let case = cases().into_iter().find(|c| c.id == 17).unwrap();
    assert_eq!(case.comment, "rejectsValidJsonSerialization");
    assert_eq!(case.result, "invalid");
    assert!(serde_json::from_str::<Jws>(&case.jws).is_ok());
    assert!(Flattened::from_str(&case.jws).is_err());
}
