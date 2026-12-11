// SPDX-License-Identifier: Apache-2.0 OR MIT

#![cfg(feature = "serde")]

use jose_b64::serde::Bytes;

/// From <https://datatracker.ietf.org/doc/html/rfc7515#appendix-C>
#[test]
fn appendix_c() {
    let bytes: Bytes = serde_json::from_str("\"A-z_4ME\"").unwrap();
    assert_eq!(&bytes[..], [3, 236, 255, 224, 193]);
    assert_eq!(serde_json::to_string(&bytes).unwrap(), "\"A-z_4ME\"");
}
