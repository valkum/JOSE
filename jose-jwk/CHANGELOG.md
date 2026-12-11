# Changelog
All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## Unreleased
### Added
- Tests with the JWK and ECDH WebCrypto vectors of [Project Wycheproof]
- Tests with the keys of RFC 7520 Section 3 and RFC 7517 Appendix A.3
- Tests with the X25519, X448 and RSA keys of [Project Wycheproof]
- Support for JWKs with a key management or content encryption algorithm
- Support for the `Ed25519` and `Ed448` algorithms in `KeyInfo::is_supported`

### Changed
- Bump MSRV to 1.87 ([#98])
- Bump `k256`, `p256`, `p384`, `p521` and `elliptic-curve` to v0.14 ([#98])
- Bump `rsa` to v0.10. The conversion to an RSA `PrivateKey` rejects a key with
  two primes if one prime is longer than half of the modulus ([#98])
- Bump `serdect` to v0.4 ([#98])

### Fixed
- The conversion to an EC `SecretKey` rejects a `d` that is shorter than the
  curve order

### Security hardening
- The conversion to an EC `SecretKey` rejects a `d` that does not match `x` and
  `y`
- `KeyInfo::is_supported` rejects an HMAC key that is shorter than the hash
  output
- `KeyInfo::strength` ignores the leading zero bytes of an RSA modulus, so
  `KeyInfo::is_supported` rejects a short modulus with leading zeros
- `KeyInfo::is_supported` rejects `EdDSA` for X25519 and X448 keys

[#98]: https://github.com/RustCrypto/JOSE/pull/98
[Project Wycheproof]: https://github.com/C2SP/wycheproof

## 0.1.2 (2023-08-21)
### Changed
- Set min version of `serde` to 1.0.185 ([#56])

[#56]: https://github.com/RustCrypto/JOSE/pull/56

## 0.1.1 (2023-08-19)
### Changed
- Pin upper version of `serde` to <1.0.172 to work around [serde-rs/serde#2538] ([#55])

[#55]: https://github.com/RustCrypto/JOSE/pull/55
[serde-rs/serde#2538]: https://github.com/serde-rs/serde/issues/2538

## 0.1.0 (2023-05-20)
- Initial release
