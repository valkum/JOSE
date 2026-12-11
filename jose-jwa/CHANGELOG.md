# Changelog
All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## Unreleased
### Added
- `KeyManagement` and `ContentEncryption` algorithms of RFC 7518
- `Signing::Ed25519` and `Signing::Ed448` algorithms of RFC 9864

### Changed
- Bump MSRV to 1.87 ([#98])

### Deprecated
- `Signing::EdDsa`, which RFC 9864 replaces with `Signing::Ed25519` and
  `Signing::Ed448`

[#98]: https://github.com/RustCrypto/JOSE/pull/98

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
