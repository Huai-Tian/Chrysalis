# Changelog

## 1.0.0

This release keeps the existing profiles and package formats. It focuses on
invalid input handling, runtime safety, examples and distribution.

### Fixed

- Reject unsafe ZIP paths, overlapping members, invalid descriptors, truncated
  DEFLATE streams and members that extend into the APK signing block.
- Validate manifest pools, resource references, protobuf fields, DEX section
  offsets, encoded annotations and ELF segment arithmetic before rewriting.
- Bound expansion of shared DEX data, generated source, asset indexes and
  CHRY records. Check CVM operands and JNI reference types before access.
- Handle exceptional numeric inputs, reject inconsistent archive buffers
  and clear temporary plaintext on authentication or validation errors.
- Detect conflicting outputs and preserve existing inputs and extraction keys.

### Added

- [Offline WebView example](runtime/assets_rt/ChrysalisWebViewClient.java)
  with authenticated in-memory HTML and JavaScript loading.
- [Malformed input regressions](tests/input_validation.rs), C11 boundary
  checks and [Android device tests](DESIGN.md#device-verification).
- [Tag builds](.github/workflows/release.yml) for Linux x64 and Windows x64
  with `SHA256SUMS.txt` and a reviewable release draft.

### Compatibility

Existing third-party libraries keep their original ELF alignment. Check
`native_warnings` and cover every intended ABI. AAB verification does not
pin the signing identity of a future APK. Offline method archives retain
their return stubs. See [limits](DESIGN.md#limits).
