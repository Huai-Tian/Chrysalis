# Chrysalis · 金茧

[简体中文](README_ZH.md) · [Design](DESIGN.md) · [Release notes](CHANGELOG.md) · [License](LICENSE)

**Chrysalis 1.1.0** compiles selected Android methods to C11, builds a native
library for each ABI and protects selected assets. It produces a signed APK or
an unsigned Android App Bundle. Use it on apps you own or have permission to
modify. The runtime checks only the app's code and package.

## Get started

Choose the Linux x64 or Windows x64 executable from a release. Compare its
SHA-256 with the matching row in `SHA256SUMS.txt` using `sha256sum` or
`Get-FileHash -Algorithm SHA256`. On Linux, run `chmod +x chrysalis-linux-x86_64`.
To build from source, use stable Rust with edition 2024 support.

```sh
cargo build --release --locked
tool=./target/release/chrysalis
"$tool" --version
"$tool" inspect app.apk --json
```

### Sign a standalone APK

Set `ANDROID_NDK_HOME` to your NDK. Install CMake and Ninja in the Android SDK
or put them on `PATH`. Point `SIGN_KEY` at an unencrypted RSA-2048 PKCS#8 key
and `SIGN_CERT` at the matching X.509 certificate, both PEM or DER.
Replace the example prefixes with names in your final DEX.

```sh
"$tool" pack app.apk -o protected.apk --profile hybrid \
  --dex2c-filter com.example.math. --vmp-filter 'com.example.math.Calculator->square' \
  --ndk "$ANDROID_NDK_HOME" --abi arm64-v8a,armeabi-v7a \
  --auto-load-lib --encrypt-strings --verify-integrity \
  --sign-key "$SIGN_KEY" --sign-cert "$SIGN_CERT" --sign-scheme v2+v3 > coverage.json
"$tool" verify protected.apk --json
```

1. Read `by_backend`, `selected_by` and `skip_reason` in `coverage.json`.
   Only supported, selected methods change. Check the counts before shipping.
2. Compare `certificate_sha256` with your trusted fingerprint. Check
   `integrity_verified`, `dex_signature_check`, `verified_abis` and `native_warnings`. Include every
   ABI you distribute. The packer preserves existing third-party ELF files.
3. Test a cold launch and call the protected methods. `--auto-load-lib` uses
   a component factory on API 28+, delegates to an existing factory and
   preserves an explicit Application. Otherwise load `chrysalis_native` in
   your app before first use.

The default is `v2`. `v2+v3` uses one signer for both schemes. Supply your
own key and certificate for updates. Store the key outside the repository.
`--verify-integrity` checks signatures and the package digest before JNI
registration. A private DEX startup provider also checks the current signing
certificate through PackageManager. A mismatch throws `SecurityException`.
Ship the exact APK. Repacking or re-signing can invalidate it.

### ABI coverage and parallel builds

When methods move to native code, `--ndk --abi` or repeated `--so` inputs
must cover the ABIs already present in the APK or AAB, including feature
libraries. A missing target stops packaging. Use `--allow-missing-abi` only
when distribution is restricted separately, for example to arm64 devices.
The flag leaves existing libraries in place and keeps the warnings.

The compiler splits large programs automatically. Set `--split-units 8`
for up to eight C files or `--split-units 1` for one. Use the emitted
CMake project to link all files into one library per ABI. `native_units`
reports the generated count. Set `CMAKE_BUILD_PARALLEL_LEVEL` to limit jobs.
More files can reduce compile time and increase library size. Compare with
`--split-units 1` when the download size matters.

### Reproducible test builds

Use `--seed 42` with a native profile and fix the input, options, toolchain
and signing identity. This reproduces the C files, asset ciphertext, resource
map and final signed APK or unsigned AAB. **Omit the seed for releases** to
get fresh masks, asset keys and nonces. A seed is public test data.

Without signing flags, an unseeded APK gets a fresh development identity.
Seeded APKs reuse a private [local development key](DESIGN.md#reproducible-builds).
For builds on different machines pass the same `--sign-key` and `--sign-cert`.

## Choose methods

| `--profile` | What happens to selected methods |
| --- | --- |
| `dex2c` | JNI functions execute direct C11. |
| `dex-vmp` | The CVM v2 interpreter executes masked instructions. |
| `hybrid` | Both paths share one library and `JNI_OnLoad` per ABI. |
| `method-extract` | APK only. Original bodies go into an offline archive. |

Use `--filter` to restrict the class prefix. The native profiles share one
[Dalvik decoder](DESIGN.md#shared-dalvik-ir). Initializers, existing native
methods and abstract methods stay in DEX. The [Gradle example](examples/gradle-integration)
includes R8 rules for the [optional annotations](runtime/annotations).

```java
import org.chrysalis.annotations.*;

final class Calculator {
    @ChrysalisNative static int add(int a, int b) { return a + b; }
    @ChrysalisVmp static int square(int x) { return x * x; }
    @ChrysalisSkip static int identity(int x) { return x; }
}
```

`@ChrysalisSkip` always wins. In hybrid mode a backend annotation takes
priority over filters. Repeat `--dex2c-filter` and `--vmp-filter` or use
comma-separated prefixes. The longest match wins. Ties, conflicting
annotations and unmatched methods leave the original implementation in place.

## Build an App Bundle

```sh
"$tool" pack app.aab -o protected.aab --profile dex2c --filter com.example.math. \
  --ndk "$ANDROID_NDK_HOME" --abi arm64-v8a,armeabi-v7a,x86,x86_64 \
  --encrypt-strings --auto-load-lib > bundle-coverage.json
"$tool" verify protected.aab --json
java -jar "$BUNDLETOOL_JAR" validate --bundle=protected.aab
jarsigner -keystore "$UPLOAD_KEYSTORE" -signedjar upload.aab protected.aab "$UPLOAD_ALIAS"
jarsigner -verify upload.aab
```

The CLI detects the format by its entries. It rewrites the base module and
preserves other modules. Add `--encrypt-assets 'base/assets/web/**'` for
untargeted base assets. Use [bundletool](https://developer.android.com/tools/bundletool)
to validate the bundle, then sign with your upload key.

**An AAB has no final APK identity.** The CLI rejects APK signing options,
`--verify-integrity`, `--obfuscate-resources` and `method-extract` on AABs.
`bundle_digest_verified` checks an unkeyed contents checksum. GCM authenticates
each encrypted file. Verify the upload signature separately and test delivered splits.

## Protect assets and offline web pages

Include [ChrysalisAssets.java](runtime/assets_rt/ChrysalisAssets.java) and
keep its class and native method names through R8. Add `--encrypt-assets 'models/**'`
to `pack`. A literal matches a prefix. `*` and `?` match within a path segment,
and a whole `**` segment spans directories. Each repeated selector must match.

```java
try (InputStream in = ChrysalisAssets.open(getAssets()::open, "models/a.bin")) {
    readModel(in);
}
```

The reader authenticates the entire file and its relative path in memory
with AES-256-GCM. A changed byte or wrong path raises `IOException`.
Ordinary `AssetManager.open` returns ciphertext. Select only files you read
through this API and keep `assets/dexopt/` untouched. APK asset encryption
automatically enables both integrity checks. Unseeded builds get a fresh key.

For trusted offline HTML, CSS and external JS, also include
[ChrysalisWebViewClient.java](runtime/assets_rt/ChrysalisWebViewClient.java)
and select `--encrypt-assets 'web/**'`. Put the entry page in `assets/web/index.html`.
Use a dedicated WebView. Enable JavaScript only for your own trusted scripts.

```java
WebSettings settings = web.getSettings();
settings.setAllowFileAccess(false);
settings.setAllowContentAccess(false);
settings.setCacheMode(WebSettings.LOAD_NO_CACHE);
settings.setBlockNetworkLoads(true);
settings.setJavaScriptEnabled(true);
web.setWebViewClient(new ChrysalisWebViewClient(getAssets()));
web.loadUrl(ChrysalisWebViewClient.START_URL);
```

The example serves GET requests under `https://appassets.androidplatform.net/web/`.
It returns `404` on denied requests or authentication errors. It streams
from memory, sets `no-store` and writes no decrypted files. WebView manages
its own browser data. See Android's [local content guide](https://developer.android.com/develop/ui/views/layout/webapps/load-local-content).

## Other build options

- `--encrypt-strings` masks each compiled string site. `--obfuscate-native`
  transforms integer expressions and separates method masks. Original DEX
  strings may remain. Client-side masks cannot keep long-term secrets.
- `--obfuscate-resources` shortens eligible APK keys and file names. Add
  `--keep-res 'string/public_*'` for dynamic lookups. Keep `res_mapping.txt`
  beside its APK in a private build directory. See the [keep policy](DESIGN.md#apk-resource-tables).
- `--emit-c out/native` keeps sources and the report. For a manual build,
  compile the export per ABI and repeat `--so` on the original input with
  the same selections. See [manual builds](DESIGN.md#multi-abi-builds).
- `method-extract` stores an authenticated CHRY archive. The generated
  `.key` file is separate. Protect it and avoid exposing real keys in
  command-line arguments. No ART restoration adapter ships. The methods
  return zero, null or void.

```sh
"$tool" pack app.apk -o archive.apk --profile method-extract
"$tool" verify archive.apk --key-hex "$(cat archive.apk.key)"
```

## Tests

For full local checks, install MSVC C11, a JDK with `JAVA_HOME` set, the
Android SDK components below, CMake 3.22.1 and [bundletool 1.18.3](https://github.com/google/bundletool/releases/tag/1.18.3).
The [CI workflow](.github/workflows/ci.yml) lists the Linux setup.

```powershell
$sdk = "$env:LOCALAPPDATA\Android\Sdk"
$bt = "$sdk\build-tools\36.0.0"
$env:CHRYSALIS_REQUIRE_C11 = '1'
$env:CHRYSALIS_TEST_NDK = "$sdk\ndk\28.2.13676358"
$env:APKSIG_JAR = "$bt\lib\apksigner.jar"
$env:D8_JAR = "$bt\lib\d8.jar"
$env:AAPT2 = "$bt\aapt2.exe"
$env:ANDROID_JAR = "$sdk\platforms\android-34\android.jar"
$env:BUNDLETOOL_JAR = (Resolve-Path 'out/device-v1/bundletool-all-1.18.3.jar').Path
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked -- --nocapture
cargo build --release --locked
```

[Device checks](DESIGN.md#device-verification) use PowerShell 7.3+ and a
dedicated Android test phone. `-Target Self -BuildOnly` runs without a phone.
A `v*` tag triggers the [release workflow](.github/workflows/release.yml).
It checks the tag against the binary version and prepares a draft with
both executables and `SHA256SUMS.txt` after CI passes.

## Dual licensing

The community edition is [AGPL-3.0-only](LICENSE). Organizations unable to
comply with the AGPL terms can obtain commercial or proprietary licensing,
enterprise customization and support from the copyright holder.
