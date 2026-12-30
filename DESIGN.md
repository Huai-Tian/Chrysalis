# Chrysalis 1.1.0 design

## Scope and trust

Chrysalis compiles selected methods from an authorized Android build. It lets a
maintainer measure coverage, inspect generated C and compare behavior on a
host. The package keeps ordinary DEX class definitions. There is no
whole-DEX loader, debugger detection, device fingerprinting or runtime patch.

Assume an observer has the APK, every algorithm, the runtime and access to
a running device. Native translation removes Dalvik implementations but still
exposes behavior, method descriptors and dependencies. CVM v2 removes the
inverse opcode table. The interpreter and stream mask still ship with the
code, so an observer can infer semantics. The confidentiality of an
offline CHRY archive depends on keeping the separate AES key private. A device
that receives plaintext can disclose it.

The host expects a well-formed, previously verified application. It validates
structural constraints and does not attempt a complete ART dataflow proof.
Review generated code before compilation. Validate the certificate
fingerprint against an external trust anchor if the publisher matters.
The application runtime limits its checks to its own code and package.
It does not assess the device, other processes, or tools installed on it.
The host test harness uses the test phone's existing administrative access
for ART verification, process maps and tombstone metadata.

## Input and output boundaries

The CLI reads regular files. It limits the APK or AAB to 1 GiB, the combined
prebuilt libraries to 512 MiB and each signing input to 1 MiB. Both the
metadata check and the bounded read must succeed. Peak memory can exceed
an individual limit when the input, parsed data and generated output coexist.

- **Archive.** The ZIP reader checks the entire directory and all local ranges
  before decompression. It rejects absolute paths, drive prefixes, traversal,
  empty components, control characters, Unix symlinks and special files.
  A streaming descriptor must match the central CRC and lengths. DEFLATE must
  reach its end marker and consume exactly the declared input. No member may
  overlap the excluded APK signing block.
- **Android metadata.** The 16 MiB manifest limit applies to binary XML and
  protobuf. AXML uses the same checked string and style reader as the resource
  table. It validates typed values, start/end pairs, attribute strides and
  references. Protobuf checks include wire types and competing values in
  known oneof fields. Both paths bound nesting.
- **DEX and generated output.** Each parsed DEX container has a 512 MiB
  expansion budget. Packing applies another 512 MiB budget across method
  bodies and report entries in all DEX files, including repeated references
  to shared code. The native compiler bounds estimated source growth at
  256 MiB. These checks can reject an unusually large, valid application.
- **Files.** The CLI checks destinations against inputs and one another.
  Generated files replace directory entries via same-directory temporary
  files. The archive is published last. An automatically generated extraction
  key uses exclusive creation. Use a private output directory per build.
  The files form separate writes, so a late error can leave a report or key
  even if the final archive was never published.

## Standalone APK pipeline

1. Walk the central directory and match local headers, file names, offsets,
   entry lengths and CRCs. Accept classic UTF-8 ZIP entries using STORED or
   DEFLATE. Reject duplicate names, overlapping entries and expanded archives
   above 512 MiB. Rebuild in lexical order with fixed timestamps and strip
   obsolete JAR signature records.
2. Read the binary manifest. The optional library editor keeps pool indices
   stable, re-encodes unstyled strings as UTF-16, updates resource IDs and
   inserts original literal values in `chrysalis.originalApplication` and
   `chrysalis.originalFactory` metadata. It refuses ambiguous attributes.
   APK integrity also adds a private signature provider. With both startup
   options disabled the manifest remains unchanged. Optional APK resource
   renaming uses the original manifest references and DEX literals before
   method rewriting. The output mapping stays outside the archive.
3. Parse each `classes[N].dex` by its own IDs. Each `ProtectionProfile` receives
   eligible definitions and returns a native declaration or a typed return
   body. Collect decisions and emit artifacts once per APK.
4. Zero the old code, class data and map ranges. Append aligned code items,
   rebuild class data with fresh ULEB128 offsets, and write the ordered map.
   Preserve unrelated absolute offsets. The unused space makes some outputs
   larger. Recompute file and data lengths, SHA-1 and Adler-32, then reparse.
5. Use local extra fields to align all STORED entries to four bytes and
   STORED shared libraries to 16,384 bytes. Force STORED for `resources.arsc`
   and `lib/<abi>/*.so`. The generated CMake project links with
   `-Wl,-z,max-page-size=16384`. Check both the APK layout and the ELF
   program headers as described in the [Android page size guide](https://developer.android.com/guide/practices/page-sizes).
6. Accept a PEM or DER unencrypted PKCS#8 RSA-2048 key and X.509 certificate
   together. Validate the key and compare its public key with the certificate's
   SubjectPublicKeyInfo before signing. Without an explicit signer, normal
   builds generate a fresh development identity and [seeded builds](#reproducible-builds)
   reuse a local one. Sign the chunk digest using
   v2 algorithm `0x0103`. The verifier independently
   walks the signing block, verifies the signature, checks the certificate
   public key and recomputes the digest with the original directory offset.
   The optional v3 pair signs the same content with the same identity.

The [APK Signature Scheme v2 format](https://source.android.com/docs/security/features/apksigning/v2)
defines separate chunk boundaries for file data, central directory and end
record. Tests also invoke Android apksig when `APKSIG_JAR` is supplied.

## APK resource tables

The [resource table reader](src/apk/resources/table.rs) uses the Android
[ResourceTypes definitions](https://android.googlesource.com/platform/frameworks/base/+/refs/heads/main/libs/androidfw/include/androidfw/ResourceTypes.h)
and checks the enclosing chunk before reading offsets. It walks the global
value pool and each package's type and key pools. Each type specification
bounds the IDs of its configurations. The parser handles dense 32-bit,
dense scaled 16-bit and ordered sparse entry offsets. It bounds each entry
by the next distinct offset, checks ordinary and compact keys and validates
typed values, including those in complex bags. A file reference requires a
simple file-backed resource type and a string value. A string literal that
looks like a file name stays a string. Referenced files must exist in the ZIP.

The [pool editor](src/apk/resources/pool.rs) checks UTF-8 and UTF-16 lengths,
terminators, offsets, style indexes and span ranges. It writes short ASCII
names in the original encoding, zeroes unused bytes in each slot and clears
the pool's sorted bit on change. This preserves offsets and indexes including
those referenced by compiled XML. No XML, ID, configuration, density,
qualifier or package name needs rewriting. Shared pool offsets and style
participants are kept. Partial overlaps fail validation. Pools are limited
to a million slots, a million spans and 32 Mi UTF-16 units each. A 512 MiB
expansion budget covers all packages together, including repeated strings,
paths, configuration entries and spans. The table also has an eight-million
value limit. Rewriting preserves table size and caps the mapping at 64 MiB.

`--obfuscate-resources` plans changes against the original DEX and manifest.
All configurations of a resource ID share a key decision. Keep rules win
across uses of the same key index or file path. The default rules keep

- direct typed manifest references, public and weak entries, and staged APIs
- packages outside ID `0x7f`, nonzero type offsets, shared library declarations,
  overlay contracts and staged alias metadata
- `attr`, `id`, `mipmap`, `style`, `styleable`, `raw`, `xml`, `font` and `navigation`,
  common launcher, startup, application and Google service keys
- matching DEX `const-string` and jumbo operands, including qualified names
  and paths. The scan considers candidate code units in unsupported methods
  too. A false match conservatively keeps the name.

Repeated `--keep-res` rules accept a key, `type/name`, `package:type/name`
or original ZIP path. Matching is case-sensitive, with `*` and `?` confined
to a segment, `**` for whole segments and a trailing slash for a prefix.
Names constructed from fragments or supplied outside the DEX require rules
from the application owner. Review consumers of `getIdentifier`,
`getResourceEntryName`, paths in native code, remote views and external APIs.

Aliases are deterministic lower-case sequences. Original keys are reserved.
Files move only from `res/`, collision checks include pre-existing ZIP paths,
and suffixes such as `.xml` and `.9.png` remain intact. Slots too short for a
replacement keep the original. File contents, compression choice and shared
literal values are retained. The packer re-reads the edited table before
signing and verifies the signed result. The CLI writes a separate
`res_mapping.txt` with the final APK SHA-256, per-ID decisions and path moves.
Use one directory per output. The mapping is private build metadata and
is outside the signature. Both `inspect` and `verify` report table counts,
STORED status and four-byte alignment. Only `verify` enforces the layout.
Malformed or unsupported chunks fail closed. The pass does not parse or
edit AAB `resources.pb`. See the [AAPT2 checks](tests/resources.rs) and
[Android tool reference](https://developer.android.com/tools/aapt2).

## APK signing schemes

`--sign-scheme v2` preserves the original default. `v2+v3` emits the
`0x7109871a` and `0xf05368c0` pairs in one signing block. Each has its
own length-prefixed signer, signed data, RSA signature and public key.
The signed v2 attributes carry the `0xbeeff00d` stripping-protection
record with value 3. The [v3 signer](https://source.android.com/docs/security/features/apksigning/v3)
includes the minimum and maximum SDK both inside the signed data and
outside it. Chrysalis writes 28 and `0x7fffffff` and an empty v3 attribute
sequence. The CLI supports one RSA-2048 certificate and algorithm `0x0103`
in each emitted pair.

The Rust verifier parses each pair independently. It checks both signatures,
compares the embedded public keys to the certificates, recomputes the chunk
digest, checks both copies of the SDK range and requires matching certificates
across schemes. It accepts an ordered, positive SDK range from an external
signer, including an application minimum below 28. It rejects a missing v2
pair, duplicate scheme IDs, an advertised but absent v3 pair, unexpected
attributes and v3.1. The host verifier also accepts apksigner alignment
padding. When the official signer also provides an APK Verity
`0x0421` record after `0x0103`, the host verifies both signatures and
recomputes both digests. It uses the [apksig Verity digest format](https://android.googlesource.com/platform/tools/apksig/+/master/src/main/java/com/android/apksig/internal/apk/ApkSigningBlockUtils.java)
with 4 KiB zero-padded hash pages, an eight-byte zero salt, the normalized
directory offset and the unsigned source length. Tests use a multi-level
tree and independently corrupt only the secondary signatures. The native
package check admits only the two layouts emitted by Chrysalis.

The official `APKSIG_JAR` test checks both schemes over API 24–36, then
runs a separate verification for every API from 28 through 36. Each must
select v3 and reject a changed ZIP byte, changed v3 signature and stripped
v3 block. The reverse test verifies an independently signed apksigner APK
with a minimum of 24. Rust also tests damage to v2 alone, mixed certificates,
duplicate pairs and mismatched SDK copies.

## Android App Bundles

The [bundle format](https://developer.android.com/guide/app-bundle/app-bundle-format)
has a root `BundleConfig.pb` and a `base/manifest/AndroidManifest.xml`
in [AAPT2 protobuf form](https://android.googlesource.com/platform/frameworks/base/+/master/tools/aapt2/Resources.proto).
The loader requires both markers and rejects a simultaneous APK manifest
or root DEX. A base-module view maps `base/dex/classes*.dex`, the manifest,
`base/lib/` and `base/assets/` into the same compiler used for APKs.
DEX numbers must be contiguous. Reports use original archive paths. Other
modules, resource tables and third-party metadata retain their uncompressed
bytes. The compiler leaves feature-module methods alone.

The wire reader bounds lengths, varints, field counts and XML nesting.
By default the original protobuf manifest stays unchanged. With
`--auto-load-lib` the editor installs the bootstrap in a new base DEX,
retains unknown fields and child nodes, preserves any original application
and records the factory delegate. It emits Android resource IDs and
compiled string values for new attributes. The packer preserves existing
[files.proto](https://github.com/google/bundletool/blob/master/src/main/proto/files.proto)
directory records. It appends `base/native.pb` records using the ABI aliases
from [targeting.proto](https://github.com/google/bundletool/blob/master/src/main/proto/targeting.proto)
and adds missing `base/assets.pb` directories. The host verifies library
paths against ELF headers and directory targeting.

### AAB verification and delivery

- `dex2c`, `dex-vmp` and `hybrid` accept the NDK or two-pass native build.
  AAB inputs reject `method-extract`, APK signing options and
  `--verify-integrity`. After packing, sign the unsigned output with the
  upload identity. Old JAR signature entries are removed during rewriting.
  [bundletool](https://developer.android.com/tools/bundletool) or the store
  generates new APKs. Their signing identity, ZIP layout and entries may
  differ. Verify upload and delivery signatures independently.
- The separate `CHRY-AAB-ASSET05` template occupies 112 bytes in a readable
  ELF LOAD. Its 48-byte header identifies the input and compilation plan.
  The 64-byte slot contains a 32-byte mask and masked AES key shared
  across ABIs. The generated JNI entry becomes ready after registration.
  The GCM associated data uses the delivered `assets/...` name. Selectors
  also accept `base/assets/...`. Targeted paths subject to renaming are
  rejected. No signature or package pin is implied by successful GCM checks.
- `BUNDLE-METADATA/org.chrysalis/contents.v1` stores a SHA-256 checksum
  followed by the asset template header if applicable. It covers the
  version domain, length-prefixed header and sorted full paths with lengths
  and uncompressed data. Directory placeholders, this record and upload
  signature files are excluded. Thus compression and JAR signing can change
  without breaking the check. This unkeyed checksum cannot establish trust
  against an editor who can recompute it.
- `inspect` reports the base module. `verify` checks the ZIP, protobuf
  structures in scope, base DEX, optional bootstrap and ELF files. For
  protected inputs it verifies matching native key records, authenticates
  every indexed asset and checks the contents checksum. The output separates
  `bundle_digest_verified` from `integrity_verified`, which stays false on
  AABs. A plain bundle can pass structural validation without the checksum.
  Use official bundletool validation as a separate full-format check.
- On the delivered universal APK, `verify` checks the new APK signatures.
  A bundle-specific library marker lets the verifier compare all asset key
  records and check file tags even though the metadata directory was removed.
  This cannot substitute for an APK integrity pin. For split delivery the
  host tests check each split with apksigner and install the set together.
  A base split alone may contain no native library.

## Multi-ABI builds

The one-command path accepts `--ndk` and a comma-separated `--abi` list.
Supported targets are `arm64-v8a`, `armeabi-v7a`, `x86` and `x86_64`.
The compiler finishes one program and writes the C11 sources to an isolated
temporary directory. For each target it invokes CMake with the
[NDK toolchain](https://developer.android.com/ndk/guides/cmake.html),
Ninja, `ANDROID_PLATFORM=android-21`, flexible page sizes and a separate
Release build directory. It passes arguments directly to the child process.
A failed stage reports the target and CMake output. The working project
is removed on success or error. An explicit `--emit-c` keeps a separate
copy of the source and coverage report.

Before native generation, a nonempty translation plan checks every
`lib/<abi>/*.so` directory against the requested targets or ELF machine
types. Bundles include base and feature modules. Missing ABIs fail together
in sorted order. The source-only first pass and a plan with no translated
methods are exempt. `--allow-missing-abi` skips just this comparison. It
neither filters delivery nor repairs absent code. Restrict distribution
separately and review `native_warnings` even after opting in.

### Method groups

The default C file count is the maximum of the ceiling of methods / 48,
JNI sites / 128 and instructions / 4096. The result ranges from one to
1,024 and never exceeds the number of selected methods for a nonempty
plan. `--split-units N` overrides the target in this range. The source-only
report and the final report include `native_units`. With external libraries
this describes the current compiler plan, since ELF headers do not record
the number of source files.

Groups are contiguous in method order. The partitioner balances the
remaining instruction count plus eight units of work per method and JNI
site. Each group owns its wrappers and a local JNI switch. Global method,
bytecode and site indices remain stable. `chrysalis_native.c` owns the
single CVM, key storage, per-class native tables and `JNI_OnLoad`. The CVM
checks the site's method bounds before invoking the wrapper's dispatcher.
Extra files use matching C declarations and hidden linker visibility.
Registration walks the class tables once, including classes that span groups.

The generated CMake project names each file explicitly. Reusing an export
directory cannot link stale units. Ninja compiles at most eight files
concurrently by default, bounded by the host's available parallelism.
A positive `CMAKE_BUILD_PARALLEL_LEVEL` overrides the job count. ABI builds
run sequentially. Release builds use C11, `-O2`, warnings as errors,
`-g0` to exclude temporary paths and a content-derived ELF build ID.
Each file can emit its own copies of C inline helpers. To measure the
tradeoff, compare the linked library size and the median build time with
`--split-units 1` on the same method set, toolchain and ABI.

The manual path runs `--emit-c` once and accepts one `--so` per ABI on the
final invocation. Each file must be a little-endian ET_DYN ELF. Class and
machine select the ABI independently of filenames. Every LOAD must have
valid bounds, power-of-two alignment of at least 16 KiB and congruent file
and virtual offsets. An NDK build must also match the requested ABI.
Duplicate targets, existing Chrysalis libraries and mixed NDK/prebuilt
inputs are errors. The packer writes one STORED
`lib/<abi>/libchrysalis_native.so` per target, under `base/` for AABs. It preserves other libraries
byte for byte and reports their ELF alignment issues or uncovered ABIs
in `native_warnings`. ZIP padding cannot change an ELF program header.

The CLI verifies its output, writes a temporary file beside the
requested destination and syncs it. It publishes the archive after any requested
source and coverage export succeeds. A failed native build, verification
or report write leaves an existing destination in place.

### Manual CMake build

Use the same input, filters and protection options for both invocations.
Only the final pass receives the libraries. The intermediate package has
rewritten methods and unchanged assets. It is for inspection only.

```sh
tool=./target/release/chrysalis
"$tool" pack app.apk -o intermediate.apk --profile dex2c --filter com.example.math. \
  --encrypt-strings --verify-integrity --emit-c out/native
for abi in arm64-v8a armeabi-v7a; do
  cmake -S out/native -B "out/$abi" -G Ninja \
    -DCMAKE_TOOLCHAIN_FILE="$ANDROID_NDK_HOME/build/cmake/android.toolchain.cmake" \
    -DANDROID_ABI="$abi" -DANDROID_PLATFORM=android-21 -DCMAKE_BUILD_TYPE=Release
  cmake --build "out/$abi" --parallel 8
done
"$tool" pack app.apk -o protected.apk --profile dex2c --filter com.example.math. \
  --encrypt-strings --verify-integrity --auto-load-lib \
  --so out/arm64-v8a/libchrysalis_native.so \
  --so out/armeabi-v7a/libchrysalis_native.so \
  --sign-key "$SIGN_KEY" --sign-cert "$SIGN_CERT"
"$tool" verify protected.apk --json
```

## Reproducible builds

`--seed` accepts a u64 for the three native profiles. With byte-identical
input, options, signer, locked dependencies, toolchain and target, tests
compare complete exports, resource maps, libraries, signed APKs and unsigned
AABs across fresh processes and temporary directories. A supplied `--so`
is itself an input. External upload signing and Play-generated splits fall
outside this comparison. `method-extract` keeps its independent CHRY key and
nonce policy and rejects `--seed`.

The compiler uses ordered collections and retains one generation order
across units. The ZIP writer fixes timestamps and entry order. A separate
SHA-256 domain combines the seed and the plan, which commits to the original
archive digest and selected assets. Distinct labels produce the asset key,
nonce prefix, APK or bundle asset masks, digest masks and native salt.
Asset key and nonce derivation also commits to the ordered, length-prefixed
paths and SHA-256 of every selected plaintext. Changing one byte or path
changes both. The per-file counter prevents reuse within a build. All
these values use OS randomness when the seed is absent. A 64-bit test
seed is unsuitable for keeping secrets. Omit it for release builds.

The seed never determines a signing key. A seeded APK without explicit
credentials reuses `Chrysalis/seeded-dev.pk8` under `LOCALAPPDATA` on
Windows, or `XDG_DATA_HOME` (default `~/.local/share`) on Unix. The first
process creates a random private RSA key using atomic no-replace publication.
Subsequent processes load that key. A fixed development certificate validity
interval keeps time out of the DER. Losing the file changes the signer.
For repeatability across machines supply the same `--sign-key` and
`--sign-cert`. RSA blinding remains enabled and does not change PKCS#1 v1.5
signature bytes.

## Hybrid selection and registration

The parser validates the field, method and parameter records in each
[DEX annotations directory](https://source.android.com/docs/core/runtime/dex-format#annotations-directory-item).
It checks increasing IDs and type indices, section boundaries and the encoded
values inside arrays and annotations. Nested values have a depth limit of 48.
Only marker descriptors on the method itself affect selection.
Direct and virtual methods
can occur in a different order in class data. Only exact descriptors under
`Lorg/chrysalis/annotations/` count. An unrelated annotation with a matching
simple name has no effect.

1. Respect `@ChrysalisSkip` across all profiles. Apply the global class
   filter and the normal initializer, native and abstract exclusions.
2. In hybrid mode, `@ChrysalisNative` and `@ChrysalisVmp` select the direct
   and CVM backends respectively. If both are present the method is skipped.
3. Otherwise match normalized prefixes against `Lowner/Class;->name(args)ret`.
   The longest matching prefix wins. A tie between backends or no match
   keeps the current implementation. Repeat flags for multiple prefixes.
4. Decode the selected method once. If decoding fails, report the reason
   and leave the method in DEX. The JSON report contains the selected
   backend, the selection source, aggregate backend counts and the number
   of masked literal sites.

The backends share one list of functions, one JNI bridge namespace and
one library per ABI. CVM entry IDs are dense over just the virtualized functions.
Native wrappers keep their global function IDs and call the corresponding
CVM entry or execute their own C body. One `JNI_OnLoad` registers both
kinds of method together with a single `RegisterNatives` call per class.

## Native integer and mask transforms

`--obfuscate-native` is opt-in for `dex2c`, `dex-vmp` and `hybrid`.
The [expression generator](src/profiles/native.rs) accepts typed IR operands.
It draws a 32-byte build key from the OS or derives a reproducible test key
from a domain label and a little-endian `--seed`. Independent domains feed
the arithmetic and method-mask generators. Use an unset seed for releases.

Direct constant loads and literal operands use pairs of `UINT64_C` values,
a volatile key-byte read and unsigned add, subtract or XOR. In CVM the
encoder splits raw constants into two additive 64-bit shares and signed
literal operands into two 16-bit XOR shares. It fixes jump and exception
offsets after choosing lengths. The interpreter reads the two parts in
separate statements and sign-extends literal results with unsigned operations.

Both backends select equivalent expressions for integer add, subtract,
reverse subtract, AND, OR and XOR. For example, a sum can use the sum of
the union and intersection of the input bits. Each operand is evaluated once.
All intermediates are `uint64_t`, the carry and borrow shifts use a count of
one, and the final result narrows to `uint32_t` for single-width operations.
A volatile temporary separates the terms. Floating-point, division, remainder,
shifts, JNI operations and exception handling keep their existing semantics.
The source varies across seeds. An optimizing compiler can still simplify
expressions, so the tests make no claim about a particular decompiler.

The generated JNI wrapper for each CVM method supplies a distinct 32-byte
mask. Fetch combines it with the build key rotated by the method index.
Encrypted literals combine their independent byte masks with the same key
rotated by the bridge site number. These are reversible masks. AES-256-GCM
remains the authenticated format for assets and CHRY archives. Unpinned
libraries, including AAB builds, carry the key locally. A bound APK recovers
it at load time as described below. Keep unbound libraries and generated
sources private. The key and masks do not establish a device-held secret.

## Native string literals

With `--encrypt-strings` each selected `const-string` or `const-string/jumbo`
site receives its own byte mask. The host encodes modified UTF-8, including
NUL and surrogate pairs. Its random stream is separate from the CVM stream.
With an explicit seed the host derives a repeatable literal generator from
the seed and a domain label. Both the mask and XOR result reside in volatile
arrays so that optimizing C compilers must read the encoded bytes.

The C11 helper restores the bytes in a bounded stack buffer. It creates
the Java string with `NewStringUTF`, wipes the temporary bytes through a
volatile pointer, then calls `String.intern`. The method is skipped if
a literal needs more than 16 KiB including its terminator. No plaintext
fallback is emitted. The DEX ID space is preserved. The same text may
remain in the DEX string pool, resources or JNI names, and a Java string
can outlive the native call. Masking provides no secret storage.

## Native package integrity

Each APK integrity library reserves a readable ELF LOAD slot. The ordinary
288-byte layout starts with `CHRY-INTEGRITY04`. With native obfuscation the
320-byte layout starts with `CHRY-INTEGRITY06`. Both contain a SHA-256 fingerprint
of the tool version, input APK digest and serialized selection report, including
the sorted list of asset paths. The plan is formed before ABI assignment.
The host checks each template and rejects an already bound library.
Only the copy inserted into the APK is changed. A shared copy of the 48-byte
header goes into `assets/chrysalis/integrity.v1`.

| Bytes | Value |
| --- | --- |
| 0–47 | Version marker and compilation plan |
| 48–95 | Four 12-byte rows, one per ABI in local ZIP order, padded with zero rows |
| 96–159 | Random digest mask, or wrapped build key and salt in the 320-byte layout |
| 160–223 | Masked certificate SHA-256 followed by masked normalized package SHA-256 |
| 224–287 | 32-byte asset key mask and masked key, or 64 zeros when disabled |
| 288–319 | Build key commitment in the 320-byte layout only |

Each row contains three little-endian u32 offsets into the unsigned ZIP,
locating the library's local CRC, mutable record at byte 48 and central CRC.
The host fills any asset key slots first. It hashes the complete unsigned
ZIP while zeroing bytes 48–223 and both four-byte CRC fields of **every**
Chrysalis library. This includes the masked asset keys in the package digest.
It writes identical rows, masks and masked digests into all copies, patches
each library's CRCs and signs the resulting bytes. Each APK signature
covers the mutable records and CRCs as well.

Before registration, the Android library locates its own APK using the
loaded library path. Direct APK loading and the extracted `lib/<arch>/`
layout are supported. The native verifier reads the ZIP end record and
checks each signing pair, the embedded certificate fingerprint,
the certificate's public key, both RSA signatures on dual builds, the
chunk digest and the normalized ZIP digest. It checks every ABI's complete
record against its own, validates ordered offsets and streams in 1 MiB chunks.
Zeroing operates on intersections so a record can straddle a chunk boundary. It uses platform [X.509 parsing](https://developer.android.com/reference/java/security/cert/CertificateFactory),
[SHA-256](https://developer.android.com/reference/java/security/MessageDigest)
and [SHA256withRSA verification](https://developer.android.com/reference/java/security/Signature)
through JNI. Invalid inputs, unavailable files or provider failures cause
`JNI_ERR` before any registration. There is no fallback to unchecked loading.

`inspect` reports presence only. `verify` independently verifies v2 and optional v3, then
checks each ABI's recorded locations, masked digests and shared record.
It also authenticates every indexed asset before reporting success. The host
can still verify the legacy 188-byte, single-ABI record. New templates require
a new source export. A verified binding applies to the exact standalone base APK as shipped. A client-side check
cannot enforce publisher trust if the verifier itself is replaced.
External app signing, split APKs and post-pack ZIP changes require separate
integration. The native format accepts v2 or v2+v3 emitted by Chrysalis in a block
of at most 1 MiB and an uncommented ZIP end record.

### Digest-bound native keys

For `--obfuscate-native` with APK integrity, all ABIs must come from the
same source export. A build template temporarily carries the build key
`K` at bytes 48–79. The remaining mutable bytes are zero. The host checks
the template commitment and equality across ABIs before replacing the
entire mutable slot. The commitment stays inside the normalized package
digest. Let `H` be the 48-byte plan header, `C` the SHA-256 of the signing
certificate DER, `P` the normalized ZIP SHA-256 and `S` a 32-byte salt,
random by default. All operands have fixed widths. Prefixes below are two bytes.

```text
commitment = SHA-256(06 02 || H || K)
pad        = SHA-256(06 01 || H || C || P || S)
mask       = (K XOR pad) || S
pins       = (C || P) XOR mask
```

The host verifier and the C11 runtime use independently measured `C` and
`P` to reproduce the pad. They recover `K` from the first mask half and
require its commitment to match. JNI publishes the key only after that
check, before registration. The APK bytes never need to contain the
provisional key. The transient C buffers holding it are wiped.
Changing the measured APK or certificate changes the derived key. A
negative fixture changes the same bit in both halves of the masked pin
record for every ABI, preserving both digest comparisons. The host and JVM
still reject it, and Android rejects the library before registration.
As with every local check, an observer who can replace the verifier and
rebuild the library controls the client. Trust the publisher through a
separate expected signing fingerprint.

## Encrypted assets

Selectors operate on UTF-8 file names under `assets/`. Plain values match
prefixes. In globs, `?` matches one Unicode scalar, `*` spans characters
within a path component and `**` as its own component spans directory
levels. The packer rejects traversal and empty selectors. Each pattern must
match a file. A sorted set merges overlaps. The source export lists the
planned paths without encrypting the intermediate APK. Final packing writes
the sorted JSON array to `assets/chrysalis/assets.v1` and stores ciphertext
under the original file names. File names and approximate sizes remain visible.

Rust uses AES-256-GCM with a new 32-byte OS-random key on each unseeded build.
See [reproducible builds](#reproducible-builds) for the test-only deterministic
path. A nonce consists of an eight-byte prefix shared
by the build followed by the file's unique zero-based u32 big-endian ordinal.
The eight header bytes are `43 48 52 41 01 00 00 00`. Each asset contains
that header, the 12-byte nonce, ciphertext and a 16-byte tag. Additional
authenticated data is the header concatenated with the complete UTF-8 ZIP
path including `assets/`. The verifier rejects duplicate nonces, malformed
headers, missing entries, paths out of order and authentication errors.
The JSON index is limited to 16 MiB and decoded in sequence. The first duplicate or unknown
path ends the read before the remaining list can consume more memory.

On direct APK builds asset selection implies integrity verification. No asset key is written
to the C export, build report or sidecar. Each bundled ELF receives the same
mask and XOR-masked key. The generated JNI entry becomes usable only
after a successful `JNI_OnLoad`. It builds a platform `SecretKeySpec` and
clears its temporary C and Java byte arrays. The zero-dependency
[Java reader](runtime/assets_rt/ChrysalisAssets.java) uses the platform
[Cipher API](https://developer.android.com/reference/javax/crypto/Cipher)
and a 128-bit tag. It authenticates the whole file before exposing any bytes.
The source callback overload closes the encrypted stream. Callers of the
stream overload own that stream. Use files small enough for in-memory
processing. An application must route reads through this API. The format
does not intercept ordinary resource reads. Masking a client-side key
does not prevent recovery by an observer who controls the client.

### Offline WebView

[ChrysalisWebViewClient](runtime/assets_rt/ChrysalisWebViewClient.java) serves
only GET requests for HTML, external JavaScript and CSS under the exact HTTPS
authority `appassets.androidplatform.net` and the `/web/` prefix. It accepts
simple unescaped ASCII file names. The client passes the relative path to
`ChrysalisAssets.open` in [shouldInterceptRequest](https://developer.android.com/reference/android/webkit/WebViewClient#shouldInterceptRequest(android.webkit.WebView,%20android.webkit.WebResourceRequest)).
A denied request, missing asset or failed authentication returns a local
empty 404 response. Successful responses carry a content type, `nosniff`,
a same-origin script/style policy and `no-store`. The example never writes
a decrypted file. Use the dedicated WebView settings in the [README](README.md#protect-assets-and-offline-web-pages).
The callback alone cannot control other browser data or every navigation scheme.

## Automatic native loading

`--auto-load-lib` requires a native profile, at least one selected method or
asset, `--so` or `--ndk`, and contiguous DEX numbers. A Rust writer emits a DEX 039
at the next `classesN.dex` slot. The manifest points to
`org.chrysalis.bootstrap.ChrysalisBootstrapFactory`. Its class initializer
calls `System.loadLibrary("chrysalis_native")` before the constructor creates
any delegate. The VM runs `JNI_OnLoad` to register native methods by class.

An explicit application name remains unchanged. A missing name gets
`ChrysalisBootstrapApp`, an Application with only a constructor. When the
input declares an [AppComponentFactory](https://developer.android.com/reference/android/app/AppComponentFactory),
the new factory holds an instance of it and forwards class-loader, application,
activity, service, receiver and provider creation. This supports final classes.
Relative names are resolved against the original manifest package.

Packing rejects reserved class and metadata collisions. Verification checks
the manifest against the original application metadata, regenerates the
expected bootstrap from the delegate metadata, compares the final DEX bytes
and checks for a matching STORED library at its ELF ABI path. This detects
missing or inconsistent pieces even after re-signing. A compatible ELF
header alone cannot establish that a supplied library implements the right
methods. Use identical filters in both passes and exercise startup on device.

### DEX signing certificate check

Final APKs with `--verify-integrity` (also enabled by encrypted assets)
add a non-exported `ChrysalisSignatureProvider` with authority
`<package>.chrysalis.signature` and maximum `android:initOrder`. Its
`onCreate` receives a framework Context. It runs during provider startup
in the application's default process. No application subclass, private API
or native call is needed. Existing factories keep their delegates. A manual
loader gets a provider-only DEX 035. Automatic loading shares the DEX 039
with the factory. The factory may load the library before the provider
runs, so native verification still precedes JNI registration.

The check requests the app's own PackageInfo. API 28+ uses
`GET_SIGNING_CERTIFICATES` and
[`getApkContentsSigners()`](https://developer.android.com/reference/android/content/pm/SigningInfo#getApkContentsSigners())
to pin the current signer. The older path uses `GET_SIGNATURES`. Exactly
one signer must match the SHA-256 of the expected DER certificate.
An empty, ambiguous or mismatched result throws `SecurityException`.
This layer checks the signer only. Native verification covers the package.

`inspect` checks the manifest entry and the complete regenerated DEX. It
reports `dex_signature_check` and `dex_certificate_sha256`. `verify` also
compares that pin to the verified APK certificate. A source-only pass has
no final library binding. AABs have no final APK signer. Neither receives a
DEX pin. Legacy APKs without a provider retain their original verification path.

## DEX and verifier invariants

The [DEX layout](https://source.android.com/docs/core/runtime/dex-format) is
read little-endian, including ID tables, type lists, class definitions,
delta-coded members, code items, try ranges and encoded handlers. A 041
container can have multiple logical headers with absolute offsets.
Inspection walks them all. Rewriting requires one header per ZIP member.
Standard APK multidex is supported. The parser accepts numeric versions
035–041 and requires valid paired UTF-16 surrogates in MUTF-8 strings.

No profile selects constructors, class initializers, existing native or
abstract methods. Native methods have a zero code offset. Extraction preserves
register count, incoming words and outgoing words, clears exception and debug
metadata, and uses the following small return sequences.

| Prototype | Replacement instructions |
| --- | --- |
| void | `return-void` |
| long or double | `const-wide/16 v0, 0`, `return-wide v0` |
| reference or array | `const/4 v0, 0`, `return-object v0` |
| other primitive | `const/4 v0, 0`, `return v0` |

Extraction skips any method without enough registers. The saved byte range
includes the full code header, instructions, internal padding, tries and
handlers. Referenced debug info is a separate DEX item. Standalone archive
entries depend on the original DEX index space.

## Shared Dalvik IR

The decoder consumes [Dalvik code units](https://source.android.com/docs/core/runtime/dalvik-bytecode).
It checks register indices, pool references, invoke argument words,
move-result categories, return categories and instruction boundaries.
Branches resolve to instruction indices. Arithmetic variants use the same
operation and either a register or signed literal operand.

The direct emitter generates C labels for branch targets. Both back ends use
a per-method register array with zeroed numeric storage and a separate JNI
reference slot. Wide values occupy the low slot of a Dalvik pair. Incoming
arguments start at `registers_size - ins_size`. The implementation targets
little-endian, two's-complement Android ABIs with IEEE floating point.
Unsigned arithmetic implements integer wraparound. Signed division handles
the minimum value and zero explicitly. Floating division and remainder handle
zero divisors separately. Double-to-float conversion handles NaN, infinity
and the rounding boundary above the largest finite float.

A JNI site records a statically resolved class, field or method descriptor
and argument registers. Its C helper performs the operation via the JNI
function table. Before calling a typed JNI accessor it checks the receiver or
array type. Object arguments, stores and return values must be compatible
with their declared classes. The VM references the site by number. JNI names use modified
UTF-8 with escaped C literals. Per-class registration tables are installed by
`JNI_OnLoad`.

Payloads use aligned, non-executable code units. The decoder checks the
identifier, size and bounds, keeps signed switch keys in order and resolves
case displacements relative to the switch instruction. It rejects branches
into a payload or a result or exception slot. Direct C uses a switch with
labels and default fallthrough. CVM uses indexed lookup for dense keys and
binary search for sparse keys.

`instance-of` explicitly returns false for null. `new-array` selects a
primitive allocator or `NewObjectArray`. For `fill-array-data` the bridge
checks the length and primitive type against the 1, 2, 4 or 8 byte width.
Only the byte copy runs inside the critical array access interval.

Both forms of `filled-new-array` share the 35c or 3rc argument decoder
with invokes. The decoder checks register bounds, the five-word 35c limit,
range overflow and element width. A one-word primitive array uses a typed
JNI allocator and a single region write. Reference arrays resolve the
component class and check for exceptions after each element write. Only a
successful allocation and fill publishes the reference to the pending
`move-result-object` slot. An empty array needs no temporary values.

Each wrapper containing a monitor instruction owns a stack of successful
[JNI monitor acquisitions](https://docs.oracle.com/en/java/javase/21/docs/specs/jni/functions.html#monitor-operations).
It reserves space before `MonitorEnter` and keeps each handle valid even if
the Dalvik register changes. Reentrant acquisitions get separate entries.
An explicit `MonitorExit` looks up the latest matching handle with
`IsSameObject` and removes it only after a successful exit. The stack cannot
release a monitor acquired by a caller. The first four entries are inline.
Local handlers retain held monitors. On every native return, including
unhandled exceptions and early returns, the wrapper releases remaining
acquisitions in reverse order and restores the first pending throwable.

The parser preserves half-open try ranges and ordered typed and catch-all
handlers. Direct C branches to a handler group on an exceptional exit.
CVM saves the instruction's start offset before decoding operands. Both
back ends use that instruction's covering range for a pending exception
from a JNI operation, explicit throw or integer division or remainder.
For `monitor-exit` the covering range is chosen at the **next** instruction,
as specified by Dalvik. Failed operations preserve the previous destination register.

The bridge saves `ExceptionOccurred` and clears the pending exception
before class lookup and `IsInstanceOf`, following the
[JNI exception rules](https://developer.android.com/ndk/guides/jni-tips#exceptions).
The first match places the original object in the slot consumed by
`move-exception`. If no clause matches, the bridge rethrows that object.
An exception outside a protected range remains pending on native return.

## CVM v2 instruction encoding

Rust draws separate permutations of byte values for the 18 primary operations,
12 conditions, 5 comparisons, 21 unary operations and 33 binary operations.
The encoder embeds the chosen values directly in the program. The generator
emits literal cases for `switch (raw_op)` and the four secondary switches,
shuffling the order of the arms as well. All encoding maps stay on the host.
The generated C contains no `cvm_dispatch` array or inverse lookup step.
The default mask is a cyclic 32-byte XOR stream. Native obfuscation gives
each method its own mask and splits the two integer operand formats.
The generator draws fresh entropy
unless `--seed` is set.
The [reproducibility contract](#reproducible-builds) also covers packaging.

The first byte of an instruction is the permuted opcode. Operands follow in
little-endian order. Unmarked operands are bytes. The encoder patches branch
destinations after layout, then masks the stream by absolute byte position.
The entry table indexes methods by their start offset. The interpreter reads
only immutable data compiled into the generated library. It bounds each read
against the current method, checks variable-length switch extents, register
numbers and the method's JNI site range, and raises `VerifyError` if an
operand is invalid.

| Logical opcode | Operands | Effect |
| --- | --- | --- |
| 0 | empty | nop |
| 1 | dst, src | copy register |
| 2 | dst | copy pending JNI result |
| 3 | dst, u64 or two u64 shares | load raw bits |
| 4, 5 | empty or src | return void or value |
| 6 | u32 | jump to absolute byte offset |
| 7 | condition, x, y, u32 | branch, conditions 6–11 use zero |
| 8 | compare kind, dst, x, y | float, double or signed long compare |
| 9 | unary kind, dst, x | negate, complement or convert |
| 10 | binary kind, dst, x, y | register arithmetic |
| 11 | binary kind, dst, x, i16 or two u16 shares | literal arithmetic |
| 12 | u32 | execute indexed JNI site |
| 13 | dst | consume caught exception |
| 14 | reg, u16 n, i32 first, n × u32 | dense switch targets |
| 15 | reg, u16 n, n × (i32, u32) | sorted sparse keys and targets |
| 16 | reg | acquire a JNI monitor |
| 17 | reg | release a JNI monitor |

The table lists logical operations. Primary and secondary bytes vary by
build. Logical binary kind 32 denotes reverse subtraction. Switch targets
are absolute byte offsets and unmatched keys continue after the table.
There is no externally supplied VM program.

## CHRY v1

All integer fields are little-endian. Bytes 0–3 are `CHRY`, followed by
version 1 and row width 24 as u16 values, a u32 count and a fresh 12-byte
nonce. Each 24-byte row stores four u32 values (one-based DEX number, method
ID, plaintext offset, byte length) then four u16 values (registers, incoming
words, outgoing words and try count).

AES-256-GCM authenticates the entire header and index as associated data.
One ciphertext contains concatenated code items and ends in a 16-byte tag.
The reader authenticates the entire archive before allowing indexed access.
Selection is lazy, authentication is archive-wide.

The Java reader uses platform JCA. The C reader requires an authenticated
provider supplied by the caller. It clears the output buffer on authentication
failure and at close. It checks counts, extents and buffer separation before
calling the provider. It rechecks the authenticated rows, code headers and
unique method IDs before exposing any bodies. The adapter must explicitly approve both API level and
runtime build before a lookup can reach a materialization callback. No ART
adapter ships. The return bodies remain active on a device.

## Host verification

The [CI workflow](.github/workflows/ci.yml) requires C11 compilation,
an Android SDK, the NDK, a JDK and bundletool 1.18.3 pinned by SHA-256.
The [README](README.md#tests) lists the PowerShell equivalent. A default
`cargo test` without the tool paths can skip these external checks.

[Boundary fixtures](tests/input_validation.rs) cover malformed offsets and
lengths, path traversal, incomplete compressed streams, conflicting headers,
signed ZIP ranges, malformed manifests, DEX operands, ELF addresses and output
collisions. Recomputed DEX checksums ensure the tests reach the intended
parser branch.

- `CHRYSALIS_REQUIRE_C11=1` requires each native profile to register and
  execute 25 mock JNI methods. Tests cover caught division, explicit throws,
  recursive acquisition past the inline stack, early returns, cleanup with a
  pending exception, the post-exit PC rule and both array register encodings.
  Two CVM seeds exercise all five randomized switches. MSVC uses
  `/std:c11 /O2 /WX` and Android Release builds use NDK Clang `-O2`.
  Set `CHRYSALIS_TEST_CC` to a GCC-compatible compiler executable to run
  the mock JNI suite with `-Wall -Wextra -Werror` even on an MSVC host. Seeds 7 and
  42 exercise all three native profiles. Tests compare generated masks,
  expression shapes and same-seed reproducibility. The CHRY archive
  tests execute the C11 adapter and Java reader.
- `D8_JAR` and `JAVA_HOME` enable D8 round trips and 17 real Java methods per
  native profile with `-Xcheck:jni`. The normal and both seeded builds compare
  1,105 input pairs at both integer widths with Java including signed extrema,
  wraparound and alternating bits. Tests assert D8 emitted monitor pairs
  with catch handlers, an int array using 35c and a six-reference 3rc array.
  A second thread reacquires the lock after normal, caught and uncaught
  exits. String probes compare distinct masks, scan optimized images and
  check interning of modified UTF-8 with CJK, NUL and a supplementary character.
- The JVM loads the bound host image from an ELF fixture. A multi-chunk APK
  exercises the C dual-signature verifier. Tests reject a different certificate,
  same-key content changes, a damaged v3 signature, a changed ZIP byte and
  truncation before registration. A separate test isolates the key commitment
  with valid signature and digest pins. JVM asset tests exercise an inactive ABI,
  a record spanning a chunk boundary and AAB assets at delivered paths.
  The Java reader compares a 65,809-byte vector and empty file, rejects
  changed bytes and paths, and cannot read after failed APK registration.
- [APK resource tests](tests/resources.rs) synthesize sparse, compact and
  dense entries, both string formats, bags, shared paths, public keys, keep
  rules, collisions and damaged inputs with valid signatures. `AAPT2` and
  `ANDROID_JAR` enable a real link and independent dumps of the before/after
  resource IDs, styled text and both renamed binary XML files.
- `APKSIG_JAR` enables the signature matrix. `CHRYSALIS_TEST_NDK` builds all
  four ABIs. With `BUNDLETOOL_JAR`, `AAPT2` and `ANDROID_JAR` also set,
  [the SDK integration test](tests/bundletool.rs) builds a real base
  module, validates protected output, signs and verifies the upload JAR,
  compares delivered bytes in a universal APK and checks that the API 35
  arm64 device split contains only the matching ABI. The independent
  [synthetic suite](tests/bundles.rs) needs no SDK.

## Sample coverage

The owned, unmodified `out/sample-unsigned.apk` contained 2,167 classes
and 10,054 method definitions. These source-only runs used no filters.

```sh
"$tool" pack out/sample-unsigned.apk -o out/coverage-dex2c.apk \
  --profile dex2c --emit-c out/coverage-dex2c
"$tool" pack out/sample-unsigned.apk -o out/coverage-dex-vmp.apk \
  --profile dex-vmp --seed 5505 --emit-c out/coverage-dex-vmp
```

Both reports selected the same **7,703 definitions (76.62%)** by DEX path,
method ID and signature. The remaining definitions were 1,956 initializers,
364 abstract methods and 31 existing native methods. This measures selection.
The device run below exercised a smaller, explicitly filtered build.

The split-unit suite executes all three native profiles through C11 mock
JNI. The optional D8 and apksig suite round-trips the startup DEX, translates
its actual check for a host-only JVM harness and supplies verified certificates
from the control, a re-signed APK and a re-signed APK with no native libraries.
The last APK supplies the unchanged provider code. The harness stubs Android
framework calls and exercises the API 21/27 and 28/35/36 paths, empty and
multiple signers and changed certificates. Host checks do not exercise ART startup.

## Device verification

[device_smoke.ps1](scripts/device_smoke.ps1) uses PowerShell 7.3+, the SDK
and NDK from [host verification](#host-verification) and a dedicated unlocked
phone. Its host-side checks need administrative access for ART verification,
process maps and tombstone metadata. It refuses to replace installed apps and
removes each test install in a cleanup block. `-Target Self -BuildOnly` needs
only the host. `-Target Both` also needs the owned sample described above.

```powershell
.\scripts\device_smoke.ps1 -Target Self -Profile hybrid -CheckRejection -ObserveSeconds 10
.\scripts\device_smoke.ps1 -Target Both -Profile hybrid -CheckRejection -CheckSampleMetadata -ObserveSeconds 10
.\scripts\device_smoke.ps1 -Target Bundle -Profile hybrid -ObserveSeconds 10
.\scripts\device_smoke.ps1 -Target Bundle -Profile hybrid -SplitApks -ObserveSeconds 10
```

### Version 1.1

`-CheckRejection` compiles the small hybrid fixture in three C files and
writes receipts under `out/device-v11/smoke/`. The test differentiates
registration failure from a signer exception during provider startup.

| Change to the self-test APK | Required evidence on Android 15 |
| --- | --- |
| Same signer, modified asset or damaged key binding | Manual loader observes a refusal before registration. The asset key is unavailable. |
| Different signer, automatic loader | The factory sees `JNI_ERR` from `JNI_OnLoad` before provider startup. |
| Different signer, manual loader, libraries present or removed | `ChrysalisSignatureProvider.onCreate` throws `SecurityException` before the activity can load a library. |

The last two rows require process termination and a matching exception
stack in that installation's UID and time window. A generic launch failure
or a missing library cannot establish a DEX signer rejection. The script
counts these expected terminations separately from successful launches.

An additional Android 15 run used automatic splitting on arm64 with 4 KiB
pages. A larger fixture executed 111 methods across three files (57 direct,
54 CVM). The owned sample selected two entry methods or five methods under
the application package prefix. Each scope produced two files, preserved
the original assets and used the ARM-only distribution override. Each of
the three builds reproduced the signed APK byte for byte with a fixed seed
and test identity. Both copies passed ART verification, cold launch and a
ten-second foreground check. No resource failures or new tombstones appeared.

### Earlier device checks

The following historical results predate the 1.1 changes. The earlier check used Android 15 (API 35) on
arm64-v8a with 4 KiB pages.
NDK 28.2.13676358 built the arm64-v8a and armeabi-v7a libraries. All direct
APKs used native transforms, string masking, resource renaming, APK binding
and v2+v3 signing. The AAB runs used bundletool 1.18.3 to generate the
installable artifacts. The times below are single cold launches from
`am start -W`. Launch times vary with device state.

| Installed build | Direct / CVM | Keys / files renamed | Asset check | Cold launch |
| --- | ---: | ---: | --- | ---: |
| Self-test APK | 9 / 6 | 7 / 2 | Binary, empty, HTML, JS | 461 ms |
| Owned APK, original assets | 1 / 1 | 13 / 4 | Preserved | 302 ms |
| Owned copy with test files | 1 / 1 | 13 / 4 | Binary, empty | 324 ms |
| Owned APK, disposable metadata test | 1 / 1 | 13 / 4 | 619 bytes | 305 ms |
| AAB universal | 9 / 6 | — | Binary, empty, HTML, JS | 359 ms |
| AAB base + arm64 split | 9 / 6 | — | Binary, empty, HTML, JS | 289 ms |

The self-test executed 15 native methods and one skipped method, including
monitors, exceptions and filled arrays. It inflated XML and a drawable,
checked styled text and resolved a literal and a computed name. The
[WebView probe](tests/device/WebAssetsProbe.java) checked the HTML and JS
bytes, MIME types, `no-store` and denied requests. A system WebView then
loaded the encrypted page without Internet permission. Only its external
script could set the title required for the final success indicator.

The owned sample retained its package and AndroidX factory. Its filters selected
`onCreate` for CVM and `onDestroy` for direct C. Launch verification kept the
app at its initial screen without granting permissions or starting scans.
A same-signed instrumentation runner compared an empty file and 65,809 bytes
and rejected a changed byte and a wrong path. Another disposable run checked
the sample's original `assets/dexopt/baseline.profm` byte for byte. Leave
platform profiles untouched for distribution. The input SHA-256 was unchanged.

Four manual-load cases checked registration. The control registered and
executed. Same-key asset modification, a damaged native key binding and a
different signing certificate each failed before registration and denied
access to the asset key. All ten installs passed `cmd package compile -m verify -f`
and retained their PID throughout a ten-second observation. Target logs showed
no crashes, JNI errors, `VerifyError`, `InflateException` or
`Resources$NotFoundException`. Tombstone metadata was unchanged.

The script checked 16 KiB ZIP alignment and `0x4000` ELF LOAD alignment of
the generated libraries. Positive runs matched the active arm64 mapping to
the APK and executable segment offsets, including the ABI split. Mapping
files, UI captures, test identities and JSON receipts stay in the ignored
`out/device-v1/` directory.

## Release artifacts

The [release workflow](.github/workflows/release.yml) runs on `v*` tags.
Its read-only jobs call the [CI workflow](.github/workflows/ci.yml) and
build the locked CLI with a static C runtime for x86-64 Linux (musl) and
Windows (MSVC). Each runner exercises `pack --help` and compares `--version`
to the tag without its leading `v`. A mismatch fails that build.

After the gates and both builds pass, a separate job downloads only the
two binaries, computes and rechecks `SHA256SUMS.txt`, and creates a
[GitHub Release draft](https://cli.github.com/manual/gh_release_create).
Only this job has repository write permission. Review the draft before
publication. Checksums detect transfer errors and rely on a trusted source.

## Limits

Native compilation skips custom or polymorphic calls, unsupported
opcodes and methods exceeding 256 registers or 65,535 code units. Expanded
payloads and catch edges are bounded. Reflection, custom class loaders,
initialization order, JNI reference pressure in long loops, complex super
dispatch and synchronized code need application-specific testing.
ZIP64, styled AXML edits, v3.1, v4, encrypted signing key files, multiple
signers and signing key rotation are unsupported. The AAB compiler handles
base-module code only. It does not provide a complete validator for arbitrary
protobuf resource tables or post-delivery APK sets.

The device executed the arm64 variant only. Android 14 and 16, execution
on the other ABIs and a physical 16 KiB system remain untested. Two original
armeabi-v7a libraries in the owned sample have 4 KiB ELF LOAD alignment.
They require relinking by their maintainer for 16 KiB ELF alignment.
The dual-ARM smoke script uses `--allow-missing-abi` for the owned sample.
That build deliberately leaves the sample's existing x86 and x86_64
libraries unchanged and has no Chrysalis library for those architectures.
Review `native_warnings` and select all target ABIs before release.

The community edition is AGPL-3.0-only. Commercial licensing and support
are available from the copyright holder.
