#requires -Version 7.3
# Runs only against the explicitly named test packages. Never replaces an existing install.
[CmdletBinding()]
param(
    [string]$Sdk = $(if ($env:ANDROID_HOME) { $env:ANDROID_HOME } elseif ($env:ANDROID_SDK_ROOT) { $env:ANDROID_SDK_ROOT } else { "$env:LOCALAPPDATA\Android\Sdk" }),
    [string]$Ndk = $env:ANDROID_NDK_HOME,
    [string]$Serial,
    [ValidateSet("Both","Self","Sample","Bundle")] [string]$Target = "Both",
    [string]$Bundletool = $env:BUNDLETOOL_JAR,
    [switch]$SplitApks,
    [ValidateSet("All","Both","dex2c","dex-vmp","hybrid")] [string]$Profile = "hybrid",
    [ValidateRange(3,120)] [int]$ObserveSeconds = 10,
    [switch]$BuildOnly,
    [switch]$CheckSampleMetadata,
    [switch]$CheckRejection
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$Root = Split-Path -Parent $PSScriptRoot
$Work = Join-Path $Root 'out/device-v11/smoke'
$CargoTarget = if ($env:CARGO_TARGET_DIR) { $env:CARGO_TARGET_DIR } else { Join-Path $Root 'target' }
$Tool = Join-Path $CargoTarget 'release/chrysalis.exe'
$Adb = Join-Path $Sdk 'platform-tools/adb.exe'
$Android = Join-Path $Sdk 'platforms/android-34/android.jar'
$Bt = Join-Path $Sdk 'build-tools/36.0.0'
if (!$Ndk) {
    $Ndk = (Get-ChildItem "$Sdk\ndk" -Directory | Sort-Object { [version]$_.Name } -Descending | Select-Object -First 1).FullName
}
$Llvm = Join-Path $Ndk 'toolchains/llvm/prebuilt/windows-x86_64/bin'
$Targets = 'arm64-v8a,armeabi-v7a'
$AssetPass = 'PASS 65809 bytes, empty asset, tamper and wrong path rejected'
$Key = Join-Path $Work "test.pk8"
$Cert = Join-Path $Work "test-cert.der"
$null = New-Item -ItemType Directory -Force -Path $Work
$Results = [Collections.Generic.List[object]]::new()
$ProbeResults = [Collections.Generic.List[object]]::new()
if ($SplitApks -and $Target -ne 'Bundle') { throw 'Use -SplitApks with -Target Bundle' }
if ($CheckRejection -and ($Target -in @('Sample','Bundle') -or $Profile -notin @('All','hybrid'))) {
    throw 'The rejection fixtures require the hybrid self-test'
}

function Invoke-Checked([string]$Exe, [string[]]$Argv) {
    $lines = & $Exe @Argv
    if ($LASTEXITCODE -ne 0) { throw "$Exe failed with exit code $LASTEXITCODE. $($lines -join ' ')" }
    return ($lines -join [Environment]::NewLine).Trim()
}

function Initialize-Identity {
    if ((Test-Path -LiteralPath $Key) -ne (Test-Path -LiteralPath $Cert)) {
        throw "Incomplete test signing pair in $Work"
    }
    if (Test-Path -LiteralPath $Key) { return }
    $rsa = [Security.Cryptography.RSA]::Create(2048)
    try {
        $req = [Security.Cryptography.X509Certificates.CertificateRequest]::new(
            'CN=Chrysalis local smoke test', $rsa,
            [Security.Cryptography.HashAlgorithmName]::SHA256,
            [Security.Cryptography.RSASignaturePadding]::Pkcs1)
        $now = [DateTimeOffset]::UtcNow
        $certificate = $req.CreateSelfSigned($now.AddHours(-1),$now.AddYears(3))
        try {
            [IO.File]::WriteAllBytes($Key,$rsa.ExportPkcs8PrivateKey())
            [IO.File]::WriteAllBytes($Cert,$certificate.RawData)
        } finally { $certificate.Dispose() }
    } finally { $rsa.Dispose() }
}


function Add-TestAssets([string]$Apk, [switch]$WithWeb) {
    # Use the same deterministic non-text data as the host JVM. Never update the source sample.
    $zip = [IO.Compression.ZipFile]::Open($Apk, [IO.Compression.ZipArchiveMode]::Update)
    try {
        foreach ($name in @('payload','empty')) {
            $path = "assets/asset-check/$name.bin"
            if ($zip.GetEntry($path)) { throw "Test asset collision at $path" }
            $entry = $zip.CreateEntry($path)
            $stream = $entry.Open()
            try {
                if ($name -eq 'payload') {
                    $data = [byte[]]::new(65809)
                    for ($i=0; $i -lt $data.Length; ++$i) {
                        $data[$i] = ($i * 31 + ($i -shr 8)) -band 255
                    }
                    $stream.Write($data,0,$data.Length)
                }
            } finally { $stream.Dispose() }
        }
        if ($WithWeb) {
            foreach ($file in 'index.html','app.js') {
                $null = [IO.Compression.ZipFileExtensions]::CreateEntryFromFile($zip,"$Root\tests\device\web\$file","assets/web/$file")
            }
        }
    } finally { $zip.Dispose() }
}

function New-TestApk([string]$Folder, [string]$Manifest, [string[]]$Sources) {
    $classes = Join-Path $Folder "classes"
    $dex = Join-Path $Folder "dex"
    $null = New-Item -ItemType Directory -Path $classes,$dex -Force
    $apk = Join-Path $Folder 'test-unsigned.apk'
    $link = @('link','-I',$Android,'--manifest',$Manifest,'-o',$apk)
    if ($Sources -match 'TestActivity[.]java$') {
        $null = Invoke-Checked "$Bt\aapt2.exe" @('compile','--dir',"$Root\tests\device\res",'-o',"$Folder\compiled.zip")
        $link += @('--java',"$Folder\generated","$Folder\compiled.zip")
        $Sources += "$Folder\generated\org\chrysalis\selftest\R.java"
    }
    $null = Invoke-Checked "$Bt\aapt2.exe" $link
    $java = @('-encoding','UTF-8','--release','11','-cp',$Android,'-d',$classes,
        "$Root\runtime\assets_rt\ChrysalisAssets.java","$Root\tests\common\AssetChecks.java")
    $null = Invoke-Checked 'javac' ($java + $Sources)
    $classFiles = @(Get-ChildItem -LiteralPath $classes -Recurse -Filter '*.class' | Select-Object -ExpandProperty FullName)
    $d8 = @('-cp',"$Bt\lib\d8.jar",'com.android.tools.r8.D8','--release','--min-api','34','--lib',$Android,'--output',$dex)
    $null = Invoke-Checked 'java' ($d8 + $classFiles)
    $null = Invoke-Checked 'jar' @('--update','--file',$apk,'-C',$dex,'classes.dex')
    return $apk
}

function New-SelfTest {
    $folder = Join-Path $Work ("fixture-" + [guid]::NewGuid().ToString('N'))
    $null = New-Item -ItemType Directory -Path $folder
    $template = Join-Path $Root 'tests/device'
    $sources = @(Get-ChildItem "$Root\runtime\annotations" -Filter 'Chrysalis*.java' -File | Select-Object -ExpandProperty FullName)
    $sources += "$template\TestActivity.java","$template\WebAssetsProbe.java","$Root\runtime\assets_rt\ChrysalisWebViewClient.java"
    $manifest = "$template\AndroidManifest.xml"
    if ($CheckRejection) {
        $sources += "$template\IntegrityProbe.java"
        $xml = Get-Content -LiteralPath $manifest -Raw
        $manifest = "$folder\AndroidManifest.xml"
        $activity = '<activity android:name=".IntegrityProbe" android:exported="true"/>'
        [IO.File]::WriteAllText($manifest,$xml.Replace('</application>',"$activity</application>"))
    }
    $apk = New-TestApk $folder $manifest $sources
    $dump = Invoke-Checked "$Bt\dexdump.exe" @('-d',"$folder\dex\classes.dex")
    foreach ($op in @('packed-switch','sparse-switch','new-array','fill-array-data','instance-of','move-exception','throw','monitor-enter','monitor-exit','filled-new-array','filled-new-array/range')) {
        if ($dump -notmatch "\s$op\s") { throw "D8 did not retain $op in self-test" }
    }
    $dump | Set-Content "$folder\instructions.txt"
    Add-TestAssets $apk -WithWeb
    return $apk
}

function New-BundleFixture([string]$SelfApk) {
    if (!$Bundletool -or !(Test-Path -LiteralPath $Bundletool -PathType Leaf)) { throw 'Set BUNDLETOOL_JAR or -Bundletool' }
    $folder = Split-Path -Parent $SelfApk
    $module = "$folder\base.zip"
    $null = Invoke-Checked "$Bt\aapt2.exe" @('link','--proto-format','-I',$Android,'--manifest',"$Root\tests\device\AndroidManifest.xml",'-o',$module,"$folder\compiled.zip")
    $zip = [IO.Compression.ZipFile]::Open($module,'Update')
    try {
        $old = $zip.GetEntry('AndroidManifest.xml')
        $inputManifest = $old.Open()
        $outputManifest = $zip.CreateEntry('manifest/AndroidManifest.xml').Open()
        try { $inputManifest.CopyTo($outputManifest) } finally { $outputManifest.Dispose(); $inputManifest.Dispose() }
        $old.Delete()
        $null = [IO.Compression.ZipFileExtensions]::CreateEntryFromFile($zip,"$folder\dex\classes.dex",'dex/classes.dex')
    } finally { $zip.Dispose() }
    Add-TestAssets $module -WithWeb
    $bundle = "$folder\self.aab"
    $null = Invoke-Checked 'java' @('-jar',$Bundletool,'build-bundle',"--modules=$module","--output=$bundle")
    return $bundle
}

function Export-UniversalApk([string]$Dir, [string]$Bundle, [string]$Destination) {
    Invoke-Checked 'java' @('-jar',$Bundletool,'validate',"--bundle=$Bundle") | Set-Content "$Dir\validate.txt"
    $meta = Invoke-Checked $Tool @('verify',$Bundle,'--json')
    $meta | Set-Content "$Dir\verify-bundle.json"
    $m = $meta | ConvertFrom-Json
    if ($m.format -ne 'aab' -or !$m.bundle_digest_verified -or $m.integrity_verified -or
        $m.certificate_sha256 -or !$m.auto_load_lib -or $m.verified_assets -ne 4 -or
        ($m.verified_abis -join ',') -ne $Targets) { throw "Unexpected AAB verification" }
    # Use a throwaway test keystore and leave the user's normal debug keystore untouched.
    $ks = Join-Path $Dir 'test-only.p12'
    if (!(Test-Path -LiteralPath $ks)) {
        $null = Invoke-Checked 'keytool' @('-genkeypair','-keyalg','RSA','-keysize','2048','-alias','selftest',
            '-dname','CN=Chrysalis Test Only','-storepass','chrysalis','-keypass','chrysalis','-storetype','PKCS12',
            '-keystore',$ks,'-validity','3650','-noprompt')
    }
    $set = "$Dir\universal.apks"
    $null = Invoke-Checked 'java' @('-jar',$Bundletool,'build-apks',"--bundle=$Bundle","--output=$set",
        '--mode=universal','--overwrite',"--ks=$ks",'--ks-key-alias=selftest','--ks-pass=pass:chrysalis','--key-pass=pass:chrysalis')
    $zip = [IO.Compression.ZipFile]::OpenRead($set)
    try { [IO.Compression.ZipFileExtensions]::ExtractToFile($zip.GetEntry('universal.apk'),$Destination,$true) }
    finally { $zip.Dispose() }
}

function New-AssetRunner([string]$Sample) {
    $folder = Join-Path $Work ("runner-" + [guid]::NewGuid().ToString('N'))
    $template = Join-Path $Root 'tests/device'
    $unsigned = New-TestApk $folder "$template\asset-runner\AndroidManifest.xml" @("$template\AssetInstrumentation.java")
    if ($CheckSampleMetadata) {
        # Only the test runner gets a reference copy. The sample input stays byte-for-byte intact.
        $src = [IO.Compression.ZipFile]::OpenRead($Sample)
        try {
            $dst = [IO.Compression.ZipFile]::Open($unsigned,[IO.Compression.ZipArchiveMode]::Update)
            try {
                $stream = $src.GetEntry("assets/dexopt/baseline.profm").Open()
                try {
                    $reference = $dst.CreateEntry("assets/reference.bin").Open()
                    try { $stream.CopyTo($reference) } finally { $reference.Dispose() }
                } finally { $stream.Dispose() }
            } finally { $dst.Dispose() }
        } finally { $src.Dispose() }
    }
    $aligned = Join-Path $folder 'aligned.apk'
    $signed = Join-Path $folder 'runner.apk'
    $null = Invoke-Checked "$Bt\zipalign.exe" @('-P','16','4',$unsigned,$aligned)
    $null = Invoke-Checked 'java' @('-jar',"$Bt\lib\apksigner.jar",'sign','--key',$Key,'--cert',$Cert,'--out',$signed,$aligned)
    return $signed
}

function Test-SampleAssets([string]$Dir, [bool]$Metadata) {
    $testPackage = 'org.chrysalis.assetcheck'
    if (Test-PackagePresent $testPackage) { throw "Refusing to replace $testPackage" }
    $installed = Invoke-Phone @('install','-t',$Runner)
    if ($installed -notmatch 'Success') { throw 'Asset test runner installation failed' }
    try {
        $before = Get-Tombstones
        $out = Get-DeviceText "am instrument -w -r -e metadata $($Metadata.ToString().ToLowerInvariant()) $testPackage/org.chrysalis.test.AssetInstrumentation"
        $out | Set-Content "$Dir\assets.txt"
        $expected = if ($Metadata) { "PASS baseline.profm $MetadataLength bytes, tamper rejected" } else { $AssetPass }
        if (!$out.Contains($expected) -or $out -notmatch 'INSTRUMENTATION_CODE: -1' -or
                $before -cne (Get-Tombstones)) { throw "Asset verification failed. $out" }
        Write-Host "Owned sample asset fixture $expected"
        return $expected
    } finally {
        $removed = Invoke-Phone @('uninstall',$testPackage)
        if ($removed -notmatch 'Success' -or (Test-PackagePresent $testPackage)) { throw "Cleanup failed for $testPackage" }
    }
}

function Test-InverseTable([string]$Dir,[string]$So) {
    $source = Get-Content -Raw -LiteralPath "$Dir\..\src\chrysalis_native.c"
    if ($source.Contains('cvm_dispatch') -or !$source.Contains('switch (raw_op)')) { throw "Unexpected CVM dispatcher" }
    $raw = Join-Path $Dir 'rodata.bin'
    $null = Invoke-Checked "$Llvm\llvm-objcopy.exe" @('--dump-section',".rodata=$raw",$So,"$Dir\analysis.so")
    # A full 256-byte inverse permutation necessarily has 256 distinct bytes.
    $bytes = [IO.File]::ReadAllBytes($raw)
    $counts = [int[]]::new(256)
    $distinct = 0
    for ($i=0; $i -lt $bytes.Length; ++$i) {
        if ($counts[$bytes[$i]]++ -eq 0) { ++$distinct }
        if ($i -ge 256 -and --$counts[$bytes[$i-256]] -eq 0) { --$distinct }
        if ($distinct -eq 256) { throw "Possible permutation table at .rodata offset $($i-255)" }
    }
    Write-Host "CVM v2 checked $($bytes.Length) .rodata bytes, no 256-byte permutation"
}

function New-Variant($Case,[string]$Backend) {
    # Keep the APK and hashes of a previous universal run available for comparison.
    $namePrefix = if ($SplitApks) { 'BundleSplit' } else { $Case.Label }
    $dir = Join-Path $Work "$namePrefix-$Backend"
    $null = New-Item -ItemType Directory -Force -Path "$dir\src"
    $apk = Join-Path $dir "signed.apk"
    $bundle = $Case.Label -eq 'Bundle'
    $baseArgs = @("pack",$Case.Source,"--profile",$Backend,"--filter",$Case.Filter,"--encrypt-strings","--obfuscate-native")
    if (!$bundle) { $baseArgs += @("--sign-scheme","v2+v3","--sign-key",$Key,"--sign-cert",$Cert,"--verify-integrity","--obfuscate-resources") }
    if ($Case.Label -eq 'Self') { $baseArgs += @('--keep-res','string/external_*') }
    if ($Backend -ne "dex2c") { $baseArgs += @('--seed','3303') }
    if ($Backend -eq 'hybrid') {
        $baseArgs += @('--dex2c-filter',$Case.Filter)
        foreach ($method in $Case.VmMethods) {
            $baseArgs += @('--vmp-filter',"$($Case.Filter)->$method")
        }
    }
    $baseArgs += @('--ndk',$Ndk,'--abi',$Targets)
    # The sample also ships x86 libraries. This smoke run targets ARM devices only.
    if ($Case.Label -like 'Sample*') { $baseArgs += '--allow-missing-abi' }
    if ($Case.Assets.Count) { $baseArgs += @('--encrypt-assets',$Case.Pattern) }
    $probeBuild = $CheckRejection -and $Case.Label -eq 'Self' -and $Backend -eq 'hybrid'
    # This small fixture fits one unit by default. Exercise the split loader in both controls.
    if ($probeBuild) { $baseArgs += @('--split-units','3') }
    $output = if ($bundle) { "$dir\protected.aab" } else { $apk }
    $report = Invoke-Checked $Tool ($baseArgs + @('-o',$output,'--auto-load-lib','--emit-c',"$dir\src")) | ConvertFrom-Json
    if ($bundle) { Export-UniversalApk $dir $output $apk }
    if ($probeBuild) {
        if ($report.native_units -ne 3) { throw 'Expected three translation units for the signer probes' }
        $control = Join-Path $Work 'Probe-control'
        $null = New-Item -ItemType Directory -Path $control -Force
        $null = Invoke-Checked $Tool ($baseArgs + @('-o',"$control\signed.apk"))
    }
    $chosen = @($report.methods | Where-Object { !$_.PSObject.Properties['skip_reason'] })
    if ($report.selected -ne $Case.Expected) {
        $report.methods | Where-Object { $_.signature.StartsWith($Case.Filter) } | Format-Table | Out-Host
        throw "Expected $($Case.Expected) native methods, got $($report.selected)"
    }
    if (!$report.obfuscate_native -or $report.verify_integrity -eq $bundle -or !$report.encrypt_strings -or $report.encrypted_strings -lt 1) {
        throw 'The native protection options did not cover any string'
    }
    if ($Backend -eq 'hybrid') {
        if ($report.by_backend.'dex-vmp' -ne $Case.ExpectedVm -or
            $report.by_backend.dex2c -ne ($Case.Expected-$Case.ExpectedVm)) { throw "Unexpected hybrid coverage" }
        if ($Case.Label -in @('Self','Bundle') -and @($chosen | Where-Object { $_.selected_by -eq 'annotation' }).Count -ne 4) {
            throw "Missing annotation selections"
        }
    }

    $verified = Invoke-Checked $Tool @('verify',$apk,'--json')
    $verified | Set-Content "$dir\verify.json"
    $meta = $verified | ConvertFrom-Json
    if (!$bundle) {
        if (!$meta.dex_signature_check -or $meta.dex_certificate_sha256 -ne $meta.certificate_sha256) {
            throw 'Missing or incorrect DEX signer pin'
        }
        if (!$meta.resources.stored -or !$meta.resources.aligned -or $report.resources.renamed_keys -lt 1 -or
            $report.resources.renamed_files -lt 1 -or $meta.resources.short_paths -lt $report.resources.renamed_files) {
            throw 'No validated APK resource renames'
        }
        $mapping = Get-Content -LiteralPath "$dir\res_mapping.txt" -Raw
        $hash = (Get-FileHash -Algorithm SHA256 -LiteralPath $apk).Hash.ToLowerInvariant()
        if (!$mapping.Contains("# APK SHA-256 $hash")) { throw "Wrong resource mapping for $apk" }
        if (!$mapping.Contains(' -> r/')) { throw 'Missing resource file mapping' }
        if ($Case.Label -eq 'Self' -and (!$mapping.Contains('string/lookup_token [dex-literal]') -or
            !$mapping.Contains('string/external_badge [keep-res]') -or !$mapping.Contains('FILE res/layout/result_screen.xml -> r/'))) {
            throw 'Unexpected name lookup, keep rule or layout mapping'
        }
        $pairLists = foreach ($path in @($Case.Source,$apk)) {
            $dump = Invoke-Checked "$Bt\aapt2.exe" @('dump','resources','--no-values',$path)
            $pairs = @($dump -split '\r?\n' | ForEach-Object { if ($_ -match 'resource (0x[0-9a-f]+) (\S+)/') { "$($Matches[1]) $($Matches[2])" } })
            if ($pairs.Count -ne $meta.resources.entries) { throw "Resource count mismatch in $path" }
            $pairs -join ','
        }
        if ($pairLists[0] -cne $pairLists[1]) { throw 'AAPT2 resource IDs or types changed' }
        $pairLists[1] | Set-Content "$dir\resource-ids.txt"
    }
    $expect = $Case.Assets.Count
    if (!$meta.auto_load_lib -or !$meta.aligned -or $meta.integrity_verified -eq $bundle -or $meta.manifest.package -cne $Case.Package -or
        ($meta.verified_abis -join ',') -ne $Targets -or $meta.verified_assets -ne $expect -or
        ($report.native_abis -join ',') -ne $Targets -or $report.encrypted_assets.Count -ne $expect -or
        ($meta.encrypted_assets -join ',') -cne (($Case.Assets | Sort-Object) -join ',')) {
        throw "Wrong bootstrap, alignment, package, encrypted assets or ABI bindings"
    }
    $records = [Collections.Generic.List[object]]::new()
    $common = $null
    $zip = [IO.Compression.ZipFile]::OpenRead($apk)
    try {
        foreach ($abiName in $Targets.Split(',')) {
            $file = "lib/$abiName/libchrysalis_native.so"
            $offset = [long]$meta.native_library_offsets.$file
            if ($offset -le 0 -or $offset % 16384) { throw "Invalid offset for $file" }
            $targetDir = Join-Path $dir $abiName
            $null = New-Item -ItemType Directory -Path $targetDir -Force
            $so = Join-Path $targetDir 'libchrysalis_native.so'
            [IO.Compression.ZipFileExtensions]::ExtractToFile($zip.GetEntry($file),$so,$true)
            $elf = Invoke-Checked "$Llvm\llvm-readelf.exe" @('-lW',$so)
            $elf | Set-Content "$targetDir\elf.txt"
            $loads = @($elf -split '\r?\n' | Where-Object { $_ -match '^\s*LOAD\s' })
            if (!$loads.Count -or @($loads | Where-Object { $_ -notmatch '\s0x4000\s*$' }).Count) { throw "Bad ELF LOAD alignment for $abiName" }
            $execLoad = @($loads | Where-Object { $_ -match '\sR\s*E\s' })[0]
            $fileOffset = [Convert]::ToInt64(($execLoad.Trim() -split '\s+')[1],16)
            if ($Backend -ne 'dex2c') { Test-InverseTable $targetDir $so }
            $bundled = [IO.File]::ReadAllBytes($so)
            $ascii = [Text.Encoding]::ASCII.GetString($bundled)
            $marker = if ($bundle) { 'CHRY-AAB-ASSET05' } else { 'CHRY-INTEGRITY06' }
            $length = if ($bundle) { 112 } else { 320 }
            $pin = $ascii.IndexOf($marker,[StringComparison]::Ordinal)
            if ($pin -lt 0) { throw "Missing $marker template" }
            if ($Case.Label -in @('Self','Bundle') -and $ascii.Contains('Chrysalis_Self_')) { throw "Plaintext string found in NDK build" }
            if (!$bundle -and [Convert]::ToHexString($bundled).Contains($meta.certificate_sha256.ToUpperInvariant())) {
                throw 'Unmasked certificate hash in packaged library'
            }
            $binding = [Convert]::ToHexString($bundled,$pin,$length)
            if ($common -and $common -cne $binding) { throw "Different bindings for $abiName" }
            $common = $binding
            $records.Add([pscustomobject]@{ abi=$abiName; library_offset=$offset; exec_offset=$fileOffset; loads=$loads.Count })
        }
        if ($Case.Assets.Count) {
            foreach ($name in $Case.Assets) {
                $reader = [IO.BinaryReader]::new($zip.GetEntry($name).Open())
                try {
                    $magic = [Text.Encoding]::ASCII.GetString($reader.ReadBytes(4))
                    if ($magic -cne 'CHRA') { throw "Unexpected format of $name" }
                } finally { $reader.Dispose() }
            }
        }
    } finally { $zip.Dispose() }
    $libraryOffset=$records[0].library_offset
    $fileOffset=$records[0].exec_offset

    Invoke-Checked "$Bt\zipalign.exe" @('-c','-P','16','-v','4',$apk) | Set-Content "$dir\zipalign.txt"
    $signature = Invoke-Checked 'java' @('-jar',"$Bt\lib\apksigner.jar",'verify','--verbose','--print-certs','--min-sdk-version','24','--max-sdk-version','36',$apk)
    $signature | Set-Content "$dir\apksigner.txt"
    if (!$signature.Contains('APK Signature Scheme v2): true') -or !$signature.Contains('APK Signature Scheme v3): true') -or
        $signature -notmatch 'certificate SHA-256 digest:\s*([a-fA-F0-9]{64})') { throw "Android apksigner disagrees" }
    $fingerprint = $Matches[1]
    if ($meta.sign_scheme -ne 'v2+v3' -or $meta.certificate_sha256 -ne $fingerprint) { throw 'Wrong signer or scheme' }
    if (!$bundle) {
        $expectedCert = (Get-FileHash -Algorithm SHA256 -LiteralPath $Cert).Hash
        if ($fingerprint -ne $expectedCert) { throw 'Wrong certificate' }
    }
    Write-Host "$($Case.Label) $Backend verified $($report.selected) methods, both ABIs at 0x4000, APK v2+v3 OK"
    return [pscustomobject]@{ Dir=$dir; File=$apk; Profile=$Backend; Count=$report.selected; Mode='auto';
        Resources=$meta.resources; ByBackend=$report.by_backend; Encrypted=$report.encrypted_strings;
        Selected=@($chosen.signature); Cert=$fingerprint; LibraryOffset=$libraryOffset;
        ExecOffset=$fileOffset; LoadSegments=$records[0].loads; Libraries=$records.ToArray() }
}

function New-SplitVariant($Universal) {
    $rootDir = $Universal.Dir
    $dir = Join-Path $rootDir 'splits'
    $null = New-Item -ItemType Directory -Force -Path $dir
    $sdkVersion = if ($BuildOnly) { 35 } else { $Api }
    @{supportedAbis=@('arm64-v8a'); supportedLocales=@('en'); screenDensity=420; sdkVersion=$sdkVersion} |
        ConvertTo-Json | Set-Content -LiteralPath "$dir\device.json"
    $null = Invoke-Checked 'java' @('-jar',$Bundletool,'build-apks',"--bundle=$rootDir\protected.aab",
        "--device-spec=$dir\device.json","--output=$dir\device.apks",'--overwrite',"--ks=$rootDir\test-only.p12",
        '--ks-key-alias=selftest','--ks-pass=pass:chrysalis','--key-pass=pass:chrysalis')
    $set = [IO.Compression.ZipFile]::OpenRead("$dir\device.apks")
    try {
        foreach ($name in @('base-master.apk','base-arm64_v8a.apk')) {
            $apk = Join-Path $dir $name
            [IO.Compression.ZipFileExtensions]::ExtractToFile($set.GetEntry("splits/$name"),$apk,$true)
            Invoke-Checked "$Bt\zipalign.exe" @('-c','-P','16','-v','4',$apk) | Set-Content "$apk.align.txt"
            $sig = Invoke-Checked 'java' @('-jar',"$Bt\lib\apksigner.jar",'verify','--verbose','--print-certs',
                '--min-sdk-version','24','--max-sdk-version','36',$apk)
            $sig | Set-Content "$apk.signature.txt"
            if (!$sig.Contains($Universal.Cert) -or !$sig.Contains('APK Signature Scheme v2): true') -or
                !$sig.Contains('APK Signature Scheme v3): true')) { throw "Unexpected signer for $name" }
        }
    } finally { $set.Dispose() }
    $abiApk = "$dir\base-arm64_v8a.apk"
    $info = Invoke-Checked $Tool @('inspect',$abiApk,'--json') | ConvertFrom-Json
    $lib = 'lib/arm64-v8a/libchrysalis_native.so'
    $offset = [long]$info.native_library_offsets.$lib
    if ($offset -le 0 -or $offset % 16384 -or $info.libraries.Count -ne 1) { throw 'Invalid ABI split' }
    $zip = [IO.Compression.ZipFile]::OpenRead($abiApk)
    try {
        $stream = $zip.GetEntry($lib).Open()
        try { $hash=(Get-FileHash -InputStream $stream -Algorithm SHA256).Hash } finally { $stream.Dispose() }
    } finally { $zip.Dispose() }
    if ($hash -ne (Get-FileHash -LiteralPath "$rootDir\arm64-v8a\libchrysalis_native.so").Hash) {
        throw 'ABI split contains a different library'
    }
    $split = $Universal.PSObject.Copy()
    $split.Mode = 'split'
    $split.Dir = $dir
    $split.File = "$dir\base-master.apk"
    $split | Add-Member -NotePropertyName SplitFile -NotePropertyValue $abiApk
    $split.LibraryOffset = $offset
    $record = $Universal.Libraries[0].PSObject.Copy()
    $record.library_offset = $offset
    $split.Libraries = @($record)
    return $split
}

function New-RejectionProbes($Hybrid) {
    $null = Invoke-Checked 'cargo' @('run','--quiet','--locked','--release','--manifest-path',"$Root\Cargo.toml",'--example','device_integrity')
    foreach ($mode in @('control','modified','binding','auto-resigned','resigned','stripped')) {
        $dir = Join-Path $Work "Probe-$mode"
        $apk = Join-Path $dir 'signed.apk'
        $changedSigner = $mode -in @('auto-resigned','resigned','stripped')
        if ($mode -eq 'stripped') {
            # inspect deliberately rejects a bootstrap with no backing library.
            $zip = [IO.Compression.ZipFile]::OpenRead($apk)
            try {
                if ($zip.Entries.FullName -match '\.so$') { throw 'Stripped fixture retains a native library' }
            } finally { $zip.Dispose() }
        } else {
            $check = if ($mode -eq 'control') { 'verify' } else { 'inspect' }
            $json = Invoke-Checked $Tool @($check,$apk,'--json')
            $json | Set-Content "$dir\$check.json"
            $meta = $json | ConvertFrom-Json
            if ($meta.auto_load_lib -ne ($mode -eq 'auto-resigned') -or !$meta.has_integrity -or
                !$meta.dex_signature_check -or $meta.dex_certificate_sha256 -ne $Hybrid.Cert -or
                $meta.manifest.package -cne 'org.chrysalis.selftest') {
                throw "Unexpected bootstrap or DEX signer pin for $mode"
            }
        }
        Invoke-Checked "$Bt\zipalign.exe" @('-c','-P','16','-v','4',$apk) | Set-Content "$dir\zipalign.txt"
        $sig = Invoke-Checked 'java' @('-jar',"$Bt\lib\apksigner.jar",'verify','--verbose','--print-certs','--min-sdk-version','24','--max-sdk-version','36',$apk)
        $sig | Set-Content "$dir\apksigner.txt"
        if (!$sig.Contains('APK Signature Scheme v2): true') -or !$sig.Contains('APK Signature Scheme v3): true') -or $sig -notmatch 'certificate SHA-256 digest:\s*([a-fA-F0-9]{64})') {
            throw "Invalid APK v2+v3 for probe $mode"
        }
        $fingerprint = $Matches[1]
        if (($fingerprint -eq $Hybrid.Cert) -eq $changedSigner) { throw "Wrong certificate for probe $mode" }
        $probe = $Hybrid.PSObject.Copy()
        $probe.Mode=$mode
        $probe.Dir=$dir
        $probe.File=$apk
        $probe.Cert=$fingerprint
        if ($mode -eq 'stripped') {
            $probe.LibraryOffset=$null
            $probe.Libraries=@()
            $probe
            continue
        }
        $probe.LibraryOffset=[long]$meta.native_library_offsets.'lib/arm64-v8a/libchrysalis_native.so'
        $probe.Libraries = @($Hybrid.Libraries | ForEach-Object {
            $record = $_.PSObject.Copy()
            $file = "lib/$($record.abi)/libchrysalis_native.so"
            $record.library_offset = [long]$meta.native_library_offsets.$file
            $record
        })
        $probe
    }
}

function Invoke-Phone([string[]]$Argv) {
    return Invoke-Checked $Adb (@('-s',$Serial) + $Argv)
}
function Get-DeviceText([string]$Line) {
    return Invoke-Phone @('shell',$Line)
}
function Get-Tombstones {
    # Compare metadata only. Do not fetch the contents of other processes' dumps.
    return Get-DeviceText 'su -c ''cd /data/tombstones && for f in tombstone_*; do if [ -f "$f" ]; then stat -c "%n %s %y" "$f"; fi; done'''
}
function Test-PackagePresent([string]$PackageName) {
    $matchesPackage = Get-DeviceText "pm list packages $PackageName"
    return ($matchesPackage -split '\r?\n') -contains "package:$PackageName"
}
function Get-AppPid([string]$PackageName) {
    $value = Get-DeviceText "pidof $PackageName || true"
    if ($value -notmatch '^\d+$') { return $null }
    return $value
}

function Get-TestFocus([string]$PackageName) {
    return Get-DeviceText "dumpsys window | grep -F mCurrentFocus | grep -F '$PackageName/' || true"
}

# A changed signer stops startup before the Activity can catch a failed load.
# Require the exact failure site for this UID, including when am reports "ok".
function Test-SignerRejection($Case,$Variant,$Before,$Art) {
    $package = $Case.Package
    $dir = $Variant.Dir
    $native = $Variant.Mode -eq 'auto-resigned'
    $installed = Get-DeviceText "pm list packages -U $package"
    if ($installed -notmatch "(?m)^package:$([regex]::Escape($package))\s+uid:(\d+)\s*$") {
        throw "Missing UID for $package"
    }
    $appUid = $Matches[1]
    $start = Get-DeviceText 'date +%s.%3N'
    $activity = if ($native) { $Case.Activity } else { '.IntegrityProbe' }
    Get-DeviceText "am start -W -n $package/$activity" | Set-Content "$dir\launch.txt"
    Start-Sleep -Seconds $ObserveSeconds
    $logs = Get-DeviceText "logcat -d -b main -b system -b crash --uid=$appUid -v threadtime -T $start"
    $logs | Set-Content "$dir\logcat.txt"
    if ((Get-AppPid $package) -or $Before -cne (Get-Tombstones) -or
        !$logs.Contains("Process: $package, PID:") -or !$logs.Contains('FATAL EXCEPTION: main') -or
        $logs -match 'Fatal signal|JNI DETECTED ERROR|Abort message|VerifyError|Resources\$NotFoundException|InflateException|CHRYSALIS_(SELFTEST|PROBE|ASSETS)|signer and package verified') {
        throw "Unexpected startup result for $($Variant.Mode), see $dir\logcat.txt"
    }
    if ($native) {
        if (!$logs.Contains('APK integrity rejected before registration') -or
            !$logs.Contains('JNI_ERR returned from JNI_OnLoad') -or
            !$logs.Contains('ChrysalisBootstrapFactory.<clinit>')) {
            throw 'Expected JNI registration refusal in the automatic loader'
        }
        $site = 'JNI_OnLoad'
    } else {
        if (!$logs.Contains('Caused by: java.lang.SecurityException') -or
            !$logs.Contains('org.chrysalis.bootstrap.ChrysalisSignatureProvider.onCreate(') -or
            $logs -match 'UnsatisfiedLinkError|APK integrity rejected before registration') {
            throw 'Expected a DEX signer refusal before any native load'
        }
        $site = 'ChrysalisSignatureProvider.onCreate'
    }
    $row = [ordered]@{
        package=$package; mode=$Variant.Mode; art=$Art; certificate=$Variant.Cert
        apk_sha256=(Get-FileHash -LiteralPath $Variant.File -Algorithm SHA256).Hash
        result='PASS signer rejected before Activity'; rejected_by=$site; expected_termination=$true
        observed_seconds=$ObserveSeconds; tombstones_changed=$false
    }
    $ProbeResults.Add($row)
    $row | ConvertTo-Json | Set-Content "$dir\device.json"
    Write-Host "$package $($Variant.Mode) ART $Art, signer rejected by $site"
}

function Test-Variant($Case,$Variant) {
    $package = $Case.Package
    $dir = $Variant.Dir
    $isProbe = $Variant.Mode -in @('control','modified','binding')
    $rejected = $Variant.Mode -in @('modified','binding')
    $paths = @((Get-DeviceText "pm path $package") -split '\r?\n' -replace '^package:','')
    $nativeApk = @($paths | Where-Object { $_.EndsWith('/base.apk') -ne $SplitApks.IsPresent })
    if ($nativeApk.Count -ne 1) { throw "Failed to locate installed native APK for $package" }
    $before = Get-Tombstones
    $start = Get-DeviceText 'date +%s'
    $art = Get-DeviceText "su -c 'cmd package compile -m verify -f $package'"
    $art | Set-Content "$dir\art.txt"
    if ($art -notmatch 'Success|PERFORMED' -or $art -match 'fail|error') { throw "ART compile: $art" }
    $null = Get-DeviceText "am force-stop $package"
    if (Get-AppPid $package) { throw "Old process still running for $package" }
    if ($Variant.Mode -in @('auto-resigned','resigned','stripped')) {
        Test-SignerRejection $Case $Variant $before $art
        return
    }
    $launch = if ($isProbe) {
        Get-DeviceText "am start -W -n $package/.IntegrityProbe --ez reject $($rejected.ToString().ToLowerInvariant())"
    } else {
        Get-DeviceText "am start -W -n $package/$($Case.Activity)"
    }
    $launch | Set-Content "$dir\launch.txt"
    if ($launch -notmatch 'Status:\s*ok' -or $launch -notmatch 'LaunchState:\s*COLD' -or
        $launch -match 'Error:|Exception:') { throw "Activity did not cold-start: $launch" }
    $processId = Get-AppPid $package
    Start-Sleep -Seconds $ObserveSeconds
    $after = Get-Tombstones
    $current = Get-AppPid $package
    $logs = if ($processId) {
        Get-DeviceText "logcat -d -b main -b system -b crash --pid=$processId -v threadtime -T $start.000"
    } else {
        Get-DeviceText "logcat -d -b crash -T $start.000 | grep -F '$package' || true"
    }
    $logs | Set-Content "$dir\logcat.txt"
    $errors = @($logs -split '\r?\n' | Where-Object { $_ -match 'FATAL EXCEPTION|Fatal signal|Resources\$NotFoundException|InflateException|VerifyError|UnsatisfiedLinkError|JNI DETECTED ERROR|Abort message|CHRYSALIS_(SELFTEST|PROBE)\s*:\s*FAIL' })
    if ($errors.Count) { throw "Device error for $package. $($errors -join ' ')" }
    $nativePass = $logs -match 'Chrysalis\s*:\s*APK v2\+v3 signer and package verified'
    $nativeRejected = $logs -match 'Chrysalis\s*:\s*APK integrity rejected before registration'
    if ($nativePass -ne (!$rejected -and $Case.Label -ne 'Bundle') -or $nativeRejected -ne $rejected) {
        throw "Unexpected native integrity result for $($Variant.Mode), see $dir\logcat.txt"
    }
    if ($before -cne $after) { throw "Tombstone metadata changed during the observation window" }
    if (!$processId -or $current -ne $processId) { throw "$package stopped or restarted, see $dir\logcat.txt" }
    $maps = Get-DeviceText "su -c 'cat /proc/$processId/maps' | grep -E 'libchrysalis_native[.]so|/(base|split_[^/]+)[.]apk' || true"
    $targetOffset = $Variant.LibraryOffset + $Variant.ExecOffset - ($Variant.ExecOffset % $PageSize)
    $mapped = @($maps -split '\r?\n' | Where-Object {
        if ($_ -match '^\S+\s+r-x\S\s+([0-9a-fA-F]+)\s+') {
            $off = [Convert]::ToInt64($Matches[1],16)
            $_.EndsWith("/libchrysalis_native.so") -or ($_.EndsWith($nativeApk[0]) -and $off -eq $targetOffset)
        }
    })
    $maps | Set-Content "$dir\maps.txt"
    if (!$rejected -and !$mapped.Count) { throw "Missing library mapping at offset $targetOffset. See $dir\maps.txt" }
    $selfTest = if ($isProbe) {
        $expected = if ($rejected) { 'PASS rejected before registration' } else { 'PASS registered and executed' }
        if ($logs -notmatch "CHRYSALIS_PROBE\s*:\s*$expected") { throw "Missing $expected" }
        $expected
    } elseif ($Case.Label -in @('Self','Bundle')) {
        if ($logs -notmatch 'CHRYSALIS_SELFTEST\s*:\s*PASS 15 native methods and 1 skipped method') { throw "Missing self-test PASS" }
        if (!$logs.Contains('PASS XML layout, drawable, styled text and name lookups')) { throw "Missing resource self-test PASS" }
        if (!$logs.Contains('PASS WebView HTML, JS, no-store and rejected requests')) { throw 'Missing WebView asset check' }
        if (!$logs.Contains('PASS offline WebView executed encrypted app.js')) { throw 'Offline WebView failed to run app.js' }
        "PASS 15 native methods and 1 skipped method"
    } else { "cold launch" }
    if ((Get-AppPid $package) -ne $processId) { throw "Process died while reading maps" }
    $uiHash = $null
    if (!$isProbe) {
        # An installer overlay may briefly own focus. Never dismiss it or
        # capture the screen of another app, even if our process is alive.
        $wait = [Diagnostics.Stopwatch]::StartNew()
        while (!(Get-TestFocus $package)) {
            if ($wait.Elapsed.TotalSeconds -ge 5 -or (Get-AppPid $package) -ne $processId) {
                throw "Test app is not in the foreground. No screenshot taken for $package"
            }
            Start-Sleep -Milliseconds 250
        }
        if ((Get-AppPid $package) -ne $processId) { throw "Process changed while waiting for $package" }
        # Stream the image without the pre-7.4 PowerShell text pipeline.
        $capture = [Diagnostics.ProcessStartInfo]::new($Adb)
        $capture.UseShellExecute = $false
        $capture.CreateNoWindow = $true
        $capture.RedirectStandardOutput = $true
        foreach ($arg in @('-s',$Serial,'exec-out','screencap','-p')) { $capture.ArgumentList.Add($arg) }
        $proc = [Diagnostics.Process]::Start($capture)
        $png = [IO.MemoryStream]::new()
        try {
            $proc.StandardOutput.BaseStream.CopyTo($png)
            $proc.WaitForExit()
            if ($proc.ExitCode -ne 0 -or $png.Length -lt 1024) { throw "Failed screen capture" }
            if (!(Get-TestFocus $package) -or (Get-AppPid $package) -ne $processId) {
                throw "Lost test window during screen capture for $package"
            }
            [IO.File]::WriteAllBytes("$dir\ui.png",$png.ToArray())
        } finally { $png.Dispose(); $proc.Dispose() }
        $uiHash = (Get-FileHash -LiteralPath "$dir\ui.png").Hash
    }
    $assetResult = 'no test assets'
    if ($Case.Label -in @('Self','Bundle')) {
        $assetResult = if ($rejected) { 'PASS unavailable after rejection' } else { $AssetPass }
        if (!$logs.Contains($assetResult)) { throw "Missing asset check $assetResult" }
    } elseif ($Case.Assets.Count) {
        # Run a separate instrumented test only after finishing the cold-start observation.
        $assetResult = Test-SampleAssets $dir ($Case.Label -eq 'SampleMetadata')
    }
    $duration = [regex]::Match($launch,'TotalTime:\s*(\d+)').Groups[1].Value
    $row = [ordered]@{
        timestamp=[DateTimeOffset]::UtcNow.ToString('o'); target=$Case.Label; package=$package; profile=$Variant.Profile;
        android=$Version; api=$Api; abi=$Abi; page_size=$PageSize; pid=$processId;
        selected=$Variant.Count; methods=$Variant.Selected; certificate=$Variant.Cert;
        by_backend=$Variant.ByBackend; encrypted_strings=$Variant.Encrypted; native_integrity=$nativePass; mode=$Variant.Mode;
        source_sha256=(Get-FileHash -LiteralPath $Case.Source -Algorithm SHA256).Hash;
        apk_sha256=(Get-FileHash -LiteralPath $Variant.File -Algorithm SHA256).Hash;
        web_assets=$logs.Contains('PASS WebView HTML, JS, no-store and rejected requests')
        web_rendered=$logs.Contains('PASS offline WebView executed encrypted app.js')
        libraries=$Variant.Libraries; assets=$assetResult; resources=$Variant.Resources; ui_png=$uiHash;
        elf_load_segments=$Variant.LoadSegments; alignment=16384; zipalign=$true; apk_v2=$true; apk_v3=$true;
        art=$art; launch_state='COLD'; total_ms=[int]$duration;
        library_offset=$Variant.LibraryOffset; executable_offset=$targetOffset;
        mapping=$(if ($mapped.Count) { $mapped[0] }); log_errors=$errors.Count; tombstones_changed=$false;
        observed_seconds=$ObserveSeconds; result=$selfTest
    }
    if ($SplitApks) { $row.split_sha256 = (Get-FileHash -LiteralPath $Variant.SplitFile).Hash }
    if ($isProbe) { $ProbeResults.Add($row) } else { $Results.Add($row) }
    $row | ConvertTo-Json -Depth 4 | Set-Content "$dir\device.json"
    Write-Host "$package $($Variant.Profile) $($Variant.Mode) ART $art, PID $processId, $selfTest, errors=0, no new tombstones"
}

function Invoke-DeviceCase($Case,$Variants) {
    $pkg = $Case.Package
    if (Test-PackagePresent $pkg) { throw "Refusing to replace an existing installation of $pkg" }
    $installed = $false
    try {
        foreach ($variant in $Variants) {
            $response = if ($SplitApks) { Invoke-Phone @('install-multiple','-r',$variant.File,$variant.SplitFile) }
                else { Invoke-Phone @('install','-r',$variant.File) }
            if ($response -notmatch 'Success') { throw "Install: $response" }
            $installed = $true
            $response | Set-Content "$($variant.Dir)\install.txt"
            Test-Variant $Case $variant
        }
    } finally {
        if ($installed) {
            $removed = Invoke-Phone @('uninstall',$pkg)
            if ($removed -notmatch 'Success' -or (Test-PackagePresent $pkg)) { throw "Cleanup failed for $pkg" }
            Write-Host "Removed temporary installation of $pkg"
        }
    }
}

if (!$BuildOnly) {
    $devices = (Invoke-Checked $Adb @('devices')) -split '\r?\n'
    $attached = @(foreach ($line in $devices) { if ($line -match '^(\S+)\s+device$') { $Matches[1] } })
    if (!$Serial -and $attached.Count -eq 1) { $Serial=$attached[0] }
    if (!$Serial -or $Serial -notin $attached) { throw 'Specify one connected test device using -Serial' }
    $Api=[int](Get-DeviceText 'getprop ro.build.version.sdk')
    $Version=Get-DeviceText 'getprop ro.build.version.release'
    $Abi=Get-DeviceText 'getprop ro.product.cpu.abi'
    $PageSize=[int](Get-DeviceText 'getconf PAGE_SIZE')
    if ($Abi -ne 'arm64-v8a' -or $Api -lt 34 -or $Api -gt 36) { throw 'Expected Android 14-16 arm64-v8a' }
    if ((Get-DeviceText "su -c 'id -u'") -ne '0') { throw "Test device root access required" }
    Write-Host "Android $Version, API $Api, $Abi, $PageSize byte pages"
}

if (!(Test-Path -LiteralPath $Tool)) { throw 'Run cargo build --release --locked first' }
if ($Target -ne 'Bundle') { Initialize-Identity }
$cases = @()
$testAssets = @('assets/asset-check/payload.bin','assets/asset-check/empty.bin')
if ($Target -in @('Both','Self','Bundle')) {
    $self = New-SelfTest
    $label = 'Self'
    if ($Target -eq 'Bundle') { $self=New-BundleFixture $self; $label='Bundle' }
    $cases += [pscustomobject]@{ Label=$label; Assets=($testAssets + @('assets/web/index.html','assets/web/app.js')); Pattern='assets/**'; Package='org.chrysalis.selftest'; Activity='.TestActivity'; Source=$self
        Filter='Lorg/chrysalis/selftest/Cases;'; Expected=15; ExpectedVm=6; VmMethods=@('sparse','typedThrow','nested','filledRange') }
}
if ($Target -in @('Both','Sample')) {
    $original = Join-Path $Root 'out/sample-unsigned.apk'
    $originalHash = (Get-FileHash -LiteralPath $original -Algorithm SHA256).Hash
    $sample = [pscustomobject]@{ Label='Sample'; Assets=@(); Pattern=''; Package='io.github.huai_tian.thereyouare'; Activity='.MainActivity'
        Source=$original; Filter='Lio/github/huai_tian/thereyouare/MainActivity;'
        Expected=2; ExpectedVm=1; VmMethods=@('onCreate') }
    $cases += $sample
    # The owned input ships only Android's baseline profiles. Leave both intact.
    $copy = $sample.PSObject.Copy()
    $copy.Label = 'SampleAssets'
    $copy.Assets = $testAssets
    $copy.Pattern = 'assets/asset-check/*.bin'
    $copy.Source = Join-Path $Work 'owned-with-test-assets.apk'
    Copy-Item -LiteralPath $original -Destination $copy.Source -Force
    Add-TestAssets $copy.Source
    $cases += $copy
    if ($CheckSampleMetadata) {
        # A disposable test only. Production builds must leave platform-managed profiles alone.
        $metadata = $sample.PSObject.Copy()
        $metadata.Label = 'SampleMetadata'
        $metadata.Pattern = 'assets/dexopt/baseline.profm'
        $metadata.Assets = @($metadata.Pattern)
        $inputArchive = [IO.Compression.ZipFile]::OpenRead($original)
        try { $MetadataLength = $inputArchive.GetEntry($metadata.Pattern).Length }
        finally { $inputArchive.Dispose() }
        $cases += $metadata
    }
    $Runner = New-AssetRunner $original
}
$backends = if ($Profile -eq 'Both') { @('dex2c','dex-vmp') } elseif ($Profile -eq 'All') {
    @('dex2c','dex-vmp','hybrid')
} else { @($Profile) }
foreach ($case in $cases) {
    $variants = @(foreach ($backend in $backends) { New-Variant $case $backend })
    if ($SplitApks) { $variants = @(foreach ($v in $variants) { New-SplitVariant $v }) }
    if (!$BuildOnly) { Invoke-DeviceCase $case $variants }
    if ($CheckRejection -and $case.Label -eq 'Self') {
        $probes = @(New-RejectionProbes ($variants | Where-Object { $_.Profile -eq 'hybrid' }))
        if (!$BuildOnly) {
            foreach ($probe in $probes) { Invoke-DeviceCase $case @($probe) }
            ConvertTo-Json -InputObject $ProbeResults -Depth 5 | Set-Content -LiteralPath "$Work\probes.json"
        }
    }
}
if ($Target -in @('Both','Sample') -and (Get-FileHash -LiteralPath $original -Algorithm SHA256).Hash -cne $originalHash) {
    throw 'Unexpected sample input change'
}
if (!$BuildOnly) {
    $resultFile = if ($SplitApks) { 'split-results.json' } elseif ($Target -eq 'Bundle') { 'bundle-results.json' } else { 'results.json' }
    ConvertTo-Json -InputObject $Results -Depth 5 | Set-Content -LiteralPath "$Work\$resultFile"
}
