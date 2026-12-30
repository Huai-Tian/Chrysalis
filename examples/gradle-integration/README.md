# Package a Gradle release APK

This example adds a Gradle [Exec task](https://docs.gradle.org/current/dsl/org.gradle.api.tasks.Exec.html)
to the Android application module. It assumes one unsigned release APK in
`build/outputs/apk/release/<module>-release-unsigned.apk`. Adjust `inputApk`
and the dependency on `assembleRelease` for a flavored variant. The task
keeps the input unchanged and signs the final APK itself.

1. Copy [chrysalis.gradle](chrysalis.gradle) into the app module and add the
   following line to its build script.

   ```groovy
   // build.gradle
   apply from: "chrysalis.gradle"
   ```

   ```kotlin
   // build.gradle.kts
   apply(from = "chrysalis.gradle")
   ```

2. Include [the method annotations](../../runtime/annotations) in the app
   and mark methods with `@ChrysalisNative` or `@ChrysalisVmp`. The example
   uses annotations for hybrid selection. Add filter arguments in the task
   if you use name-based selection. Keep the annotations and selected methods
   through shrinking. Use the following starting rules if R8 is enabled.

   ```proguard
   -keepattributes RuntimeVisibleAnnotations
   -keep @interface org.chrysalis.annotations.** { *; }
   -keepclassmembers class * {
       @org.chrysalis.annotations.ChrysalisNative <methods>;
       @org.chrysalis.annotations.ChrysalisVmp <methods>;
   }
   -keep class org.chrysalis.assets.ChrysalisAssets** { *; }
   ```

3. For encrypted assets, add [ChrysalisAssets.java](../../runtime/assets_rt/ChrysalisAssets.java)
   to the app, read the selected files with `ChrysalisAssets.open` and set
   `-PchrysalisAssets` to the prefix or glob. Omit the property to leave
   assets unchanged. Never select assets that a framework or library reads
   directly. The task enables the component factory for automatic loading.

4. Point the environment variables at absolute paths. Keep the unencrypted
   PKCS#8 key outside the repository. Use the same signing identity for updates.

   ```sh
   export CHRYSALIS_BIN=/opt/chrysalis/chrysalis
   export ANDROID_NDK_HOME="$ANDROID_HOME/ndk/28.2.13676358"
   export CHRYSALIS_SIGN_KEY=/private/release.pk8
   export CHRYSALIS_SIGN_CERT=/private/release-cert.der
   ./gradlew :app:chrysalisRelease -PchrysalisAssets='protected/**' \
     -PchrysalisAbis=arm64-v8a,armeabi-v7a
   ```

The task writes `protected.apk` and `coverage.json` in
`app/build/outputs/chrysalis/release/`. Inspect `by_backend`, `native_abis`,
`native_units`, `dex_signature_check`, `encrypted_assets` and any `native_warnings`.
Set `-PchrysalisAbis` to cover every native ABI already in the unsigned APK.
The task uses automatic method splitting. Use the APK as produced because later
signing or ZIP edits can invalidate the native binding. This example targets
standalone APKs. It does not implement an App Bundle or split APK pipeline.
