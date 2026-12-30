# 金茧 · Chrysalis

[English](README.md) · [设计与格式](DESIGN.md) · [发布说明](CHANGELOG.md) · [许可](LICENSE)

**Chrysalis 1.1.0** 将选定的 Android 方法编译为 C11，为每个 ABI 构建原生库，并按需加密资产。
输出为已签名 APK 或待上传签名的 Android App Bundle。仅处理自有或已获授权的应用。
运行时只检查本应用的代码和包体。

## 快速开始

从发布页选取 Linux x64 或 Windows x64 单文件。用 `sha256sum` 或
`Get-FileHash -Algorithm SHA256` 比对 `SHA256SUMS.txt` 中对应的摘要。
Linux 上先执行 `chmod +x chrysalis-linux-x86_64`。也可以用支持 edition 2024 的稳定版 Rust 从源码构建。

```sh
cargo build --release --locked
tool=./target/release/chrysalis
"$tool" --version
"$tool" inspect app.apk --json
```

### 打包独立 APK

将 `ANDROID_NDK_HOME` 指向 NDK 目录，在 Android SDK 中安装 CMake 和 Ninja，或将它们加入 `PATH`。
`SIGN_KEY` 指向未加密的 RSA-2048 PKCS#8 私钥，`SIGN_CERT` 指向匹配的 X.509 证书，
两者均支持 PEM 和 DER。下面是 POSIX shell 示例，请将筛选前缀换成最终 DEX 中的实际名称。

```sh
"$tool" pack app.apk -o protected.apk --profile hybrid \
  --dex2c-filter com.example.math. --vmp-filter 'com.example.math.Calculator->square' \
  --ndk "$ANDROID_NDK_HOME" --abi arm64-v8a,armeabi-v7a \
  --auto-load-lib --encrypt-strings --verify-integrity \
  --sign-key "$SIGN_KEY" --sign-cert "$SIGN_CERT" --sign-scheme v2+v3 > coverage.json
"$tool" verify protected.apk --json
```

1. 查看 `coverage.json` 中的 `by_backend`、`selected_by` 和 `skip_reason`。只有命中规则且受支持的方法会被改写。
2. 将 `certificate_sha256` 与可信证书指纹比对，检查 `integrity_verified`、`dex_signature_check`、`verified_abis` 和 `native_warnings`。
   请覆盖所有计划分发的 ABI。原有第三方库的 ELF 内容保持不变。
3. 在目标设备上冷启动并调用所选方法。`--auto-load-lib` 在 API 28 及以上通过组件工厂加载库，
   委托已有工厂并保留显式声明的 Application。未启用时请在首次调用前自行加载 `chrysalis_native`。

APK 默认签名方案为 `v2`，`v2+v3` 使用同一身份生成两份签名。升级发布时请沿用原签名密钥并将其保存在仓库外。
`--verify-integrity` 在 JNI 注册前校验签名和包体摘要，同时在 DEX 中加入不对外导出的启动 Provider，
通过 PackageManager 核对当前签名证书。指纹不符时抛出 `SecurityException`。
请直接分发产物，二次打包或换签可能导致校验失败。

### ABI 覆盖与并行构建

有方法转为原生实现时，`--ndk` 配合 `--abi` 或重复传入的 `--so` 必须覆盖 APK、AAB
已有原生库的 ABI，包括功能模块。缺库时默认拒绝打包。只有在分发渠道已限制设备架构时，
例如只发给 arm64 设备，才使用 `--allow-missing-abi`。该选项保留原有库及缺库警告，分发范围仍由你控制。

大程序默认按方法自动分块。可用 `--split-units 8` 指定最多八个 C 文件，或用
`--split-units 1` 保留单文件。手动编译请用导出的 CMake 工程，所有分块按 ABI 链接成同一个库。
报告中的 `native_units` 是实际生成的文件数，可用 `CMAKE_BUILD_PARALLEL_LEVEL` 控制并行任务数。
分块能缩短大型项目的编译时间，也可能增大原生库。对包体大小敏感时，可与 `--split-units 1` 对照测量。

### 可复现测试构建

原生 Profile 加 `--seed 42`，固定输入、参数、工具链和签名身份后，可逐字节复现 C 源码、资产密文、
资源映射、最终签名 APK 或未签名 AAB。种子仅用于测试，请将其视为公开信息。
**正式发布请省略种子**，使每次构建重新生成掩码、资产密钥与 nonce。

省略签名参数时，未设置种子的 APK 每次生成新的开发签名。指定种子时复用
[本机开发密钥](DESIGN.md#reproducible-builds)。跨机器复现请显式传入同一套 `--sign-key` 和 `--sign-cert`。

## 方法选择

| `--profile` | 选中方法的处理方式 |
| --- | --- |
| `dex2c` | 编译为直接执行的 C11 函数 |
| `dex-vmp` | 由 CVM v2 解释执行掩码字节码 |
| `hybrid` | 两种后端在每个 ABI 中共用一份库和一个 `JNI_OnLoad` |
| `method-extract` | 仅限 APK，将原方法体存入离线归档 |

`--filter` 限制类名前缀。两个原生后端共用 [Dalvik 解码器](DESIGN.md#shared-dalvik-ir)。
构造器、静态初始化器、既有 native 方法和抽象方法保留原状。
[Gradle 接入示例](examples/gradle-integration) 提供了[可选注解](runtime/annotations)的 R8 保留规则。

```java
import org.chrysalis.annotations.*;

final class Calculator {
    @ChrysalisNative static int add(int a, int b) { return a + b; }
    @ChrysalisVmp static int square(int x) { return x * x; }
    @ChrysalisSkip static int identity(int x) { return x; }
}
```

`@ChrysalisSkip` 优先级最高。混合模式下，后端注解优先于筛选器。
`--dex2c-filter` 和 `--vmp-filter` 可重复，也可用逗号分隔，最长前缀优先。
两个后端命中同样长度的前缀、注解冲突或没有匹配规则时，方法留在 DEX 中。

## 保护 App Bundle

```sh
"$tool" pack app.aab -o protected.aab --profile dex2c --filter com.example.math. \
  --ndk "$ANDROID_NDK_HOME" --abi arm64-v8a,armeabi-v7a,x86,x86_64 \
  --encrypt-strings --auto-load-lib > bundle-coverage.json
"$tool" verify protected.aab --json
java -jar "$BUNDLETOOL_JAR" validate --bundle=protected.aab
jarsigner -keystore "$UPLOAD_KEYSTORE" -signedjar upload.aab protected.aab "$UPLOAD_ALIAS"
jarsigner -verify upload.aab
```

CLI 根据包内条目识别格式，处理 base 模块并保留其他模块。可添加
`--encrypt-assets 'base/assets/web/**'` 选择分发时路径固定的资产。
用 [bundletool](https://developer.android.com/tools/bundletool) 验证结构，再用上传密钥签名。

**AAB 尚无最终 APK 签名身份。** AAB 模式拒绝 APK 签名参数、`--verify-integrity`、
`--obfuscate-resources` 和 `method-extract`。`bundle_digest_verified` 只表示无密钥内容校验和通过。
加密文件仍逐个执行 GCM 认证。请另行验证上传签名并实测最终分包。

## 加密资产与离线网页

将 [ChrysalisAssets.java](runtime/assets_rt/ChrysalisAssets.java) 加入应用，使用 R8 时保留类名和 native 方法名。
为 `pack` 添加 `--encrypt-assets 'models/**'`。普通字符串按前缀匹配，
`*` 和 `?` 在路径段内匹配，独立的 `**` 可跨目录。可重复传入，每条规则都要匹配到文件。

```java
try (InputStream in = ChrysalisAssets.open(getAssets()::open, "models/a.bin")) {
    readModel(in);
}
```

读取器在内存中用 AES-256-GCM 认证整个文件和路径。密文被改动或路径不符时抛出 `IOException`。
普通 `AssetManager.open` 只能读到密文。请仅选择由这个 API 读取且内存足够容纳的文件，
保留 `assets/dexopt/` 等平台文件。APK 启用资产加密时自动开启两层校验。未设置种子时每次生成新密钥。

离线 HTML、CSS 和外部 JS 可使用 [ChrysalisWebViewClient.java](runtime/assets_rt/ChrysalisWebViewClient.java)。
把入口页放在 `assets/web/index.html`，打包时加入 `--encrypt-assets 'web/**'`。
以下示例使用专用 WebView，仅为自有可信脚本启用 JavaScript。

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

示例只响应 `https://appassets.androidplatform.net/web/` 下的 GET 请求。
路径不符或认证失败时返回 `404`。解密内容从内存返回，并设置 `no-store`，示例不写明文文件。
WebView 自身的浏览器数据由系统组件管理。详见 Android [本地内容指南](https://developer.android.com/develop/ui/views/layout/webapps/load-local-content)。

## 其他选项

- `--encrypt-strings` 为编译后的字符串调用点分别加掩码。`--obfuscate-native` 变换整数表达式并分散方法掩码。
  原始 DEX 字符串池仍可能保留明文，请勿在客户端存放长期秘密。
- `--obfuscate-resources` 缩短 APK 资源键与文件名。动态查找可加 `--keep-res 'string/public_*'`。
  请在独立的私有构建目录中保存 APK 和同目录的 `res_mapping.txt`。详见[保留策略](DESIGN.md#apk-resource-tables)。
- `--emit-c out/native` 保存源码和报告。手动构建时，对每个 ABI 编译一次，回到原始输入包，
  保持选择参数一致，重复传入 `--so`。详见[两步构建](DESIGN.md#multi-abi-builds)。
- `method-extract` 输出经过认证的 CHRY 离线归档，生成的 `.key` 文件应单独保管。
  命令行参数可能出现在进程列表中。当前未提供 ART 恢复适配器，提取后的方法只返回零值、null 或 void。

```sh
"$tool" pack app.apk -o archive.apk --profile method-extract
"$tool" verify archive.apk --key-hex "$(cat archive.apk.key)"
```

## 测试

完整主机检查需要 MSVC C11、已配置 `JAVA_HOME` 的 JDK、下列 Android SDK 组件、
CMake 3.22.1 和 [bundletool 1.18.3](https://github.com/google/bundletool/releases/tag/1.18.3)。
Linux 配置见 [CI 工作流](.github/workflows/ci.yml)。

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

[真机验收](DESIGN.md#device-verification) 需要 PowerShell 7.3+ 和专用 Android 测试机。
`-Target Self -BuildOnly` 可以在没有设备时运行。
推送 `v*` 标签会触发[发布工作流](.github/workflows/release.yml)。
工作流核对版本，待 CI 通过后生成包含两份可执行文件和 `SHA256SUMS.txt` 的发布草稿。

## 双重许可与商业授权

社区版采用 [AGPL-3.0-only](LICENSE)。无法遵守 AGPL 条款的组织可联系著作权人，
获取商业或专有授权、企业定制与技术支持。
