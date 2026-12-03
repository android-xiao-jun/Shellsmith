# 本地诊断与排障命令

本文档提供本地排障时常用的命令，用于快速判断问题位于 Java 环境、APK 签名、APK 对齐、壳资源构建还是设备运行时。

## Java / JDK 检查

签名、Alias 识别和加固流程需要完整 JDK 8+，不是只包含 `java` 的 JRE。

```bash
java -version
keytool -help
```

期望结果：

- `java -version` 显示 8 或更高版本
- `keytool -help` 可以正常输出帮助

如果加固或签名页提示缺少 `keytool`，通常说明当前 PATH 指向的是不完整运行时，或系统里安装了多个 Java 版本。

## 中文证书 Alias 与 Java 编码

核心与 GUI 共用 `keytool_command()`，显式指定 Java 默认字符集、标准输出和标准错误流为 UTF-8，并严格解码 Alias；无效 UTF-8 会失败，不猜测系统代码页或替换损坏字符。PKCS12 可能把 Alias 规范成小写，识别时应使用 keystore 实际返回值并忽略大小写比较。

已有乱码 Alias 须从原 keystore 重新识别或导入，不重建密钥、不改写原证书。真实 JDK、GBK 模拟、JKS/PKCS12 和 APK 签名指纹回归命令见[证书管理回归](../process/test-checklist.md#证书管理)。macOS 的编码模拟不代表 Windows 原生验证通过。

## APK 签名检查

输入 APK 必须已经签名。可使用仓库内置的 `apksigner.jar` 检查：

```bash
java -jar tools/apksigner.jar verify --print-certs app.apk
```

只看是否已签名时：

```bash
java -jar tools/apksigner.jar verify app.apk
```

退出码为 `0` 表示签名验证通过。V2/V3/V4 签名不一定会在 `META-INF/` 下留下证书文件，因此不要只依赖 `unzip -l app.apk | grep META-INF` 判断是否已签名。

加固绑定的是 `--print-certs` 输出中的当前 APK 内容签名证书 SHA-256。加固完成后必须使用同一证书对应的 keystore 重新签名，可在签名前后分别执行以下命令核对：

```bash
java -jar tools/apksigner.jar verify --print-certs input.apk
java -jar tools/apksigner.jar verify --print-certs protected_signed.apk
```

两次输出的 `certificate SHA-256 digest` 必须一致。当前 DEXB v5 仅支持单签名 APK；如果输出多个内容签名证书，需要先改为单证书签名后再加固。

## APK 16 KB 对齐检查

本工具的加固输出和 GUI 签名链路会自动执行 4 字节 / 16 KB ZIP 对齐。若需要用 Android SDK 官方工具复核：

```bash
zipalign -c -P 16 4 app.apk
```

如果本机找不到 `zipalign`，通常位于：

```bash
ls "$ANDROID_HOME/build-tools"
```

选择已安装 build-tools 版本下的 `zipalign` 即可，例如：

```bash
"$ANDROID_HOME/build-tools/35.0.0/zipalign" -c -P 16 4 app.apk
```

Google Play 16 KB 对齐问题反馈时，请同时提供 Google Play 的拒绝提示或 `zipalign` 检查输出。

`zipalign` 校验通过只代表 APK 内条目偏移正确，不代表 `.so` 一定未压缩，也不代表 ELF `LOAD` 段支持 16 KB 页面。原 APK 设置 `android:extractNativeLibs="false"` 时，还需要确认 Native 库使用不压缩存储：

```bash
unzip -lv app.apk | grep -E "lib/.+\\.so$"
```

输出中的 `.so` 应显示为 `Stored`，不能显示为 `Defl:N` 等压缩方式。完整设计和判断边界见 [Android Native 库打包与加载兼容设计](../design/internals.md#native-打包与任务别名)。

## APK 结构检查

检查加固后是否注入壳 DEX 和 native 库：

```bash
unzip -l protected.apk | grep -E "classes|libmocikashield"
```

常见期望：

- `classes.dex` 存在
- `lib/<abi>/libmocikashield.so` 存在
- 不应出现旧方案的 `assets/app.bin`

检查 APK 包含哪些 ABI：

```bash
unzip -l app.apk | grep -E "lib/.+\\.so" | awk '{print $4}' | cut -d/ -f2 | sort -u
```

## 加固后安装失败

先保留完整安装输出：

```bash
adb install -r protected_signed.apk
```

常见排查方向：

- `INSTALL_FAILED_UPDATE_INCOMPATIBLE`：通常是签名证书与已安装版本不一致
- `INSTALL_PARSE_FAILED_NO_CERTIFICATES`：APK 未签名或签名损坏
- `INSTALL_FAILED_INVALID_APK` 且包含 `Failed to extract native libraries`：检查 `extractNativeLibs=false`、`.so` 压缩方式、ZIP 对齐和 ABI 是否一致
- ABI 相关错误：检查 APK 中的 `lib/<abi>/` 是否覆盖目标设备 ABI

## 加固后启动崩溃

先抓取关键日志：

```bash
adb logcat | grep -E "AndroidRuntime|ax|lx|rx|e[1-4]"
```

当前壳层日志 tag 已做弱特征化处理，常见 tag：

- `ax`：壳 Application
- `lx`：DEX 提取与加载
- `rx`：ARouter 兼容处理
- `e1` / `e2` / `e3` / `e4`：弱特征错误码

提交 issue 前请脱敏包名、业务类名、用户信息和内部路径。

## resources.zip 检查

CLI 和 GUI 运行时都依赖 `resources.zip`。源码构建或本地排障时，先构建 Android 壳资源：

```bash
make build-stub
```

期望产物：

```bash
ls -lh shield-stub/build/outputs/resources/resources.zip
```

如果缺少该文件，CLI / GUI 的加固流程会找不到壳 DEX 或 native 运行时资源。

## 发布前轻量检查

维护者发布前可运行：

```bash
bash scripts/check-release-ready.sh
```

该脚本会检查：

- 工作区是否干净
- 版本号是否同步
- `apktool`、`apksigner`、`resources.zip` 是否存在
- README 截图引用是否有效
- issue 模板、支持文档、CI/Release workflow 是否存在
- 是否误提交 APK、证书、数据库、配置文件等本地产物

## 问题反馈

在 GUI 的“设置 → 问题反馈”中选择 Bug、兼容性问题或功能建议，预览后确认提交。Bug 会附带版本、系统和工具状态，服务不可用时回退浏览器预填表单。它会创建公开 GitHub issue；重复需求在原 issue 补充并使用 👍，不另建投票或路线图文档。

- 签名/Alias 问题提供证书类型、校验结果及脱敏错误；不提供证书、密码或真实路径。
- 安装/启动问题提供系统、ABI、签名方式、设备页大小与脱敏 `adb install`/`logcat` 结果。
- 16 KB 问题说明 Play 拒绝信息、ZIP/ELF 检查及签名后是否又被其他工具修改。
- 不公开 APK/AAB、密钥库、原始日志、内部路径、业务类名、账号和凭据。`pvm2-failure-*.json` 含业务标识，不能直接公开。
- 安全漏洞按根目录 [SECURITY.md](../../SECURITY.md) 私下报告。公开样本使用不含业务代码、密钥与用户数据的最小 demo。
