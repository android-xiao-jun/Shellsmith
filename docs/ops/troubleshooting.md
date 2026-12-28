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

## 提交中断与附件恢复

看到“输出或附件正由其他任务写入”时，检查其他 CLI、桌面端和 MCP 任务是否使用了同一个目标，包括报告、签名附件、离线记录或 APKS。等待写入结束，或换一组输出路径。使用同一用户缓存目录的进程通过系统文件锁协调，进程退出后系统释放锁。缓存目录中的 `output-locks` 只保存以路径摘要命名的空文件。运行期间不要删除这些文件。不同账号、不同主机和外部程序不受此锁约束。

若出现“附件已变化或无法核对”，说明恢复时目标与该任务写入的文件已经不同，或已无法读取。工具会保留现场和恢复副本。先单独备份外部程序写入的文件，再按下述步骤核对。多文件恢复无法保证断电时所有文件同时更新。

遇到“无法创建恢复目录”时，先确认同一输出没有其他任务正在执行，并检查输出目录权限。若之前发生断电或进程中断，保留报错指向的 `shield-recovery-*` 目录及现有产物，在副本上核对。多文件提交中断后需要人工判断最终包属于哪一次构建。

1. `pending.json` 记录目标文件名和提交前的附件存在情况。`report.json` 对应原先的 `.protection.json`，`idsig` 对应原先的 `.idsig`。若清单缺失或损坏，保留目录并检查构建日志。
2. 计算当前主包的 SHA-256，与现有报告和备份报告的 `output_sha256` 分别比对。只有确认主包仍为旧版时才恢复与其匹配的旧附件。签名附件也要与实际 APK 配套验证。无法确认时改用新的输出路径从原始输入重新构建。
3. `offline_record` 表示任务包含管理员预置记录。恢复目录不含密钥备份。先单独保管已有记录并核对设备预置状态，禁止用同一路径覆盖旧记录。
4. 核对完毕后，将恢复目录移到受限的备份位置，再重试原输出路径。若只在生成、安装或验证 APKS 时失败，先核对已经保存的 AAB。此前存在的 APKS 可能属于旧构建。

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

## Sugar ORM 首次启动提示缺表

Sugar ORM 1.5 会枚举已安装 APK 中的类名。应用在清单中声明了 DATABASE 和有效的 DOMAIN_PACKAGE_NAME 时，打包器会识别该版本的模型枚举方法，从原始 DEX 生成对应包下的类名索引。模型筛选、建表和升级仍由应用执行。请使用配套的打包器 JAR 和 Java 17 或更高版本。模型包名使用资源引用、模型被改名或扫描方法发生变化时，需在应用中显式注册模型或调整构建配置。已有数据库的迁移问题仍需单独检查。

## 原应用的组件工厂没有收到回调

Android 9 及以上的标准 APK 和 AAB 路径会把原 `android:appComponentFactory` 类名保存在 `dev.mocika.shield.ORIGINAL_COMPONENT_FACTORY`，由运行时委托原工厂创建 Application、Activity、Provider、Receiver 和 Service。工厂属性填入资源引用时按未提供类名处理，标准模式不增加此入口。标准模式保留系统类加载器，依赖自定义 `instantiateClassLoader` 的应用需要单独评估。

若提示当前运行时不能委托原工厂，请一起更新工具和匹配的资源包。自行构建时按所用模式执行 `make build-stub`、`make build-byos` 或 `make build-byos-play`。旧资源遇到有工厂的输入会中止构建。复核时还应对照未加固版本的组件日志，检查主进程和独立进程的实际回调。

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
