# Shellsmith — 使用指南

## GUI 用法（推荐）

查看[工作台与交付验证](workspace.md)，了解项目渠道、批量任务、产物分析和历史结果对比。

从 [Releases](https://github.com/android-xiao-jun/Shellsmith/releases/latest) 下载对应平台的安装包，安装后直接使用。

> **macOS 首次打开（未签名版本）**
>
> macOS 会提示「无法验证开发者」，在终端执行以下命令去除隔离标记，执行后正常双击打开即可，只需操作一次：
> ```bash
> xattr -rd com.apple.quarantine /Applications/Shellsmith.app
> ```

正式 GUI 为 Tauri 版，Linux / macOS / Windows 使用同一套界面。当前界面以加固、签名、证书、设置、关于为主，签名证书已从设置页拆出，由证书页统一管理。

- **加固**：在 Android/iOS 间切换；Android 选择 APK，iOS 选择 Xcode 工程并在工作副本中接入保护
- **签名**：拖入或选择 APK → 选择证书 → 点击签名；签名成功后只保留“继续签名”入口
- **证书**：导入已有 keystore / p12，或创建新的 PKCS12 证书；可设置默认证书
- **设置**：配置主题、语言与应用级选项
- **设置 → 问题反馈**：在软件内填写反馈表单，Bug 反馈的诊断信息自动附带，发送前可预览
- **关于**：显示版本号与构建信息、检查更新，并支持手动重新检测环境

### 应用内更新

从 v1.4.5 开始，启动时或在「关于 → 检查更新」读取 GitHub 最新稳定版清单，不再使用一天的版本缓存。发现更新后点击顶部「查看更新」，阅读说明并选择「下载并安装，完成后重启」。仅创建 tag 不会触发客户端更新：Release 工作流必须成功公开安装包、签名与 `latest.json`。预发布版不会进入稳定更新通道。

- macOS 支持 Intel 与 Apple Silicon；请先将 `.app` 从 DMG 移入「应用程序」后运行。
- Windows x64 使用带进度的 NSIS 安装器，系统需要时可能请求授权。
- Linux x64 AppImage 支持覆盖更新；deb 仍需到 Release 页面下载并通过系统安装。
- 加固或签名尚未结束时不能更新，更新期间不能新建加固/签名任务或普通退出。强制结束进程、断电与磁盘故障不在此保护范围内。
- 安装前校验更新包签名及签名绑定版本；下载或验签失败不会进入安装。本地 `config.toml`、`shield.db`、`keystores/` 不随更新清除。未保存的表单请先保存。
- v1.4.4 及更早版本需手动安装一次 v1.4.5，之后才能使用覆盖更新；开发模式只检查版本。

### 适用场景

- **优先使用 GUI**：日常加固、重新签名、管理签名证书
- **使用 CLI**：批处理脚本、CI 流水线、本地调试加固过程

### 首次使用建议流程

1. 先在 **证书** 页面导入已有 keystore / p12，或创建新的 PKCS12 证书
2. 将常用证书设为默认
3. 返回 **加固** 页面选择已签名 APK
4. 需要直接得到可安装产物时，使用默认启用自动签名的证书
5. 只做重签名时，使用 **签名** 页面并选择证书

当前版本签名资料由证书页统一维护：

- 导入证书保存前会校验 keystore 密码、alias 与证书可用性
- 创建证书默认生成 PKCS12 keystore，并保存到应用数据目录 `keystores/`
- 创建证书时 Keystore 密码至少 6 位；Key 密码可留空，填写时同样至少 6 位
- PKCS12 证书的 Alias 可能会被 `keytool` 规范为小写；GUI 会按大小写不敏感方式校验，并保存 keystore 中实际返回的 Alias
- 已保存证书的材料不可直接编辑；编辑入口只用于修改名称、备注、签名版本和自动签名偏好
- 如需更换 keystore 文件、Alias、类型或密码，请重新导入或创建一条证书记录
- 启用自动签名时，加固页会先校验原 APK 与当前所选证书指纹，一致时才执行
- 签名页不会维护临时签名配置，只从证书列表中选择
- 自动签名产物默认建议名为 `{name}_protected_signed.apk`，开始前可修改
- GUI 内部会在输出前自动完成 APK ZIP 对齐，无需手动运行 `zipalign`

### 加固设置与输出记忆

常用加固选项保存到 `config.toml` 的 `protect_defaults`：运行系统兼容性、运行环境保护、加固页证书选择与自动签名偏好、输出目录模式及固定目录。重新启动后沿用已保存值；加固页所选证书与证书管理中的默认证书不是同一个概念。

输出目录可选择原 APK 同目录或固定目录；文件名根据当前输入和签名选择生成建议值，也可在执行前修改，不把上一个 APK 的文件名作为通用默认。任务开始后使用固定快照，运行中及结果页不能修改本次配置。旧 ABI 排除确认仍只对当前任务有效，不持久化。

### 应用使用情况分享

Beta.6 起，加固和签名页分别提供“分享加固使用情况”“分享签名使用情况”单行选择。新应用默认选中；取消只针对当前包名，两页共用并长期记住选择，同包名升级或更换 APK 路径不会重置。

成功操作可发送应用包名、名称、版本码、工具版本、操作类型、流程和成功日期，以及协议版本、说明版本和去重提交编号；不上传 APK、路径、证书、密码或原始日志，不关联匿名安装标识。仅维护者可查询，明细保留 180 天。取消停止同包名后续分享，不自动删除以前已收到的数据。应用分享独立于错误报告通道：是否分享只由加固页和签名页的选择决定，不受错误报告是否发送的影响。

分享识别和网络失败不会阻止本地加固或签名；加固后的 APK 不包含本功能的运行时上报。详细说明见[数据通道与边界](ops/telemetry.md)。

### 标准模式下的旧架构库

如果 APK 同时包含受支持架构与旧 SDK 附带的 `armeabi`、`mips`、`mips64` 等不支持架构，开始加固时会列出排除与保留清单。选择“排除这些架构并继续”后，仅从输出 APK 移除对应架构目录，原 APK 不变。此确认不保存，每个新任务重新确认；只有不支持架构的 APK 仍会被阻止。保留架构的业务库需完整，完成后请验证启动及相关 SDK 功能。

CLI 默认拒绝这类混合 APK，需要显式传入本次排除清单，例如：

```bash
shield protect -i input.apk -o output.apk --exclude-abis armeabi,mips,mips64
```

清单必须与原 APK 中实际需要排除的架构匹配，不允许排除本工具支持的架构。Android 4.4 工控模式继续执行原有 ABI 限制。

### 签名材料准备

建议提前准备以下材料：

- 已签名的原始 APK
- `keystore` / `p12`
- `alias`
- `keystore` 密码
- `key` 密码（相同可留空）

启用自动签名时，GUI 会在预检时比对原 APK 与当前所选证书的指纹，并在后端开始加固前再次校验。指纹不一致或证书读取失败都会阻止加固，因为改用其他证书签名会导致运行时无法解密和启动。

加固页提供“运行系统兼容性”选项。默认使用“Android 5.0 及以上”标准模式；目标设备包含 Android 4.4 工控板时，可选择“兼容 Android 4.4”。标准模式已覆盖 Android 5.0～6.0 的旧版 ART 注入路径，并包含 ARouter 运行期扫描和 Android 9 `org.apache.http.legacy` 兼容处理。兼容模式当前仅接受不含 Native 库，或 Native 库仅包含 `armeabi-v7a` 的 APK；后端会再次检查 ABI，并从应用内置的固定兼容资源包加固，前端不能传入任意资源路径。GUI 会将该选择保存为常用设置，每个任务开始时冻结，旧版请求未携带此字段时仍按标准模式执行。Android 4.4.2 `armeabi-v7a`/NEON 工控真机已确认能够正常运行；完整业务测试未全部覆盖，其他 CPU、厂商系统和硬件交互仍需按实际设备验证。

加固页同时提供“运行环境保护”选项：

| 模式 | 默认值 | 行为 | 适用建议 |
|------|--------|------|----------|
| 标准保护（推荐） | 初始默认 | 始终保留反调试检查；Root 信号不阻止应用启动 | 普通应用、模拟器、工控设备以及无法确认设备环境时使用 |
| 严格保护 | 否 | 反调试或高置信 Root、ADB Root、注入信号命中时拒绝启动 | 仅用于明确不允许 Root 环境运行的受控部署场景 |

运行环境策略写入 `config.toml` 的常用加固设置，每个任务仍使用开始时固定的快照。任务开始后不能修改；如需切换策略，必须重新选择并加固 APK，运行时不会从严格模式静默降级。严格策略只能提高常见提取和分析成本，不能承诺抵御隐藏 Root、检测绕过、内核级控制或进程内提取。若目标设备出现误判，请改用标准保护重新加固，并提供设备系统及 Root 方案信息协助排查。

GUI 会在应用启动时检测一次本机 Java 环境，并将结果缓存到全局状态中；若未检测到完整 JDK 8+，或缺少 `keytool`，加固、签名、Alias 识别会直接阻断并给出明确提示。运行流程不依赖 `javac`。
如果应用启动后你又安装或切换了 JDK，可在关于页手动点击“重新检测环境”刷新状态。

### Android SO 加固

在 APK/AAB 的严格代码保护中，可对符合条件的 Native 库启用 PSO4 函数区域加密。完整步骤、强制纳入选项及逐库报告见 [SO 加固指南](native-so.md)。

### 多渠道打包

**渠道包**页面用于给已签名的 APK 批量写入 Walle 兼容渠道号，不依赖外部 JDK 或 walle-cli，适合一次加固签名后批量产出多渠道安装包：

1. 选择已使用 V2/V3 签名的 APK。页面会显示当前渠道；没有 V2/V3 签名时无法写入。
2. 在渠道列表中每行填写一个渠道名，或点击“导入 channels.txt”。渠道名不能包含控制字符、双引号或反斜杠，且不能重复。
3. 确认输出目录（默认是 APK 同目录下的 `channels`）和是否覆盖同名渠道包。
4. 开始打包后生成 `原文件名_渠道名.apk`，可在结果列表直接打开输出目录。

渠道信息写入 APK Signing Block，不会破坏已有 V2/V3 签名，但会改变 APK 字节。写入渠道后不要再修改、重新签名或重新对齐 APK；如果原签名启用了 V4，原 `.idsig` 需要重新生成。

### iOS 源码工程加固

iOS 完整构建要求 macOS、完整 Xcode、可用的 Apple Team 和 Provisioning Profile。Shellsmith 会自动发现常见位置的完整 Xcode，即使系统 `xcode-select` 暂时仍指向 Command Line Tools，也会对本次任务使用发现到的 Xcode；Windows/Linux 可以查看静态检查结果，但不能 Archive 或导出 IPA。

1. 在 **加固** 页面切换到 **iOS**，选择 `.xcodeproj` 或 `.xcworkspace`。
2. 填写 scheme、Release configuration、10 位 Team ID 和允许的 Bundle ID；多 Bundle ID 用逗号或空格分隔。
3. 点击“检查工程”。存在非应用 target、共享 scheme 缺失、完整 Xcode 缺失或上游已知错误接法时，构建按钮保持禁用。
4. `confidential.yml` 和 freeRASP `watcherMail` 都是可选项。提供 `confidential.yml` 时，只保护明确列入配置的 Swift 字面量；未提供时仍启用 freeRASP，只跳过项目自定义敏感字面量保护。本地化键、selector、反射名称和资源名不要加入。
5. `strict` 的 App Attest 服务端地址可选。不填写时仍执行严格客户端加固；填写后，客户端只生成调用接口，业务服务端仍须实现挑战、证明校验和重放防护。
6. 选择独立的空输出目录和导出方式。默认已开启“允许更新 Provisioning Profile”：导出 `app-store-connect`、`enterprise` 需要 App Store 分发描述文件，而它通常不在本机，必须允许 Xcode 联网用已登录的开发者账号获取或创建。关闭该选项后，只有本机已装齐全部 Bundle ID（含 Share Extension 等扩展）的分发描述文件时才能导出成功。已自带 `ExportOptions.plist`（`signingStyle=manual` 加 `provisioningProfiles` 映射）时可以改用文件导入，此时该选项不影响导出。自动生成的导出配置固定为生成本地 IPA（`destination=export`），不会直接上传。
7. 完成后在输出目录检查工作副本、`.xcarchive`、IPA 和 `shellsmith-report.json`，再用目标设备验证启动、敏感流程和威胁响应。

标准纯 Objective-C UIKit 工程可通过 `AppDelegate.m` 中已有的 `application:didFinishLaunchingWithOptions:` 回调接入 balanced/strict 运行时保护；若发现多个启动回调，在“iOS 启动入口”中明确填写目标 `.m` 路径。Shellsmith 会在工作副本该回调的开头启动保护，保持 `main.m` 和原有回调逻辑不变。Swift Confidential 不处理 OC 字符串，纯 OC 工程请勿提供 `confidential.yml`；无该回调的自定义启动方式暂不支持自动注入。

Shellsmith 不修改原工程，也不保存 Apple 账号令牌、钥匙串密码或私钥。生成的本地 Swift Package 锁定 Swift Confidential 0.5.2 和 freeRASP iOS 7.1.4，并直接链接到应用 target，避免 XCFramework 重复产物与二级 framework 嵌套问题。

freeRASP 支持“一次准备，多次复用”：在 iOS 保护方案中点击“下载 / 检查缓存”，或从能访问 GitHub 的电脑下载 [官方 v7.1.4 源码 ZIP](https://github.com/talsec/Free-RASP-iOS/archive/refs/tags/v7.1.4.zip)，再点击“导入官方 ZIP”。无需付费授权字段，但仍须遵守上游免费版许可、公平使用与隐私要求。首次开始加固也会自动准备；缓存后使用相对路径本地依赖，换输出目录无需重新克隆 freeRASP。文件会逐项校验，损坏或错误版本会阻断，不能靠关闭保护绕过。

缓存仅保存在当前用户的 `~/Library/Caches/dev.mocika.shield-gui/ios-dependencies/`，不进入 Shellsmith 安装包；CLI 可用 `--freerasp-zip` 导入、`--ios-cache-dir` 指定缓存目录。官方许可证、说明和隐私清单会保留在输出工作副本。缓存解决 freeRASP 的构建下载问题，不关闭 SDK 运行时通信；Swift Confidential、工程原有依赖和签名仍可能需要网络。详见 [本机依赖准备](design/ios-hardening.md#本机依赖准备)。

三个档位的边界：

| 档位 | 行为 |
|---|---|
| `compat` | Apple 原生 Release/Archive、签名和产物检查，不接入第三方 RASP |
| `balanced` | freeRASP 分级事件；提供 `confidential.yml` 时再启用选择性 Swift Confidential，推荐默认值 |
| `strict` | balanced + App Attest 客户端接口；服务端地址可选，未配置时明确标记为没有服务端证明闭环 |

freeRASP 的越狱、Hook、签名异常等结果是风险信号。生成的封装会发出稳定回调与通知，不会擅自退出应用或封禁账号。Dopamine 2 RootHide 漏检属于上游闭源实现的残余风险，strict 应结合 App Attest 和服务端业务风控。完整说明见 [iOS 加固实现](design/ios-hardening.md)。

### 配置与证书数据位置

GUI 启动时会一次性加载应用配置与证书数据库，运行期间使用同一份内存状态，不会在页面切换时反复从磁盘读取。应用级配置写入 `config.toml`；证书列表、默认证书、签名密码与校验状态写入本地 SQLite 数据库 `shield.db`。密码字段以 `enc:v1` 格式加密落盘；旧明文记录不再兼容，如遇到旧测试数据请重新导入或创建证书。

证书记录和托管 keystore 属于当前 macOS/Linux/Windows 用户的本地应用数据，不会打进项目、APK 或 Shellsmith 安装包，也不会上传到 CI。升级或重新下载并安装 Shellsmith 时，系统通常会保留原应用数据目录，因此旧证书仍会显示。要删除单条记录，请在 **证书** 页面使用删除按钮；若要彻底清空本机资料，请退出 Shellsmith 后备份并删除下表中的应用数据目录，再重新启动应用。不要直接删除仍在使用的生产 keystore。

| 平台 | 应用配置 | 证书数据库 |
|------|----------|------------|
| Linux | `~/.config/dev.mocika.shield-gui/config.toml` | `~/.local/share/dev.mocika.shield-gui/shield.db` |
| macOS | `~/Library/Application Support/dev.mocika.shield-gui/config.toml` | `~/Library/Application Support/dev.mocika.shield-gui/shield.db` |
| Windows | `%APPDATA%\\dev.mocika.shield-gui\\config.toml` | `%APPDATA%\\dev.mocika.shield-gui\\shield.db` |

应用数据目录还会新增：

- `shield.db`：证书列表、默认证书、签名密码、校验状态
- `keystores/`：应用内新建或托管的 keystore 文件

---

## CLI 用法

### iOS

先复制并修改 [`examples/shellsmith-ios.toml`](../examples/shellsmith-ios.toml)。需要保护项目自定义敏感字面量时，再按需创建 [`examples/confidential.yml`](../examples/confidential.yml) 的副本：

```bash
# 只读检查，输出 JSON；不要求修改工程
shield check-ios /path/App.xcworkspace --scheme App

# 验证配置和已知问题处理，不执行 Archive
shield protect-ios \
  --ios-config shellsmith-ios.toml \
  --output /path/to/empty-output \
  --dry-run --json

# 在完整 Xcode 的 macOS 上构建、签名、导出和验证
shield protect-ios \
  --ios-config shellsmith-ios.toml \
  --output /path/to/empty-output \
  --export-method development
```

自动化可以传入预先审查的 `--export-options ExportOptions.plist`。命令使用参数数组调用 `xcodebuild`，不会拼接 shell 命令。输出目录不得位于源码目录内，且必须不存在或为空。

### 基础用法

```bash
shield protect -i input.apk -o protected.apk
```

保护级别与 `ai-resistance` 参数可以分别指定；新包压缩层数固定为一层：

```bash
shield protect -i input.apk -o protected.apk \
  --profile balanced \
  --ai-resistance balanced
```

- `compat`：优先兼容 API 19–36，关闭高风险高级变换。
- `balanced`：默认策略。未提供 Xop 参数时显示 `xop-contract-only`；显式启用嵌入式 PVM2 时显示 `xop-pvm2-embedded`。
- `strict`：要求真实嵌入式 Xop PVM2。GUI 默认使用安装包内置的 Packer，只需提供至少一个自有业务类前缀；CLI 仍需显式传入 Packer 路径。严格模式同时启用资源路径缩短、同类型资源 ID 重排、PAS2 分块认证加密和符合安全策略的业务 ELF 函数区域选择性加密。资源 ID 若出现在 Native/opaque 数据或 packed-switch 中会自动固定；PAS2 会改写可识别的 `AssetManager.open/openFd/getAssets`，以 DEX/ELF 中的路径或目录常量覆盖常见动态拼接，并通过应用私有 overlay 支持常见 Native `AAssetManager` 读取。缺少必要条件会在变换前失败关闭。该状态为 `xop-pvm2-embedded`，不代表 Hollow、LLVM Native VMP 或完整 Xop RASP 已融合。
- `ai-resistance` 继续接受 `off`、`balanced`、`high`，保持已有配置兼容；当前 `balanced` 与 `high` 采用相同保护决策，不再通过重复压缩区分层级，也不把 `high` 标签作为抗 AI 语义恢复能力的证明。实际能力取决于保护策略、运行时及逐方法覆盖。PVM2 让成功转换的方法由 Native 解释器执行，但不改变包内密钥可离线恢复的边界。

将 Xop PVM2 嵌入 Shellsmith 单 Stub（不引入第二个 Application/JNI 壳）：

```bash
shield protect -i input.apk -o protected.apk \
  --profile balanced --ai-resistance high \
  --xop-pvm2-packer /path/to/protector-packer.jar \
  --xop-true-vmp-prefix 'Lcom/example/payment/'
```

可重复传入 `--xop-true-vmp-prefix`。前缀必须指向自有业务类，建议先从少量纯业务方法开始，避免把 Activity、Application、框架回调和大型 SDK 全包虚拟化。所选 Runtime 必须声明 `xop_pvm2=true`；API19 资源不支持此能力并会在变换前拒绝。

需要同时保护 ARouter/TheRouter 路由索引时追加 `--protect-route-assets`：

```bash
shield protect -i input.apk -o protected.apk \
  --profile strict \
  --protect-route-assets
```

启用后产物只写 `assets/arouter_routes.rtap` / `assets/therouter_registry.rtap`，不再写同名 `.txt`；壳在 DEX 解密后使用同一 IKM 的域分离密钥在内存中解密，再交给现有路由兼容层。该选项要求壳运行时与打包器来自同一发布资源；旧壳读取不到 `.rtap` 时不会自动回退到明文。未启用时保持原明文行为。

GUI 安装包已经内置 Xop PVM2 Packer：Packer 路径留空即使用内置版本，无需额外选择文件；“选择自定义 Packer JAR”会覆盖内置版本，“恢复使用内置 Packer”可随时切回。自定义 JAR 会以当前用户权限在本机执行，因此必须来自可信来源，并兼容 `pvm2-transform`、code.bin v4 容器、PVM2 v8 镜像及 schema 2 方法报告契约（当前运行时也可读取 v7 旧镜像）；输出仍会由核心验证。业务类前缀可在“调整设置 → Xop PVM2 方法虚拟化”中用逗号填写，也可仅提供关键方法清单。严格模式要求 PVM2 转换成功率至少达到 70%，并输出选中、尝试、成功、跳过原因及未覆盖指令统计；低于门槛会失败关闭。该比率为成功数除以尝试数，部分提前跳过的方法不进入分母，不能据此声称全部业务或关键方法已获得保护。严格代码保护只有在标准运行时、Java 17+、可用 Packer 和有效选择范围都就绪时才允许开始；路径和业务类名不会出现在脱敏诊断摘要中，摘要只记录 PVM2 是否已配置。

PVM2 自 v7 起已支持普通/复杂条件分支、`switch`、异常表与 `throw`、对象/原始数组、标准反射调用所需的 invoke 路径，以及 `monitor-enter/exit` 同步语义。每次构建会改变虚拟 Opcode、虚拟寄存器映射、立即数编码、Handler 顺序，并从三套 Dispatcher 模板中选择一套；覆盖报告中的 `isa` 可用于确认变体。仍不满足契约的方法（例如个别 `invoke-custom`/`invoke-polymorphic`、超出寄存器或代码预算的方法）必须记入跳过原因，不能当作成功。

为保证音频/视频拖动、解码器状态和框架回调，内置 Packer 对播放器、音频/波形、RecyclerView 适配器、Widget/View/Binding、资源/文件 Helper（兼容历史包名中的 `hepler`）执行方法兼容检查。涉及框架或对象状态的方法及 Kotlin/R8 合成访问器保留在 ART；符合下文 PVM2 方法级规则的独立计算方法可以转换。逐方法报告保留兼容排除分类。资源 PAS2 同样默认跳过常见音视频扩展名，避免把需要随机访问的媒体流包装成只读顺序流。

这些是按 DEX 描述符、方法指令和 Android 生命周期边界计算的通用规则，不依赖某个业务包名或某个应用的类名。PVM2 对对象接收者执行路径敏感的控制流保护：`if-eqz`/`if-nez` 已证明非空的路径可以继续虚拟化，多个路径合流时只保留所有路径都能证明的非空事实；直线调用仍保持 ART 与 PVM2 相同的空接收者异常语义。跨分支或异常边界、又无法证明非空的接收者记为 `nullable_receiver` 并保留 ART，本地创建且可证明非空的对象仍可继续虚拟化。静态调用不会被误当作需要接收者证明的实例调用。工具对无法证明语义等价的方法失败关闭并保留 ART；这能显著降低兼容风险，但不能对任意第三方 APK、厂商 ROM 或未提供的业务 Native SDK 做绝对“零崩溃”保证，正式发布仍需用目标 APK 和设备矩阵回归。

APK/AAB 内的业务 SO 在 strict 流程中按库策略执行 PSO4 函数区域加密。GUI/CLI 操作、强制纳入、多 ABI 跳过规则、认证加载与明文缓存、机密性边界统一见 [Android SO 加固指南](native-so.md)；不将它与源码级 Native VMP 混为一谈。

v8 新增经认证的声明参数类型表，修复把 `Object` 传入的 `Integer`、`Long` 等包装引用误拆箱的问题。非空推导同时覆盖真实异常边和 `instanceof` 成功分支。新产物须配套当前 Packer 与标准运行时，旧 APK 需要重新加固才能获得修复。

关键方法清单中的方法采用 `clear_after_use`：最后一个递归或并发调用退出后，立即覆写并释放解析出的代码、字符串池和映射等明文；异常退出同样清理，下次调用重新认证解密。普通转换方法采用 `bounded_cache`，默认最多保留 32 个方法、8 MiB 自有明文存储；在用方法可暂时超出预算。策略随 PVM2 v7 镜像一起加密认证，不由外部报告控制。schema 2 报告的 `plaintext_policy` 记录实际核验结果，跳过方法为 `null`。旧打包器、旧运行时或缺少版本声明的资源包会被拒绝，请先执行 `make build-stub`。这会增加必保热点方法的重复解密成本，仍需在目标设备测量；清理不覆盖交给业务的 Java 对象，也不意味着运行中无法观察明文。

需要真实 Native VMP 时，使用 [`native-vmp`](../native-vmp/README.md) 接入业务 CMake/NDK 编译链：显式 `MOCIKA_VMP` 函数会在 LLVM bitcode 阶段变为自定义 VM 字节码，原函数体替换为解释器入口；不支持的已标注语义会编译失败。当前真实子集覆盖最多 64 位的整数和 float/double 参数/返回、算术/位运算、比较、分支、switch、循环、PHI、`select`、标量类型转换、整数 min/max 和融合乘加；指针/内存、通用外部调用、严格浮点环境、半精度/向量、异常、原子与同步仍不在子集内。它不能对 APK 中已有的第三方 ELF 补做 VMP，但可以先对有源码的业务函数做 VMP，再由 strict PSO4 保护最终 `.so`。

GUI 的系统推荐默认值是“标准运行时 + 兼容环境保护 + balanced 代码保护 + balanced AI”，无需配置 PVM2 即可直接加固。高级设置会持久化；若上次保存了尚未配置完整的 strict 设置，主卡片会显示“使用推荐默认值（可直接加固）”，点击后恢复可用的推荐方案。该操作是显式切换，不会把 strict 静默降级。

如果匹配到类但 PVM2 转换成功数为 0，任务仍会失败，并显示 `PVM2_ZERO_METHODS`、逐方法清单涉及的类数、方法数及实际跳过原因统计。无 DEX 方法体、初始化器、兼容排除、指令/寄存器等限制分别计数，未知原因不会猜测成指令问题。APK/AAB 输出目录会保留独立的 `pvm2-failure-*.json`，明确标记 `failed`，不覆盖成功产物或成功报告。该本地报告包含业务方法标识；“复制诊断摘要”只复制固定原因分类和数量。报告缺失、损坏或保存失败时会明确说明，不把零转换当作成功，也不自动关闭保护。

保护范围按基础 DEX 封装、成功转换方法的 PVM2、资源与业务 ELF 保护，以及源码级 Native VMP 分别报告。关键方法清单、最终产物核验和运行时清理已接入；具体范围见 [PVM2 关键方法与验收报告](#pvm2-关键方法与验收报告)。转换成功、设备执行、完整业务性能和 Play 分发是不同的验收项，不能用组件数量或“第几代”标签代替实际证据。

### AAB 加固与分发边界

AAB 预检不会把 APK 解包器误用于 AAB：

```bash
shield check-aab app.aab
```

输出中的 `module_processing=preflight-only` 表示尚未执行模块变换；正式 AAB 处理需在 AGP/bundletool 产物阶段完成并通过 split APK 真机验收。

如果本机已经准备好 bundletool 和签名测试证书，可以额外验证 AAB 并生成本地 APKS：

```bash
shield check-aab app.aab \
  --bundletool /path/to/bundletool.jar \
  --apks-output build/app.apks \
  --apks-mode universal \
  --ks test.jks --ks-alias test --ks-pass "$MOCIKA_SHIELD_KS_PASS"
```

这一步只验证 bundletool/APKS 转换，不执行加固。模块变换必须使用下方
`protect-aab`，并以其模块报告、Play 内测与设备回归为准。

有连接的测试设备时，可以继续验证 split APK 安装链路：

```bash
shield install-apks build/app.apks --bundletool /path/to/bundletool.jar
```

`install-apks` 只负责 bundletool 安装和设备选择，不会绕过签名、模块或运行时门禁。

`protect-aab --engine mocika` 可处理单 base、install-time/条件/on-demand dynamic-feature，以及 install-time/fast-follow/on-demand Asset Pack。动态功能 DEX 与 base 共用 PVM2 密钥和全局 DEX 编号；dynamic-feature 与 Asset Pack 的 `assets` 必须全部转为 PAS2 后才会写回模块；dynamic-feature 的独立 `lib/<abi>/*.so` 会与 base 共用 PSO4 变换和运行时密钥表。fast-follow/on-demand Asset Pack 必须显式声明 `--play-delivery-adapter`，否则失败关闭。Instant App、dynamic-feature 的 `root/` 文件和无法被 PAS2/PSO4 覆盖的模块仍拒绝生成半保护包：

```bash
MOCIKA_SHIELD_KS_PASS='upload-keystore密码' \
MOCIKA_SHIELD_KEY_PASS='upload-key密码' \
shield protect-aab \
  -i app.aab \
  -o app-protected.aab \
  --bundletool /path/to/bundletool-all.jar \
  --aapt2 "$ANDROID_HOME/build-tools/35.0.0/aapt2" \
  --runtime-cert-sha256 "$PLAY_APP_SIGNING_SHA256" \
  --ks upload.jks \
  --key-alias upload \
  --profile strict \
  --xop-pvm2-packer /path/to/protector-packer.jar \
  --xop-true-vmp-prefix 'Lcom/example/payment/' \
  --play-delivery-adapter \
  --apks-output build/app.apks
```

该命令会执行 AAB 校验、base APK 加固、模块级 PVM2/PAS2/PSO4 写回、protobuf base 重建、upload key 签名和最终 bundletool 校验。多模块保护要求 `--engine mocika --profile strict`、PVM2 Packer 和至少一个真实业务类前缀；任一代码、资源或 Native 模块未覆盖都会终止。`--runtime-cert-sha256` 是最终设备证书绑定，不是 upload key。若只是本地设备实验，可改用 `--allow-upload-cert-binding`，但该结果不能作为 Play 发布证据。最终仍必须在目标 Play 应用的内部测试轨道验证 Play 应用签名、服务端转换、下载/卸载/更新生命周期和真实 split APK。

延迟 Asset Pack 的业务侧使用稳定类 `dev.mocika.shield.loader.MocikaPlayDelivery`。`scripts/build-stub.sh` 会生成 `shield-stub/build/outputs/resources/mocika-play-delivery-api.jar`，业务工程只允许用 `compileOnly(files(".../mocika-play-delivery-api.jar"))` 引用；不要把这个 JAR 打进 APK，真实实现会由加固 Stub 注入。Pack 可用后用 `openAsset(context, packName, path)` 流式读取认证明文，或用 `materializeAsset(...)` 写入应用私有目录供需要 seek/文件路径的 Native SDK 使用。运行时会反射注册可选的 SplitInstall/AssetPack 完成监听；业务未使用 Play Core 或监听不可用时，在自己的安装 Task 成功回调里调用 `MocikaPlayDelivery.refresh(context)`。

多模块 AAB 必须让 Shellsmith 使用内嵌 PVM2，在上述命令追加：

```bash
--xop-pvm2-packer /path/to/protector-packer.jar \
--xop-true-vmp-prefix 'Lcom/example/payment/'
```

如果要让单 base AAB 走 Xop 的 PVM/Hollow/SO 单壳路径，可把 APK 变换引擎切换为
`xop`（仍然不能处理 dynamic-feature 或 Asset Pack）：

```bash
MOCIKA_SHIELD_KS_PASS='上传密钥库密码' \
MOCIKA_SHIELD_KEY_PASS='上传私钥密码' \
shield protect-aab \
  -i app.aab -o app-xop-protected.aab \
  --engine xop \
  --xop-packer /path/to/protector-packer.jar \
  --xop-shell-dir /path/to/exportShellFiles \
  --xop-profile industry \
  --ai-resistance high \
  --runtime-cert-sha256 "$PLAY_APP_SIGNING_SHA256" \
  --bundletool /path/to/bundletool-all.jar \
  --aapt2 "$ANDROID_HOME/build-tools/35.0.0/aapt2" \
  --ks upload.jks --key-alias upload
```

这里 Xop 是唯一的 APK 壳引擎，Shellsmith 不会再套一层；`--runtime-cert-sha256` 必须填写
最终 Play App Signing 证书，而不是 upload key。最终 AAB 仍由本地
bundletool 重建、upload key 签名并校验。该路径同样需要 Play 内部测试和目标设备回归，
且 Xop Packer 默认输出未签名的中间 APK，最终 AAB 签名由本命令完成。

若 `--runtime-cert-sha256` 与 upload key 指纹相同，可继续加上
`--apks-output build/app.apks --install-apks --device-id <serial> --smoke-package <applicationId>` 做本地安装和进程存活烟测；也可以配合 `--device-spec device-spec.json` 只生成目标设备的 split APKS；
若使用 Play App Signing 证书，则本地 APKS 只能做结构验证，不能冒充 Play 设备验证。

如果要同时使用尚未融入 Shellsmith Stub 的 Xop Hollow/Native SO/RASP，应选择 Xop 独立单壳入口，不要先执行 `shield protect` 再执行 Xop：

```bash
shield protect-xop \
  -i app.apk \
  -o app-xop.apk \
  --packer /path/to/protector-packer.jar \
  --shell-dir /path/to/exportShellFiles \
  --profile industry \
  --ai-resistance high \
  --ks release.jks \
  --key-alias release
```

`protect-xop` 默认要求 keystore、alias 和密码，先让 Xop 按最终证书绑定，再签出可安装 APK；密码建议通过 `MOCIKA_SHIELD_KS_PASS` / `MOCIKA_SHIELD_KEY_PASS` 传入。只有内部调试才使用 `--allow-unsigned`。它会拒绝已含 Shellsmith/Xop 载荷的 APK；该入口的生命周期和回退矩阵由 Xop 负责。只需 PVM2 且要求 Shellsmith 单 Stub 时，使用前文 `--xop-pvm2-packer` 路径。

运行 CLI 前请先确认本机已安装完整 JDK 8+，且 `java`、`keytool` 可执行。

详细日志输出：

```bash
shield protect -v -i input.apk -o protected.apk
```

签名命令会先执行内置 ZIP 对齐，再调用发布包中的 `apksigner.jar`：

```bash
MOCIKA_SHIELD_KS_PASS='keystore密码' \
MOCIKA_SHIELD_KEY_PASS='key密码' \
shield sign \
  -i protected.apk \
  -o protected-signed.apk \
  --ks release.jks \
  --key-alias release
```

未设置 `MOCIKA_SHIELD_KEY_PASS` 时，Key 密码默认沿用 Keystore 密码。也可以使用 `--ks-pass` 和 `--key-pass` 显式传入，但自动化环境优先使用环境变量，避免密码直接出现在命令历史中。应用内部调用 keytool、jarsigner、apksigner 和 bundletool 时，会把密码写入当前任务的私有临时文件，通过工具自带的 `file:` / `:file` 参数传递；密码文件不会进入最终产物目录。

启用 V4 时，签名成功后会保留与 APK 同名的 `<输出>.idsig`，用于增量安装；关闭 V4 时不会留下旧 `.idsig`。如果输出文件已存在，签名器会先写暂存文件，成功后再替换；签名、附件验证或最终替换失败时，旧 APK、旧保护报告和旧 `.idsig` 保持不变。输出文件不能是符号链接，遇到链接时会提示选择实际文件。自动签名任务在最终提交前会再次检查取消状态；取消成功后不会替换旧输出，提交完成后的迟到取消也不会删除已生成的新产物。

### 多渠道打包

渠道写入只要求 APK 已 V2/V3 签名，不需要 Java：

```bash
# 读取当前渠道号
shield channel get protected-signed.apk

# 按 channels.txt 批量生成 原文件名_渠道名.apk
shield channel batch \
  --input protected-signed.apk \
  --channels-file channels.txt \
  --output-dir build/channels

# 覆盖已存在的同名渠道包
shield channel batch \
  --input protected-signed.apk \
  --channels-file channels.txt \
  --output-dir build/channels \
  --force
```

`channels.txt` 每行一个渠道名，忽略空行和 UTF-8 BOM；重复或非法渠道会在写入前报错。默认输出目录是输入 APK 同目录下的 `channels`。`--json` 会逐渠道输出进度事件，并在末尾输出 `channel_result` 与 `done` 事件。

渠道号写在 APK Signing Block 中，不会破坏 V2/V3 签名；写入后不得再修改、重新签名或对齐 APK。启用 V4 时原 `.idsig` 会失效，需要重新生成。

#### Android 端接入

运行时读取渠道号需要引入 Walle library。若同时使用 Walle Gradle 插件生成渠道包，再配置 plugin；Shellsmith 已经负责写渠道，业务工程只需要 library 即可读取。

根目录 `build.gradle`：

```gradle
buildscript {
    dependencies {
        classpath 'com.meituan.android.walle:plugin:1.1.7'
    }
}
```

App 模块 `build.gradle`：

```gradle
apply plugin: 'walle'

dependencies {
    implementation 'com.meituan.android.walle:library:1.1.7'
}
```

读取渠道：

```java
String channel = WalleChannelReader.getChannel(Utils.getApp(), "default");
```

`Utils.getApp()` 是 AndroidUtilCode 提供的 Application 上下文；其他工程直接传入 `Application` 或 `Context`。没有写入渠道时返回第二个参数 `default`。Walle 1.1.7 从 APK Signing Block 读取渠道，因此输入 APK 必须保持 V2/V3 签名。

### CLI 配置文件

CLI 人工配置建议固定命名为 `shield-cli.toml`，与 GUI 自动维护的 `config.toml` 完全独立。当前格式版本为 `1`：

```toml
schema_version = 1

[protect]
input = "input.apk"
output = "build/protected.apk"
environment_policy = "compatible"
profile = "balanced"
ai_resistance = "balanced"

[sign]
input = "build/protected.apk"
output = "build/protected-signed.apk"
keystore = "release.jks"
key_alias = "release"
keystore_type = "jks"
v1 = true
v2 = true
v3 = true
v4 = false

[channel]
input = "build/protected-signed.apk"
channels_file = "channels.txt"
output_dir = "build/channels"
force = false
```

`[channel]` 中的所有字段都可以被同名命令行参数覆盖，不包含任何密码或密钥材料。

配置中的相对路径以配置文件所在目录为基准。命令行参数优先于配置文件：

```bash
shield --config shield-cli.toml protect
MOCIKA_SHIELD_KS_PASS='keystore密码' shield --config shield-cli.toml sign
shield --config shield-cli.toml protect -i another.apk -o another-protected.apk
```

配置文件不接受密码字段，密码只能通过环境变量或当前命令参数提供；CLI 不会把密码写入进度、错误或调试输出。

### 机器可读输出与退出码

`protect`、`sign` 增加 `--json` 后，每行输出一个独立 JSON 事件，事件类型固定为 `progress`、`done` 或 `error`。原有 `--json-progress` 继续作为 `protect --json` 的兼容别名。

- 成功退出码为 `0`，并以 `done` 事件结束。
- 参数、配置、加固、对齐或签名失败的退出码为 `1`。
- JSON 模式下错误写入标准输出的 `error` 事件；普通模式错误写入标准错误。
- 调试日志不会混入 JSON 标准输出。

### 完整流程

加固完成后 APK 未签名，需手动签名后才能安装：

```bash
# 1. 加固
shield protect -i input.apk -o protected.apk

# 2. 签名（无需额外执行 zipalign）
MOCIKA_SHIELD_KS_PASS='keystore密码' \
shield sign -i protected.apk -o protected-signed.apk \
  --ks keystore.jks --key-alias alias

# 3. 安装
adb install -r protected-signed.apk
```

### 查看帮助 / 版本

```bash
shield --help
shield --version
```

---

## 验证加固结果

```bash
# 查看 DEX 与 Native 库条目；壳库可能使用任务生成的别名
unzip -l protected.apk | grep -E 'lib/|classes.*\.dex'
```

应看到：

- `lib/<abi>/*.so` — 输出所需 ABI 的业务库与壳库；壳库文件名不应假定固定为 `libmocikashield.so`
- `classes.dex` — 壳 DEX，末尾追加加密载荷；静态工具不展示载荷不代表载荷无法被发现或提取

条目存在只能验证结构，不能代替签名验证与设备安装、启动测试。

```bash
# 对比体积（压缩、方法保护和附加运行时均会影响最终大小）
ls -lh input.apk protected.apk
```

---

## 常见问题

### 找不到 apktool.jar / resources.zip

- **发布包**：jar 已内置，确保发布包目录结构完整（`lib/`、`resources/` 在 `bin/` 同级父目录下）
- **开发环境**：先执行 `make build-stub`，jar 在项目根 `tools/` 目录下

### 加固后 APK 崩溃

1. 查看日志：
   ```bash
   adb logcat | grep -E "AndroidRuntime|ax|dx|lx|rx|e[1-4]"
   ```

   当前壳层日志 tag 已做弱特征化处理，常见 tag 为 `ax`（StubApp）、`dx`（DEX 注入）、`lx`（Ld）、`rx`（ARouterCompat）。

2. 确认未用未签名 APK 加固（必须先签名再加固）：
   ```bash
   java -jar apksigner.jar verify input.apk
   ```

   `apksigner verify` 退出码为 `0` 表示 APK 已签名；V2/V3/V4 签名不一定会在 `META-INF/` 下留下证书文件。

3. 确认设备架构与注入的 so 匹配：
   ```bash
   unzip -l protected.apk | grep libmocikashield.so
   adb shell getprop ro.product.cpu.abi
   ```

4. 标准模式按 Android 5.0（API 21）及以上设计：API 21、23 已通过官方 ARM64 模拟器回归，Android 6.0 工控设备已验证首次安装、清除数据、覆盖安装、多 DEX、Native 库和主要业务功能；Android 4.4（API 19～20）须选择“Android 4.4 工控兼容”模式，当前已验证 Android 4.4.2 `armeabi-v7a`/NEON 工控设备

### 能否重复加固？

不可以。GUI 会在选择文件时提示，核心加固入口也会在解包和创建输出前再次检测，因此 GUI 和 CLI 都无法对已加固 APK 重复操作。请始终使用原始未加固的 APK。

### 为什么证书页保存后其他页面会立即生效？

GUI 只维护一份全局证书状态。证书页保存、删除或切换默认证书后，会同时更新内存状态和本地 `shield.db`，加固页、签名页会立即复用最新证书列表。

### 反馈问题时需要提供什么？

如果需要在 GitHub issue 中反馈加固、签名或环境检测问题，建议直接在 **设置 → 问题反馈** 中提交：填写表单后 Bug 反馈的诊断信息会自动附带，发送前可以预览反馈正文与诊断信息。诊断信息只包含版本、平台、Java 状态、工具状态和配置/数据目录可用性，不包含 APK 路径、证书路径、密码或完整用户目录。服务端不可用时，软件会提供在浏览器打开预填 issue 页面的入口。

### 加固后为什么体积反而变小？

DEX 文件经 Zstd 压缩后体积通常会明显减小。新产物统一使用单层压缩，`high` 的其他保护策略保持有效；运行时仍兼容已有的多层载荷。实际体积和启动耗时应以目标 APK/设备实测为准。

---

## 性能参考

典型压缩率（Zstd level 19）：

| 文件 | 原始大小 | 压缩后 | 压缩率 |
|------|---------|--------|--------|
| classes.dex | 30 MB | 4.2 MB | 14% |
| classes2.dex | 12 MB | 3.7 MB | 30% |
| classes3.dex | 6.7 MB | 1.9 MB | 29% |

- 首次启动额外耗时：取决于载荷大小、解密解压、方法保护与缓存策略，必须用目标设备实测
- 运行时内存开销：随载荷与解释器方法数量变化，需对照测量 PSS 和峰值内存

## 内部候选与高级接入

### 必须内存加载的内部候选

显式使用 `--resources shield-stub/build/outputs/resources/resources-memory-required.zip` 可验证必须内存加载；BYOS 分别使用 `resources-byos-memory-required.zip` 或 `resources-byos-play-memory-required.zip`，其他取钥与签名参数沿用原配置。输入 APK 自身的 `minSdkVersion` 必须至少为 31，工具不自动提升原应用最低系统。候选默认关闭，仅供具备性能和兼容验证条件的 APK 内部测试，不作为 AAB、旧系统或所有厂商设备的兼容承诺。

必须内存模式在预算不足、认证失败或组件工厂缺失时失败关闭，不生成文件 DEX；启动前清理工具自管的旧 DEX 缓存。取钥失败或内存启动中断后，下次仍可重新尝试内存加载，不切换到文件回退。普通标准运行时继续保留原兼容行为。

内存加载不等于防内存提取或防 Hook，已解密的业务 SO 仍有文件路径。历史样本的短时采样显示内存占用明显增加，尚未完成长期性能门禁。候选资源不含 Frida/Gadget，动态测试只在独立诊断包中执行。

### BYOS 业务 SO 内存候选

`make build-byos` 同时生成配套的 SO 内存候选，仍需显式选择使用；也可从必须内存 DEX 资源重新生成：

```bash
python3 scripts/prepare-native-memory-resources.py \
  shield-stub/build/outputs/resources/resources-byos-memory-required.zip \
  shield-stub/build/outputs/resources/resources-byos-native-memory-required.zip \
  --sdk "$ANDROID_HOME" --ndk "$ANDROID_HOME/ndk/29.0.14206865"
```

加固时显式传入该资源并使用 `--profile strict`。它要求输入 APK 最低 API 至少为 31、必须内存 DEX、PSO4 和包外密钥，旧核心会拒绝其资源协议 4。USB 离线预置使用 `resources-memory-required.zip` 生成候选，并在加固时配置 `--offline-key-output`，详见[离线预置说明](design/offline-key-provisioning.md)。缺少 BYOS 或 USB 配置时拒绝构建，不能降为包内恢复密钥。所选业务库按需认证解密，经密封 memfd 和 NDK `android_dlopen_ext` 加载；不生成业务 SO 明文缓存，也不在失败后转为文件加载。APK 中未选择保护的库和公开加载桥仍按正常方式打包。

缺失 SONAME 时仅在布局可安全扩展的 ELF 中补齐，已有 SONAME 必须与库文件名一致；不满足布局约束或存在受保护依赖环时拒绝。DEX 路径表字段属于非 SDK 接口，平台不可用时失败关闭，因此此模式默认关闭，仍是 APK 内部候选，不能视为所有系统、厂商、插件或动态特性交付的兼容承诺。Java `System.loadLibrary` 路径已验证；自行按绝对路径 `System.load` 的 SDK 需单独验收。

BYOS 继续决定启动取钥的批准与撤销；已放行进程的即时撤销和业务接口授权不能由本地返回值保证。内存中的代码仍可被已控制进程读取，Java 返回值也可能被 Hook；涉及付费、权限或请求是否合法的最终判断必须接入业务后端。

`make test-native-memory` 运行 ELF 与资源协议检查。设备检查可运行 `python3 tests/scripts/check-native-memory-loader.py --serial <设备序列号> --sdk <SDK目录> --ndk <NDK目录>`；它使用真实加载器源码及 NDK 桥，覆盖直接缓冲区、错误注入、业务类归属、缺失 SONAME、依赖和并发 JNI，并只安装独立临时测试包。完整 BYOS 和业务验证仍需自己的隔离授权策略及测试应用。

### BYOS HTTPS 证书信任

桌面端与 CLI 的连接检查、DEX 及资源注册共用系统证书信任库。企业私有 CA 需先按平台方式配置信任；Linux 需安装系统 CA 证书包。证书链、有效期、主机名仍须匹配，注册不跟随重定向，不提供 HTTP 或跳过验证的回退。命令行的 `SSL_CERT_FILE` / `SSL_CERT_DIR` 可用于隔离测试信任库。

Android 设备使用自己的证书信任策略。构建机信任私有 CA 不会自动使 APK 信任它；联调 APK 如需专用 CA，必须显式限定测试域名，不能把测试 CA 或跳过验证代码放入正式运行时资源。

### PVM2 关键方法与验收报告

类前缀选择可以继续使用，也可以通过 `--pvm2-required-methods methods.tsv` 单独指定必保方法。UTF-8 清单允许空行和 `#` 注释，模块名与签名之间使用一个制表符：

```text
base	Lcom/acme/license/Verifier;->verify([B)Z
feature_rules	Lcom/acme/rules/Calculator;->score(II)I
```

普通 APK 的模块名为 `base`；AAB 填实际模块名。方法签名必须与待处理 DEX 一致（包括 R8 后名称、参数及返回类型），示例不能直接代替项目清单。重复、格式错误、模块/方法未命中、不能转换或产物核验失败都会终止。清单与类前缀取并集，必保方法必须全部通过，其他方法的跳过原因保留在报告中。

```bash
shield protect --input input.apk --output protected.apk \
  --xop-pvm2-packer tools/xop-pvm2-packer.jar \
  --pvm2-required-methods methods.tsv
```

`protect-aab` 接受同一参数，其他 AAB 签名/工具参数保持原用法。GUI 在 PVM2 设置中选择“关键方法清单”。API19 兼容资源仍不支持 PVM2。

需调整 SO 选择范围时，使用 `--native-so-force-include`，具体边界和跳过原因见 [SO 强制纳入与跳过原因](native-so.md#强制纳入与跳过原因)。

启用 PVM2 的成功输出旁会生成 `protected.apk.protection.json` 或 `protected.aab.protection.json`。统计分别展示转换成功率、选中方法覆盖率、原始指令字节覆盖率和必保方法覆盖率；未声明必保方法时该指标为 `null`，不记为 100%。这些百分比仅针对选择范围，不代表整个应用。报告包含逐方法原因、最终索引与产物摘要，不包含密钥或明文镜像，也不进入安装包。

未转换的普通方法还会记录 `admission`：原兼容排除原因、桥接/合成标志、生成类名规则、直接协程父类、寄存器数、异常区数和指令计数。成功报告与 `pvm2-failure-*.json` 都保留这些本地事实，用于区分对象状态、调用、异常、协程及寄存器限制；它们不代表方法已获支持，也不进入可分享诊断摘要。初始化器和无代码方法仍直接查看原有原因分类。

选择范围在兼容性过滤**之前**统计。UI、导航和 Android 组件中的普通方法不再因包含字段、方法调用、数组元素或同步块而被叶子方法白名单整批排除；它们与普通业务类共用编译器，逐指令校验后再决定是否转换。跳板保留原声明、访问标志、参数与接收者，虚方法分派仍由 ART 完成。父类调用保留声明类的直接父类信息，接口默认实现单独按原接口调用，不能由接收者的动态类型推断。

这一路径支持经回归验证的字段读写、对象创建、静态/虚拟/接口/直接/父类调用、数组元素、空值调用、异常捕获与 finally、同步块。空值本身不再作为静态拒绝条件，运行时在原调用位置抛出并派发 `NullPointerException`。方法仍受支持指令、32 个寄存器（含编译临时寄存器）、4096 个 DEX 代码单元、编译后代码 65535 字节、分支偏移和异常表映射等边界约束；不是任意方法都能转换。标准 UTF-8 字符串保留内嵌空字符、补充平面字符及驻留身份；孤立 UTF-16 代理项明确拒绝，不能静默替换。

数据、资源和媒体框架的专用兼容规则仍仅放行不访问外部状态、不调用其他方法的独立叶子方法。构造器、静态初始化器、生成桥接/合成方法、组件中的声明同步方法及 `hashCode/finalize` 等特殊对象契约仍保留。同步块已支持不代表所有声明同步方法都已开放。跳过项始终计入覆盖率分母，并保留实际分类。

数据目录中的值转换方法另可进入共用编译器：参数和返回仅为基本类型、一维基本类型数组或 String，引用仅限受检标准库；字段只允许读取 `Locale.ROOT` 和 UTF-8 字符集常量。业务字段、业务方法调用、平台资源对象及同步块仍走原兼容限制。该检查只确认当前方法边界，不推断完整调用链的纯度，也不跳过编译器的逐指令、寄存器及产物核验。请求签名等方法因此不会仅因放在 `data/http` 目录就整批失去保护。

精确必保清单同样受方法兼容检查约束，必保项被排除时任务失败，不会自动降级。所有候选都不可转换时仍返回 `PVM2_ZERO_METHODS`。本轮镜像协议为 v9，需要使用配套打包器和运行时重新加固；旧运行时拒绝新镜像，新运行时继续读取旧协议。覆盖报告只证明选择范围内的产物转换，不代表全部关键业务或全部运行路径已验收。

兼容排除的本地原因带有首个阻断条件，例如 `ui_runtime_glue:virtual_contract`；脱敏摘要分别统计特殊对象方法或虚方法契约未验证、同步方法及叶子方法白名单之外的指令，并兼容旧打包器返回的异常区排除原因。它们表示准入限制，不能据此认定方法一定是生命周期回调。旧报告没有细分信息时仍按原分类展示，不能反推具体方法体。基础预检通过也不代表 PVM2 方法覆盖已经通过。

只有一条 `return` 的参数透传方法同样可转换，包括对象、数组及基本类型/宽值。PVM2 重建完整方法体，不再沿用旧式原地回填的最小字节数限制；最终跳板与加密镜像仍必须通过产物校验。

严格模式的 70% 转换成功率门槛保持原口径：类兼容预筛排除项不算编译尝试，媒体准入失败仍计入。该指标与完整选择范围覆盖率分别报告；例如 1 个计算方法转换、1 个界面回调保留时，转换成功率可以为 100%，选中方法覆盖率仍只有 50%。

使用 `shield sign` 或 GUI 自动签名时，公共签名流程会重新比对 DEX 并更新最终文件摘要。另用外部签名工具会改变文件摘要，原报告不再对应签名后的文件。报告为本地构建记录，不是不可伪造的安全认证。新能力要求从当前源码重建的 Packer（`make build-pvm2`），旧 JAR 即使镜像版本相同也会被明确拒绝。

### Native VMP 构建证据与通用接入

有 C/C++ 源码的项目先按 [Native VMP SDK](../native-vmp/README.md) 接入业务构建，再用
`--native-vmp-evidence native-evidence.tsv` 将链接报告与待加固库绑定。该参数不会对已有
第三方二进制补做虚拟化。UTF-8 清单每行两列，中间为真实制表符：

```text
base/lib/arm64-v8a/libbusiness.so	build/arm64-v8a/libbusiness.so.native-vmp.json
feature_rules/lib/x86_64/librules.so	build/x86_64/librules.so.native-vmp.json
```

APK 只填 `base`，AAB 填实际模块；不同 ABI 各用对应报告。报告路径相对清单目录解析，
也可用绝对路径。要求 SDK schema 2 链接报告，旧报告需要重新生成。重复/缺失条目、
错误 ABI、修改过的库和排除必验 ABI 均会终止。

```bash
shield protect --input input.apk --output protected.apk \
  --native-vmp-evidence native-evidence.tsv
```

APK 的 `shield-cli.toml` 可在 `[protect]` 设置 `native_vmp_evidence`，相对配置路径基于
配置文件目录。`protect-aab --engine mocika` 同样接受此参数；多模块仍要求既有 strict、
PVM2 与模块覆盖条件。GUI 的 APK/AAB 页均提供“Native 构建证据清单（可选）”选择入口。
普通 APK 可只核验 Native 证据而不启用 PVM2；叠加 PSO4 时沿用 strict + PVM2 配置。

统一 `.protection.json` 的 `native_vmp` 记录输入、输出库及构建报告摘要。PSO4 改写库时
必须通过完整还原核验，并绑定密钥表摘要。后续打包、AAB 重组和 Shellsmith 签名重新比对
这些产物。清单以外的库不算 Native VMP 覆盖；构建核验成功仍保留
`execution=not_recorded`，设备执行结果须独立验证。

兼容性、业务和设备验收按[回归测试清单](process/test-checklist.md)执行；Native 语义边界以 [SDK 说明](../native-vmp/README.md)为准。

### 自动离线项目身份

首次加固时，Shellsmith 按“应用包名 + 运行时绑定证书 SHA-256”自动创建本机项目种子。
以后 GUI、CLI 和 AAB 加固自动复用这个身份，每次构建再用独立随机盐和 HKDF-SHA256
派生构建材料，用于既有 DEX、资源、SO 与 PVM2 保护链路。无需联网、选择密钥文件或
给手机导入激活资料。APK 的 `.protection.json` 会记录公开项目身份、构建盐和交付模式，
不记录项目种子。LLVM Native VMP 仍需上述源码接入，不会因为有项目身份而自动覆盖预编译 SO。

在“设置 → 项目专属保护”可以查看项目身份与证书，并导出或恢复备份。
种子按既有 `enc:v1` 方案存入应用数据目录的 `shield.db`，不写入源码仓库；macOS 默认路径为
`~/Library/Application Support/dev.mocika.shield-gui/`。并发首次加固只创建一个身份，损坏记录会
终止构建，不会悄悄生成替代种子。同身份的有效备份可修复损坏密文；无法识别身份的记录
仍会拒绝覆盖。换电脑后，先恢复备份即可沿用同一身份。
备份包含私有种子，不能公开或提交到 Git；导出拒绝覆盖已有文件，恢复拒绝覆盖同一包名和
证书下的不同身份。存储加密沿用本地账户/路径派生机制，不抵抗已控制电脑账户的攻击者。

默认采用“手机安装即用”的交付方式：独立项目种子不随 APK 分发，但运行所需的派生材料
仍有包内恢复路径。项目隔离与每次构建变化不代表 APK 不可静态还原，也不代表全部方法
已虚拟化；覆盖和抗还原效果仍需按每个实际产物核验。

需要不依赖后端的包外密钥时，可显式使用 `--offline-key-output /安全目录/device-key.private.json`，
或填写 GUI APK 保护设置中的 USB 离线预置记录路径。此时每台设备安装或更新到新构建后都要由管理员
通过 USB 配置对应密钥；密钥记录不能随 APK 分发。使用方法及安全边界见
[USB 受控预置离线取钥](design/offline-key-provisioning.md)。

## PAS2 资源与路由保护

- 严格模式默认处理被 Java 或业务 ELF 引用、且可安全代理读取的 `assets/` 文件；每个文件按 1 MiB 分片，每片独立 AES-GCM 认证。
- 加固端把常见 `AssetManager.open(String[, int])` 与 `openFd(String)` 调用改写到 Shellsmith 单 Stub。`openFd` 会先完成逐片认证，再原子写入按 APK 版本隔离的应用私有缓存并返回只读描述符，因此经该描述符进行随机读取或 mmap 仍可使用。
- DEX 字符串池中的精确路径和目录前缀都会参与选择，因此 `"voices/" + name` 这类常见动态拼接可覆盖该目录下的安全文件。
- 加固端还会有界扫描业务 ELF 中的静态资源路径，并生成经过认证的 Native 索引。被改写的 `Context.getAssets()` / `Resources.getAssets()` 会返回加入应用私有明文 ZIP overlay 的 `AssetManager`，覆盖常见 Java→JNI→`AAssetManager_open/openFileDescriptor` 交接路径。
- 每次构建使用独立密钥并绑定应用签名；APK 内不保留明文 assets 路径索引。
- DEX/JAR/APK/AAB、`.so`、数据库、字体和模型仍默认跳过；它们常由平台加载器、数据库引擎或第三方 mmap 路径直接消费，强制代理会降低兼容性。音视频可在检测到受支持读取路径时进入 PAS2，但必须用真实播放器回归 seek、并发和后台恢复。
- packer 报告会把跳过项拆成扩展名策略、未出现在静态引用集合和 `dexopt/` 三类；这些统计只用于审计，不会把无法确认读取方式的文件强行纳入 PAS2。模型（`.onnx`、`.tflite`）是否移出跳过清单，必须先确认业务使用 `AssetManager.open`/`openFd` 或显式的受支持读取适配，再做真机回归。

### 访问与格式边界

- 不 Hook 系统 `AssetManager`；只改写当前 DEX 中可静态识别的 `open`/`openFd`/`getAssets` 调用。
- 无法从 DEX 或 ELF 静态字符串推导出路径/目录前缀的完全动态路径、反射调用、启动前缓存的 `AssetManager`、直接文件系统路径以及第三方自建资源容器不会被伪装成已覆盖。未进入 PAS2 选择集的文件保持原样。
- 不加密 Android 安装、资源索引、主题、布局或系统启动阶段必须直接访问的文件。
- 不把明文长期释放到公共存储；确需临时文件时只能使用应用私有目录并定义清理策略。
- 不复用 DEXB 表示资源载荷；资源格式必须独立版本化并失败关闭。

普通 APK 对未覆盖读取方式保持原资源并报告跳过；AAB dynamic-feature/Asset Pack assets 必须全部完成保护才写回，不能输出半保护包。路由索引通过 `--protect-route-assets` 显式启用，`.rtap` 读取及设备回归要求见前文和[测试清单](process/test-checklist.md)。

## 运行时界面保护

这些选项默认关闭，APK/AAB 的 GUI 与 CLI 共用核心策略。

```bash
shield protect --input input.apk --output protected.apk \
  --secure-screen --adb-policy report --runtime-recheck \
  --screen-exempt-activities com.example.ShareActivity \
  --obfuscate-resource-names --resource-name-keep share_button
```

开发源码时应显式指定本次构建的 `--resources shield-stub/build/outputs/resources/resources.zip`，避免自动发现本机已安装的旧资源包。窗口/资源改写需要 Java 17 与新版内置 Packer，可用 `--ui-packer` 指定。无需同时启用 PVM2。

CLI 配置示例（`shield-cli.toml`）：

```toml
schema_version = 1
[protect]
input = "input.apk"
output = "protected.apk"

[protect.runtime_ui]
secure_screen = true
screen_exempt_activities = ["com.example.ShareActivity"]
adb_policy = "report"
runtime_recheck = true
obfuscate_resource_names = true
resource_name_keep = ["share_button"]
```

`--secure-screen=false` 等显式布尔值覆盖配置；关闭功能会清除配置中对应的例外名单。名单必须使用完整 Activity 类名或单个资源条目名，不支持通配符。

### 实际覆盖

- **防截图**：在 Activity 创建、启动和恢复阶段设置 `FLAG_SECURE`。改写已确认类型的 `Dialog.show()`、平台 `AlertDialog.Builder.show()` 和 `Window.clearFlags/setFlags/setAttributes` 调用。跨 DEX 解析应用子类；保留 `invoke-super`，保留 Builder/窗口的虚分派。Builder 返回后设置标记，未接管系统 Builder 实现。
- **窗口例外**：按窗口 Context 中 Activity 的完整类名匹配。找不到所属 Activity 的窗口默认保护；例外仅停止额外施加标记，不移除业务自身的安全标记。
- **ADB**：`off` 不读取；`report` 记录状态、不因此拒绝运行；`block` 对开启或未知状态拒绝运行。启动检查在业务 DEX 加载之前，进入前台立即检查，前台每 5 秒复查，并监听设置变化。拒绝后结束当前业务进程。
- **环境复查**：复用现有 Native 反调试/Root 策略，只在前台周期执行，不反复计算大文件完整性。`compatible` 仍不因 Root 单独拒绝，`strict` 保持原行为。`gmain/gdbus` 通用线程名改为辅助信号。
- **资源名称**：只改资源表中 `id` 独占的 key，保持数值 ID、类型和值。保留实际 DEX 字符串常量、指定名称、共享 key 和共享偏移；清除字符串池排序标记。UTF-8/UTF-16 均校验边界。稀疏/压缩条目、动态包、overlay 和未知块暂不处理。

资源名称第一版有意保守：原包包含 **任意 Native SO 或 assets 文件**，或者出现动态资源查名/代码加载特征时，整包跳过名称改写，并报告原因。不是只看开关就声称保护生效。AAB 暂不支持资源名称混淆，开启时明确拒绝；其余运行时功能覆盖 base 和已暂存的 feature DEX。Xop 独立壳不支持这组开关，也明确拒绝。

进度事件包含生效策略、窗口改写数量、未确认的同名调用数量、资源改名/保留/跳过数量与原因。CLI `--json` 和 GUI 共用这些事件；不向 APK 写入原名映射。旧 Runtime 未声明 `runtime_ui=true` 时，禁止开启运行时功能。

### 防护边界

`FLAG_SECURE` 不隐藏视图树、按钮文字、接口返回内容，也不阻止 `adb input`。没有把开启无障碍当作攻击，更没有禁用 TalkBack。USB 调试开关不是连接状态；API 30 起的无线调试读取 AOSP 隐藏设置，部分 ROM 无法读取时明确为未知，因此应先用 `report` 回归后再选 `block`。

反射/Native 调用、无法解析继承链的第三方 Builder、自建 WindowManager 窗口、系统修改和 Hook 绕过不属于完整覆盖。前台复查也不保证检测到改名或隐藏的注入。客户端保护不能阻止所有运行时观察，不能替代服务端鉴权、数据最小化与接口风控。

回归入口为 `bash tests/scripts/check-ui-packer.sh` 与 `bash tests/scripts/run-runtime-ui-e2e.sh`；构建后按目标设备验证窗口例外、ADB 策略、旋转、多窗口、TalkBack 和录屏，不能仅凭黑色截图判断所有 ROM 已覆盖。
