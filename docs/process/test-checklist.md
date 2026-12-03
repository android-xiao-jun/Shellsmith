# 回归测试清单

本文档记录发布前和关键改动后的手动回归检查项。自动化测试不能覆盖桌面安装包、系统 Java 环境、真实 APK 安装启动等场景时，按本清单补足验证。

## 保护能力升级的旧产物兼容检查

升级资源保护、运行时检测、密钥授权或相关构建链前，先记录受影响的已发布版本和兼容契约，包括包内格式、签名身份、缓存、业务数据、服务接口与授权策略。按实际受影响范围选择已签名且未经重新加固的历史测试产物，记录产物摘要、构建配置和验证环境。Android 优先覆盖离线、BYOS、严格资源保护，以及改动涉及的旧系统或 AAB split。iOS 使用已有签名 IPA，涉及扩展、App Group 或 Keychain 时包含对应样本。

| 场景 | 验收条件 |
|---|---|
| 旧包原样运行 | 更新测试服务、配置或密钥后端后，旧包冷启动、缓存启动和关键资源读取仍符合旧契约。BYOS 旧 token 使用原协议、授权策略快照及原 IKM，分别验证批准设备可取钥、已撤销设备仍被拒绝。新增资源授权或检测要求仅应用于显式启用的产物。 |
| 旧包覆盖升级 | 从原始输入或源码构建新版本，保留应用身份和目标分发渠道所需的签名关系。在已有数据的旧包上覆盖安装，检查首次启动、二次启动、前后台切换、历史数据和关键业务。新缓存使用独立身份，缓存重建只处理可再生成的内容。 |
| 新工具沿用既有配置 | 用旧配置重新加固原始输入，测试原有保护路径；启用新能力的产物额外验证资源格式、授权失败、检测误报和业务隔离。必须保护的资源遇到认证或授权失败时拒绝读取。 |
| 故障恢复 | 演练服务或策略回滚，验证已发放的旧、新产物仍有可用的对应服务。客户端已分发时，用符合平台升级规则的修复版本验证恢复并保留业务数据。 |

每次改动记录受影响的兼容项、已通过项和待验证项。已声明支持范围内的历史产物出现启动失败、旧授权行为变化或业务数据丢失时，阻止发布受影响的能力。设备或分发渠道缺席时保留待验证状态。设备选择和生命周期覆盖复用[兼容性矩阵](test-checklist.md#兼容性矩阵)。

资源保护、BYOS 与运行时响应的现行契约和部署要求见[业务资源保护协议](../design/protected-resource-protocol.md)。

## 自动端到端加固回归

修改加固、签名、Manifest、DEXB、壳资源或 ZIP 对齐链路后执行：

```bash
make build-stub
bash tests/scripts/run-protect-e2e.sh
```

脚本使用项目自有最小 Android 测试夹具，验证从源码 APK 到已签名加固产物的完整无设备链路。手动触发完整 CI 时，“Android 壳构建”任务也会执行该测试。

脚本末尾同时验证渠道包写入：在已签名产物上批量生成 `oppo`、`vivo` 两个渠道包，逐个执行 `apksigner verify`、`shield channel get` 和 `unzip -t`，并确认源 APK 未被修改。修改 `crates/shield-core/src/channel.rs` 或 CLI `channel` 命令后必须重新执行。

连接测试设备后执行以下命令，分别启动未加固双 DEX 基线，并以同一签名覆盖安装加固包。加固包需连续启动两次，覆盖首次解密和缓存命中路径；每次都必须观察到 `Application`、`Activity` 和 `classes2.dex` 中 `SecondaryMarker` 的成功标记：

```bash
ANDROID_SERIAL=目标设备序列号 RUN_DEVICE_TEST=1 PVM2_STRICT_TEST=1 \
  bash tests/scripts/run-protect-e2e.sh
```

存在多台在线设备时必须设置 `ANDROID_SERIAL`，脚本不会随机选择设备。候选版设备矩阵使用 `tests/scripts/run-device-matrix.sh`。脚本可盘点设备、以 `MATRIX_PVM2_STRICT_TEST=1` 逐设备执行 strict APK E2E，或安装 bundletool 生成的 APKS split，并可用 `MATRIX_REQUIRED_APIS/ABIS/VENDORS` 对缺失格子失败关闭；报告不保存 adb serial。dynamic-feature 必须执行功能代码探针，install-time Asset Pack 必须执行 PAS2 解密读取探针，不能只以 base 进程存活标记通过。

PVM2 方法准入、跳板或异常语义调整后，还需运行 Java/D8 到 ART 的语义回归（JDK 17、SDK 35、Build Tools 35.0.0，以及已构建的 CLI、打包器和标准壳）：

```bash
ANDROID_SDK_ROOT=/本机/Android/sdk \
  python3 tests/scripts/check-pvm2-art.py --serial 目标设备序列号
```

该脚本自建测试 APK 和证书，核验 46 个转换方法；min API 23 时总计 53 个方法，min API 26 时为 52 个。覆盖继承/接口分派、D8 桥接、私有方法反射、引用身份、整数边界、捕获顺序、重抛与 `finally`。每次启动以独立标记确认 525 项断言；执行未加固基线、加固首次启动、再次启动、覆盖安装及基线恢复。省略 `--serial` 仅构建并检查产物；指定设备时只安装测试包，不卸载应用或清除设备日志。默认保留合法空资源表，`--without-resource-table` 补测完全无资源表的 APK。结果写入 `target/pvm2-art-checks/result.json`，模拟器通过不能代替厂商真机验收。

修改发布版 Native 日志、PVM2 格式或抗分析策略后，还需执行 [静态恢复回归](../evidence/README.md#静态恢复回归)。发布产物使用 `--require-private-diagnostics` 检查四 ABI，完整保留“包内材料仍可恢复”的检查结果；不得将工具错误计为防护有效。`make test-pvm2-runtime` 同时验证开发/发布模式下的 Native 语义和诊断收敛，生产 `NDEBUG` 不关闭测试断言。

修改路由注册或路由 assets 保护后，执行 `python3 tests/scripts/check-therouter-compat.py --serial 目标设备序列号`（脚本默认启用 `--protect-route-assets`，并断言产物只含 `.rtap`、不含明文 `.txt`）（同上 JDK/SDK/CLI 前置条件）。脚本模拟编译期注册和运行时索引协议，分别验证未加固、首次和缓存启动中的服务、路由、参数注入与 PVM2 调用，并确认未知注册模式被拒绝；不覆盖已有同名测试包，结束后卸载本次样本。省略设备仅检查产物。真实业务仍需补测页面跳转与框架初始化时序。

编译期注册的准入依据是 [TheRouter 上游插件](https://github.com/HuolalaTech/hll-wp-therouter-android/blob/dev/buildSrc/src/main/java/com/therouter/plugin/AddCodeVisitor.java) 写入的 `asm=true`：当前仅确认标准注入类的单静态布尔字段布局，允许无初始化器或仅 `return-void` 的空初始化器；其他布局继续要求已支持的运行时索引，不按类名猜测已注册。1.2.4、1.4.0-rc1 注入类的 D8/R8 转换共 8 组标记检查通过；模拟协议整包在 Android 15/arm64 真机的两条路径共 6 次启动通过，不代表任意 TheRouter 版本或任意项目均已验证。

AAB 候选版必须验证：`bundletool validate` 通过、APKS 包含预期 base/ABI/功能或 Asset Pack split、安装后进程保持运行，并在日志中观察到 PVM2 功能代码、PAS2 资源和业务 `.so` 探针。当前本机证据覆盖 API 35/Android 15 与 API 36/Android 16 的 arm64 install-time 组合；Google Play 内测和 Play App Signing 仍是独立门禁。

## 使用时机

- 发布 `rc` 或稳定版本前
- 修改加固、签名、证书管理、Java 环境检测、APK 对齐逻辑后
- 修改 Tauri 打包配置、内置资源、发布脚本后
- 修复用户反馈的安装、签名、加固失败问题后

## 基础环境

| 项 | 检查点 |
|----|--------|
| Java | 已安装 JDK 8+，`java`、`keytool` 可执行 |
| Android 工具 | 发布包内置 `apktool.jar`、`apksigner.jar`、`resources.zip` |
| 测试 APK | 使用自己拥有合法权利、可安装启动的已签名 APK |
| 测试证书 | 使用测试 keystore / p12，不使用生产证书 |
| 发布包 | 优先使用 GitHub Release 下载的安装包验证，不只验证本地裸二进制 |

Java 兼容下限调整或内置 JAR 升级后，必须使用真实 JDK 8 完成 `apktool` 解包/回编、PKCS12 创建、APK 签名及 v1/v2/v3 校验；源码和 Android 壳构建仍使用 JDK 17。

## GUI 基础检查

- 应用能正常启动，不出现白屏或资源缺失
- 关于页显示版本号、构建 hash、构建日期
- 关于页点击“重新检测环境”后，加固与签名页的 Java 阻断提示随之更新
- 设置页能切换主题和语言，重启后配置仍然保留
- 侧边栏展开、折叠、页面切换无明显布局跳动

## 证书管理

中文 Alias / Java 编码链路改动后，执行真实 JDK 回归（不放入每次 PR 的重型 CI）。使用临时测试证书，不使用生产私钥。测试要求显式提供自有 APK 与签名工具：

```bash
SHIELD_TEST_APK="/绝对路径/测试.apk" \
SHIELD_TEST_APKSIGNER="$PWD/tools/apksigner.jar" \
cargo test -p mocika-shield 中文证书真实 -- --ignored --nocapture
```

按需为该命令设置 `PATH="指定JDK/bin:$PATH"` 选择 Java 8/17；再以进程级 `JAVA_TOOL_OPTIONS='-Dfile.encoding=GBK -Dsun.stdout.encoding=GBK -Dsun.stderr.encoding=GBK -Dstdout.encoding=GBK -Dstderr.encoding=GBK'` 重跑。覆盖 JKS/PKCS12、英文/中文/混合 Alias、中文含空格路径、创建、识别、导入、保存后重新打开数据库、签名与证书指纹一致性。非 UTF-8 模拟不能替代 Windows 原生验证。

已有乱码 Alias 不自动修复或猜测，须使用原 keystore 重新识别/导入，不重建用户密钥。编码约定与排查步骤见[中文证书 Alias 与 Java 编码](../ops/troubleshooting.md#中文证书-alias-与-java-编码)。

- 导入已有 `jks` / `p12` 证书成功
- 导入证书时错误密码会失败，并显示可理解的错误信息
- 创建新证书成功，默认类型为 PKCS12
- 创建证书时 Keystore 密码不足 6 位会明确提示
- Key 密码留空时使用 Keystore 密码；填写时不足 6 位会明确提示
- PKCS12 Alias 使用大写输入时可校验通过，并保存 keystore 实际返回的 Alias
- 证书可设为默认，重启后默认项仍然正确
- 删除证书后，签名页和加固页不会继续使用已删除证书
- 证书列表不展示密码明文，日志和错误信息不包含密码明文

## 签名流程

- 签名页选择 APK 后能识别文件名、大小和签名状态
- 加固页和签名页在任务开始前均可修改输出路径，任务开始后输出路径保持固化
- 选择证书后可完成签名，生成 `{name}_signed.apk`
- 启用 V4 时签名输出保留 `<输出>.idsig`；关闭 V4 时不留下旧 `.idsig`。签名失败时旧 APK、旧报告和旧 `.idsig` 的摘要保持不变
- 输出文件已存在时可覆盖；输出文件是符号链接时明确拒绝；大小写不同、中文和带空格路径的附件名与实际 APK 全路径一致
- 自动签名不再在输出目录留下固定的 `_protected.apk` / `_unsigned.apk`；连续执行两个任务时中间目录不同，失败诊断报告在中间目录清理后仍可打开
- keytool、jarsigner、apksigner、bundletool 子进程参数不含应用传入的明文密码；密码文件权限为 `0600`，包含 CR/LF 的密码被明确拒绝
- 签名成功后主操作区只保留“继续签名”入口
- 签名开始后 APK、证书和输出路径保持固化，完成或失败后仍不可修改；点击“继续签名”后恢复可编辑状态
- 使用错误证书或错误密码时能给出明确失败提示
- 签名后的 APK 可以安装或通过 `apksigner verify` 校验
- 签名期间切换到其他页面再返回，步骤、耗时和日志保持完整
- 加固任务与独立签名任务只接收各自任务编号的日志

## 加固流程

- 加固页选择 APK 后能完成预检
- 非 APK 文件会立即提示错误，不进入加固流程
- 未签名 APK 会被阻止或明确提示
- 无 `META-INF` 签名文件的严格 V2/V3-only APK 能通过预检并完成签名指纹提取
- 多签名 APK 会明确提示 DEXB v5 仅支持单签名，不生成可能无法启动的产物
- 已加固 APK 在 GUI 预检和核心加固入口都会被拒绝，不创建二次加固产物
- 默认自动签名证书与原 APK 指纹不一致或无法读取时，预检直接失败，不生成加固产物
- 加固成功后生成 `{name}_protected.apk`
- 开启自动签名并存在默认证书时，生成 `{name}_protected_signed.apk`
- 加固页可关闭签名，也可为本次任务选择非默认证书；选择不会修改全局默认项
- 任务开始后锁定 APK、签名开关和证书选择；完成、失败或取消后保持本次配置，只能通过“继续加固”开始新任务
- 任务执行或结果展示期间，证书列表变化不会改写本次输出路径、步骤列表和进度状态
- 选择已被删除的证书后，页面自动回退到有效证书或提示没有可用证书
- 加固期间切换页面后任务继续执行，侧边栏显示运行状态，返回后进度不丢失
- 同一类型任务执行期间再次启动会被明确拒绝
- 取消加固后不会继续执行签名和中间产物清理之外的后续步骤
- 日志至少覆盖解包、修改 Manifest、提取签名、加密 DEX、注入壳资源、重新打包、对齐、签名、完成等关键步骤
- 正常进度界面不重复展示任务日志；失败错误支持复制，内部任务日志不包含密码明文
- 加固失败时可复制脱敏诊断摘要；摘要不包含 APK/输出路径、证书、密码、包名、业务类名或原始错误文本
- 预检出现风险或阻断时可复制脱敏诊断摘要；摘要只包含稳定风险代码、运行策略和当前阶段
- 输入 APK 与自动签名输出的 `certificate SHA-256 digest` 一致
- 加固后的 APK 可安装并正常启动

## Android 运行时兼容

- API 21、22 使用 `makeDexElements` 路径，真实 Application 与多 DEX 类均成功加载
- API 23 使用 `makePathElements` 路径，真实 Application 与多 DEX 类均成功加载
- API 24 及以上继续使用 `addDexPath` 路径，真实 Application 与多 DEX 类均成功加载
- API 21、23 分别验证单 DEX、多 DEX、真实 Application、ARouter 和 Native 库加载
- 同一测试 APK 在 API 21、23、24 设备上完成冷启动、清除数据后首次启动和覆盖安装启动
- API 19～20 仅通过“Android 4.4 工控兼容”模式提供；不得将 API 21 构建的 Native 库作为兼容产物交付，其他 ABI、非 NEON 或未知厂商设备不得沿用现有真机结论直接宣称已验证
- API 19 实验 Native 库必须由 r25c、Rust 1.77.2、`--platform 19` 构建，并通过 `scripts/verify-android-api19-native.sh` 的架构、依赖、动态符号与 ELF 审计
- API 19 Native 依赖升级后必须执行 `tests/scripts/run-api19-native-probe.sh`，确认生产库能够进入 `JNI_OnLoad`，不能只以链接成功作为兼容结论
- 工控兼容产物必须使用同一个 APK 在 API 19 和 API 23 设备验证，不能分别生成两份业务 APK 代替跨版本回归
- API 28 对声明 `uses-library` 且业务 DEX 含同名编译桩的 APK，必须确认系统共享库类优先解析；Issue #17 Apache HTTP 样本不得出现 `RuntimeException: Stub!`

## 运行时安全与 DEX 缓存

- 首次启动与缓存命中的二次启动都必须执行环境安全检查
- 解密入口保留纵深检查，不能只依赖 `StubApp` 单一调用点
- 缓存文件数量、名称、路径、只读状态、大小和根摘要必须全部匹配后才能加载
- 缓存缺失、多余、损坏或权限异常时必须整体失效并重新解密；无法安全清理时不得继续加载
- 相同 `versionCode` 的不同 APK 覆盖安装后不得复用旧业务 DEX
- DEX 文件打开后立即设为只读，再通过已打开的文件描述符写入
- Root 兼容策略不得阻止普通启动；严格策略只根据高置信度信号阻止解密
- 缓存摘要只验证来源和完整性，不得把通过认证的明文缓存视为不可读取
- 不可调试正式包通过普通 ADB 访问私有目录应失败；可调试包需验证并记录 `run-as` 提取边界
- Root 文件管理器、ADB Root 和进程注入场景需分别记录首次、二次及重启后的完整业务 DEX 暴露情况
- Android 4.4 工控兼容任务默认使用兼容策略，不能因弱信号误杀
- 标准资源与 Android 4.4 资源的 `runtime_protocol`、`cache_schema` 和策略能力必须一致
- 内存 DEX 候选必须单独验证多 DEX、ARouter、API 28 共享库、Native 库、GC 后类加载、16 KB、冷启动耗时与峰值内存
- split 验证必须区分“安装后可运行”与“每个代码 split 已加密”，不得把明文动态特性可加载视为保护通过
- Instrumentation 必须使用与目标 APK 同签名的独立测试 APK，验证目标 Context 持有代理且业务类没有泄漏到测试加载器
- 文件/内存迁移必须保持签名和应用数据，双向覆盖后分别启动；崩溃自动回退需另验认证状态与独立进程重启
- 内存路径启动前必须同步持久化待确认状态；遗留内存待确认状态只能在下一进程回退到文件路径，不得在同一进程切换加载器
- 文件回退连续失败、认证状态被篡改、包装密钥缺失或记录不完整时必须失败关闭；新载荷身份不得继承旧载荷的回退状态
- 每个应用进程必须拥有独立的回退记录和认证密钥；主、远程进程并发首次启动不得互相覆盖状态或触发错误回退
- 包装密钥密文损坏或对应 Keystore 条目丢失时不得静默生成新密钥，必须在解密和业务类定义前失败关闭

## PVM2 分配与采样回归

- `PVM2_SANITIZER='' make test-pvm2-runtime` 通过：字符串 ASCII 快速路径、空串、控制字符、中文、内嵌 NUL、代理对和 intern 身份语义保持
- `python3 tests/scripts/check-pvm2-packer.py` 通过：静态零参数跳板不生成 `NEW_ARRAY`，寄存器数和 `(II[Ljava/lang/Object;)` 调用参数正确；实例零参数方法仍保留接收者数组
- `python3 tests/scripts/check-pvm2-art.py` 构建阶段通过：静态零参数 void、对象、基本类型返回和异常方法均完成转换
- `bash tests/scripts/profile-memory-runtime-apk.sh --self-test` 通过：每个 PID 每个快照只执行一次 meminfo/smaps 采样，缺失字段标记为不可用
- 真机分配收益仍需按同一 APK、资源、设备和场景做 A/B/C 对照；没有设备数据时不得把语义测试通过写成 GC 分配已下降

## APK 对齐与 Google Play 兼容

- 加固输出 APK 已执行 ZIP 对齐
- 普通条目按 4 字节对齐
- `lib/**/*.so` 按 16 KB 对齐
- 原 APK 显式设置 `extractNativeLibs=false` 时，加固后保持该值不变，全部 `lib/**/*.so` 必须使用 ZIP `Stored` 不压缩存储
- 显式 `extractNativeLibs=false` 的回归必须同时覆盖原 APK 已有 Native 库和原 APK 不含 Native 库两种样本
- `.so` 的 ZIP 压缩方式、ZIP 数据偏移和 ELF `LOAD` 段页大小对齐必须分别验证，不能互相替代
- 原 APK 为 `extractNativeLibs=true` 或未设置时，不得为了修复显式 `false` 场景而无条件改写 Manifest 或放大全部业务 Native 库
- 签名流程中的临时对齐不会破坏最终签名
- 如用户反馈 Google Play 16 KB 对齐问题，优先用同一 APK 复现并验证加固前后对齐差异

## Release 产物检查

- GitHub Release 只上传 GUI 安装包与校验和文件
- Linux 产物包含 AppImage / deb 与校验和
- macOS 产物包含 universal dmg 与校验和
- Windows 产物包含 NSIS 安装包与校验和
- 安装包内包含运行必需资源：`apktool.jar`、`apksigner.jar`、`resources.zip`
- 安装包内不包含测试 APK、测试证书、`shield.db`、`config.toml`、`.env` 或本地缓存
- Release Notes 已说明 Java 版本、证书管理、密码加密、16 KB 对齐，以及 macOS adhoc 与 Developer ID 公证产物的区别

## iOS 源码保护

- `cargo test -p shield-ios` 通过，生成的 `Package.swift` 能被 `swift package dump-package` 解析
- `check-ios` 在没有完整 Xcode时返回静态报告和明确阻断，不修改工程
- 输出目录位于源码目录内、非空或含逃逸符号链接时失败关闭
- 指向源码内部的绝对符号链接（Swift、Objective-C、`project.pbxproj`）复制后只指向工作副本；原工程内容和链接值不变。CocoaPods 相对头文件链接继续可用，外部/断链明确失败
- SwiftUI `@main` 与 UIKit AppDelegate 启动入口各验证一次，重复执行不会重复插入启动代码
- SwiftUI 同时存在带参 `init` 和无参 `init()` 时只修改无参启动路径；只有带参 `init` 或初始化方法位于条件编译时明确失败
- UIKit 回调前存在文档注释、参数换行或签名中注释时仍能识别原方法，不会生成重复的 `application` 方法
- UIKit 整个启动回调被 `#if DEBUG` 等条件编译包裹时明确拒绝自动接入，包括独占一行、注释前缀和 `{ #if` 行内写法；不能把保护调用只写进可能被 Release 移除的分支
- 注释、普通字符串、多行字符串和原始字符串中的 `ShellsmithProtection.start(` 不会阻止真实注入；无关辅助方法中的同名调用也不能证明启动入口已接入
- 启动调用位于条件编译、条件分支或嵌套作用域时明确失败且不修改原文件，不能把文本命中当作保护已生效
- 如提供 `confidential.yml`，Swift Confidential 主包和插件固定为相同精确版本；未提供时不接入该可选层。freeRASP 固定为审查版本
- `watcherMail` 可为空；为空时仍验证 freeRASP 本地威胁检测和事件分发
- framework/XCFramework target、`BUILD_LIBRARY_FOR_DISTRIBUTION` 错误接法与已有 `SecurityThreatHandler` 冲突被阻断
- 完整 Xcode 下先解析依赖，再执行 Archive 和 Export；取消后子进程终止且原工程不变
- Archive 的 codesign、Team ID、Bundle ID、Entitlements、arm64、Privacy Manifest、TalsecRuntime dSYM 和所选敏感字符串完成验证
- SwiftUI/UIKit、development/App Store Connect、真机启动与后台恢复分别保留证据
- freeRASP 的签名异常、越狱、调试器、Hook、模拟器、非官方安装、截图录屏、VPN 和时间伪造事件完成受控验证
- `strict` 未配置 App Attest 端点时仍可完成客户端加固并产生明确 warning；配置端点后，服务端验证覆盖挑战、证明、断言、重放、断网和设备迁移
- 发布前审查 freeRASP 许可、fair usage、`watcherMail`、遥测和隐私披露；Shellsmith 安装包不重新分发其二进制

## CLI 与核心库

- `cargo fmt --all --check` 通过
- `cargo clippy -p shield-core --all-targets -- -D warnings` 通过
- `cargo clippy -p shield-ios --all-targets -- -D warnings` 通过
- `cargo test -p shield-core` 通过
- `cargo test -p shield-ios` 通过
- `cargo test -p shield-cli` 通过
- `cargo test -p mocikashield` 通过
- `cd shield-stub && ./gradlew testDebugUnitTest --no-daemon` 通过；源码级 JVM 测试使用未混淆的 debug 变体，release 变体由资源构建、Stub DEX 指标和端到端加固回归覆盖
- `make build-stub` 能生成最新 `resources.zip`
- `make build-cli` 能生成 `shield` 二进制
- `shield protect -i input.apk -o protected.apk` 可完成基础加固

## 匿名使用统计与维护数据

- 启动、加固成功/失败、签名成功/失败均能写入本地每日汇总
- 启动后会上传当天累计快照；当天上传成功后本地记录仍保留
- 加固与签名事件在防抖窗口内合并上传，失败后不影响主流程并可在后续启动重试
- 采集请求携带项目 `User-Agent`，不会被 Cloudflare 按 Python 默认请求拦截
- 每日任务只更新 `stats` 分支中的 `data/history.json`，不生成公开页面或图表
- Traffic 或匿名统计接口不可用时明确记录不可用，不写成零，其他指标仍可继续保存

## iOS 加固发布前 P2 真机回归

在 macOS + Xcode 的 Release Archive 和实际签名 IPA 上，至少记录以下项目；没有设备证据时不得把 iOS 保护标记为已完成：

- 冷启动、热启动、后台恢复、锁屏解锁和内存压力下进程持续存活。
- SwiftUI/UIKit/SceneDelegate 生命周期、推送点击、深链、Universal Link 和 URL Scheme 顺序正常。
- 蓝牙、音频、定位、相机/麦克风权限、录屏/截图和网络断开重连不出现重复或丢失事件。
- freeRASP 威胁事件只在预期线程投递，重复信号被去重；低置信信号不会退出应用。
- 越狱/调试/篡改测试只限制配置的敏感功能，不破坏普通页面和系统生命周期。
- App Attest 服务端验证挑战、证明、断言、计数器和重放防护；设备不支持时按明确的降级策略处理。
- Archive/IPA 中主 App、Extension、Framework、动态库的签名、Team ID、Bundle ID、Entitlements、Privacy Manifest 和 arm64 全部通过。

## 记录要求

每次正式发布前，在 Release 验收记录或 issue 中至少记录：

- 验证版本号和平台
- 使用的安装包来源
- Java 版本
- 测试 APK 类型和签名方案
- 是否完成签名、加固、自动签名、安装启动
- 发现的问题和处理结论

## 兼容性矩阵

| 类别 | 最低覆盖 |
|---|---|
| API | 19、21、23、24、28、29、31、34、35、36 |
| 系统 | Android 4.4、5、6、9、10、12、14、15、16 |
| ABI | armeabi-v7a、arm64-v8a、x86、x86_64 |
| 页面大小 | 4 KB、16 KB |
| Native 打包 | `extractNativeLibs=true`、`extractNativeLibs=false` |

矩阵脚本只记录真实在线设备，不把历史文档或主机编译成功算成设备通过：

```bash
# 只盘点在线设备；报告不会写入 adb serial
ANDROID_HOME=/path/to/android-sdk \
  MATRIX_MODE=inventory \
  bash tests/scripts/run-device-matrix.sh

# 对每台在线设备运行项目 APK 端到端夹具；要求缺一格即失败
ANDROID_HOME=/path/to/android-sdk \
  MATRIX_MODE=e2e \
  MATRIX_PVM2_STRICT_TEST=1 \
  MATRIX_REQUIRED_APIS=21,22,23,24,25,26,27,28,29,30,31,32,33,34,35,36 \
  MATRIX_REQUIRED_ABIS=armeabi-v7a,arm64-v8a,x86,x86_64 \
  MATRIX_REQUIRED_VENDORS=honor,huawei,xiaomi,oppo,vivo,samsung \
  bash tests/scripts/run-device-matrix.sh

# 验证 bundletool 生成的 APKS split 安装；可选 MATRIX_COMPONENT 做启动检查
MATRIX_MODE=apks MATRIX_ARTIFACT=/path/to/protected.apks \
  MATRIX_BUNDLETOOL=/path/to/bundletool.jar \
  MATRIX_PACKAGE=com.example.app \
  bash tests/scripts/run-device-matrix.sh
```

`MATRIX_REQUIRED_*` 是发布门禁，不是声明生成器：缺少设备会返回失败。AAB 的条件/on-demand/fast-follow、功能模块 assets/lib 已有本地 AAB/APKS 结构证据，但尚未完成 Play 与真机生命周期格子；只有 install-time 子集具备现有双机运行证据。

### 应用类型

- 单 DEX、多 DEX。
- Java、Kotlin、协程、Lambda。
- AndroidX Startup、ContentProvider、Remote Service、多进程。
- ARouter、DataBinding、ViewBinding、反射和序列化。
- uni-app/DCloud。
- DJI MSDK。
- Huawei 目标 ROM。
- 大型第三方 Native SDK。
- 无 Native 库的纯 Java/Kotlin APK。
- AAB base module 和 dynamic-feature module。

### 生命周期

- 首次安装和首次启动。
- 二次启动和 warm start。
- 清缓存、清数据和缓存损坏恢复。
- 同签名升级、重签名失败、降级和回滚。
- 进程被杀、后台恢复和多进程启动。
- Debug、Root、模拟器和普通生产环境。

### 保护级别

每个样例至少验证 `Compat` 和 `Balanced`，Strict 只在目标设备明确支持时验证：

- 业务功能一致。
- 启动成功。
- 无新增 P0/P1 崩溃。
- 首次启动时间和 PSS 增量在发布阈值内。
- 失败时按策略降级，不产生半加载状态。

### iOS 工程与设备

| 类别 | 支持或门禁 |
|---|---|
| 输入 | 拥有源码与签名权限的 `.xcodeproj`、`.xcworkspace` |
| 最低系统 | iOS 13；最终下限以应用依赖及锁定包共同要求为准 |
| 工程类型 | SwiftUI/Swift UIKit `@main`；具有 `didFinishLaunchingWithOptions` 回调的标准 Objective-C UIKit 工程可接入 RASP；Swift Confidential 不处理 OC 字符串 |
| 构建主机 | macOS + 完整 Xcode；Windows/Linux 只做静态检查和配置编辑 |
| 架构 | 导出产物主可执行文件必须包含 arm64 |
| 签名 | Bundle ID、Team ID、Entitlements、Provisioning、codesign 严格检查 |
| 扩展 | Widget、Extension、App Clip 逐 target 配置和签名；当前自动接线仅处理主应用 target |

iOS 发布候选至少覆盖：SwiftUI/UIKit 各一套最小应用、development 与 App Store Connect 导出、真机冷启动/后台恢复、Debug 与 Release 响应差异、截图录屏、调试器、签名异常、越狱/Hook 受控样本、dSYM 上传，以及 App Attest 服务端正常/重放/断网路径。

## 发布门禁

### 桌面产物

- Linux `AppImage`。
- Linux `.deb`。
- macOS Universal `.dmg`。
- Windows x64 `setup.exe`。
- 每个平台独立 SHA-256 文件。
- 版本号、架构、文件名和 Release 清单一致。

### Android 产物

- 输入 APK 已签名。
- 输出 APK 重新签名后可安装。
- 原签名绑定检查生效。
- `extractNativeLibs` 原值被保留。
- 16 KB ZIP/ELF 检查通过。
- 多 DEX、API19、API29、API31+、API36 样例通过。
- 加固前后主要业务流程一致。
- 缓存损坏、签名变化和协议错误能够明确失败或恢复。
- 首版只接受单一 Shellsmith Stub；检测到 Xop `assets/protector/*` 或 Shellsmith `MSHD`
  载荷时拒绝重复加固，避免两套壳嵌套。

### 安全和 AI 成本评测

- DEXB v6 头部不直接保存 IKM。
- `ai-resistance=off|balanced|high` 的新产物统一写入单层压缩标志，不通过重复压缩区分保护级别；运行时仍须通过旧 v6 的 1/2/3 层读取回归，`flags=0` 保持单层兼容。压缩调整不得跳过载荷认证。
- 新包默认不使用旧 DEXB v5。
- 关键字符串不集中以明文出现在 DEX 中。
- PVM2/Hollow 的跳过和回退原因可诊断。
- 静态分析恢复关键业务语义的时间和准确率相较未加固基线提高。
- 运行时可直接获得的完整业务代码比例有记录。
- AAB 预检必须逐模块列出 base/dynamic-feature/Asset Pack 的 Manifest、DEX 与交付类型；
  `protect-aab` 必须通过模块变换、重建、upload key 签名和最终 bundletool `validate`。
  install-time dynamic-feature 与 Asset Pack 还需真实 split 探针；条件/on-demand/
  fast-follow 还需 Play 下载、刷新、卸载和升级探针，本地结构证据不得代替 Play 分发验证。
- `FusionPlan` 的 Xop 能力状态必须明确标记为 `xop-contract-only`、
  `xop-pvm2-embedded` 或 `xop-adapter-ready`。`xop-pvm2-embedded` 只代表 PVM2
  解释器共用 Shellsmith Stub/JNI/DEXB 生命周期，不代表 Hollow/Native SO/RASP
  融合已完成。

### 发布判定

- P0 为零。
- P1 已修复、验证或具有书面降级方案。
- 声明矩阵全绿。
- Release 包安装和启动烟测全绿。
- 文档、版本、变更记录和安全说明同步更新。
