# Android 运行时安全与 DEX 缓存认证

本文记录 Android Stub 的启动检查、DEX 缓存认证、Root 策略和失败处理。包格式见[技术内参](internals.md)，显式内存候选的当前用法和限制见[使用指南](../usage.md#必须内存加载的内部候选)。

## 启动与缓存要求

- 安全检查成为每次进程启动的必经步骤，缓存命中不能绕过。
- 文件缓存中的明文 DEX 在加载前必须完成来源与完整性验证，并明确该验证不阻止 Root 环境读取文件。
- Root 环境策略由每次加固任务选择，同一份 Stub 资源支持不同策略。
- 保持 Android 4.4、ARouter、Android 9 共享库和 16 KB 页大小兼容性。

## 安全边界

- 不宣称 Root、内核提权或已完全控制应用进程的环境绝对安全。
- 不承诺阻止攻击者在代码实际执行后从进程内存抓取明文。
- 不因为新增 Root 策略而默认拒绝工控设备、模拟器和企业定制系统。
- 不宣称 DEXB v6 的载荷加密能抵抗静态分析：包裹密钥的输入都在包内明文头部，仅凭 APK 即可离线还原 IKM 与全部派生密钥（见[技术内参](internals.md)的「DEXB v6 的机密性边界」）。该层的目标是提高篡改与自动化提取成本，不是载荷保密。

正常零售设备上，应用私有目录仍是文件缓存的基础隔离边界；Root 环境下该隔离不能作为安全保证。运行时检测和缓存认证的目标是提高篡改、注入与提取成本，而不是建立不可绕过的可信执行环境。

PVM2 门禁只约束实际进入保护解释器的调用。进程内 Hook 可以替换外层 Java 跳板，直接返回伪造结果而不进入解释器；实测已验证这种替换。不得据此承诺方法返回值不可伪造。授权、交易及其他可信决策仍需服务端独立校验；BYOS 的取钥授权不能代替业务结果校验。

## 职责与模块边界

启动结构：

```text
StubApp
  → RuntimeSecurity：读取策略并执行每次启动检查
  → DexCache：验证、创建、失效和清理文件缓存
  → Ld / Native：读取、解密和解压 DEX
  → DexInjector：选择文件或内存注入路径
  → 恢复真实 Application
```

职责划分：

| 单元 | 负责 | 不负责 |
|------|------|--------|
| `RuntimeSecurity` | 环境策略解析、每次启动检查编排 | DEX 缓存与类加载 |
| Native `environment_check` | ptrace、Frida、Root 高置信度信号检测 | GUI 策略和文件缓存 |
| `DexCache` | 缓存路径、完整性验证、原子写入、清理 | 加密算法与类注入 |
| `Ld` | JNI 声明、APK 内 payload 读取、Native 解密桥接 | 继续承载缓存和策略规则 |
| `DexInjector` | 按系统版本选择并执行注入 | 缓存生命周期和环境检测 |
| `shield-core` | 安全策略模型、Manifest 注入、缓存摘要生成 | Android 运行时检测实现 |
| Tauri / React | 固定枚举传递和用户提示 | 自行拼接 Manifest 字段或资源路径 |

不新增 crate。Java 新类型保持 package-private；Rust Native 检测保持模块内部，仅通过现有 JNI 注册边界暴露最小入口。

## 每次启动安全检查

`StubApp.attachBaseContext()` 在读取缓存前调用 Native 检查入口：

```text
attachBaseContext
  → 读取环境策略
  → checkEnvironment()       每次启动必经
  → 验证缓存
  → 缓存命中：注入
  → 缓存失效：解密、写入、复验、注入
```

约束：

- 现有解密入口继续保留二次检测，防止其他调用路径直接绕过启动入口。
- 检测命中只返回通用短错误，不在日志中暴露具体规则。
- 单项检查读取失败不等于已 Root；兼容模式不得因此误杀。
- 文件与内存加载前都必须执行环境检查。

文件模式可将 SO 缓存准备与 DEX 注入重叠；准备任务只处理文件和密钥表，不并发修改加载器的 Native 搜索路径。主线程等待全部认证和摘要检查成功后才发布该目录、绑定原应用；任务异常或等待中断均终止启动，不降级使用未验证库。诊断计时仅在显式诊断构建启用，正式性能门禁使用关闭计时的资源。

壳库完整性校验在环境检查最前执行。加固产物按 ABI 记录壳库摘要；运行时使用壳类加载器的 `findLibrary` 获取实际文件或 APK ZIP 条目，支持 ABI split，并根据 ELF 架构核对对应摘要。缺失、重复条目、读取异常与摘要不匹配均失败关闭，不回退到其他库或 APK 副本。该检查不验证内存中的代码，也不阻止校验后篡改。

PVM2 已共用进程级安全状态：启动配置兼容/严格策略，前台检查和方法入口均能触发不可恢复的阻断。方法入口按单调时钟每 5 秒至多复查一次；无 Activity 的后台调用也受门禁约束。阻断拒绝新调用，在途方法完成后清理缓存；不建立第二个检测心跳。完整实现与设备验证边界见 [关键方法与验收报告](../usage.md#pvm2-关键方法与验收报告)。

## DEX 缓存认证

缓存认证解决的是来源、完整性与加载一致性，不提供保密性：能够读取应用私有目录的攻击者仍可读取认证通过的明文 DEX。不得在 GUI、README 或发布说明中把缓存摘要描述为“防提取”。明文暴露由环境策略和内存 DEX 路径分别降低风险。

### DEX 采用签名保护的预期摘要

DEXB v5/v6 的 IKM 可由 APK 内材料恢复；直接据此派生 HMAC 不能形成独立的设备侧秘密。DEX 缓存因此统一核对“最终 APK 签名保护的预期摘要”。v7 的首次解密秘密在 APK 外，但仍复用此 DEX 摘要协议。文件 SO 的本地清单另有认证标签，绑定关系及 v6/v7 的能力边界见下文受限原生归档覆盖。

### 预期摘要

加固时对原始 DEX 生成规范化根摘要：

```text
cache_root = SHA-256(
  schema_version
  + dex_count
  + index + name + size + SHA-256(dex)
  + ...
)
```

通过 Manifest 写入：

```xml
<meta-data android:name="dev.mocika.shield.CACHE_SCHEMA" android:value="1" />
<meta-data android:name="dev.mocika.shield.CACHE_DEX_COUNT" android:value="3" />
<meta-data android:name="dev.mocika.shield.CACHE_ROOT_SHA256" android:value="..." />
```

最终 APK 的 V2/V3 签名保护 Manifest；第三方修改摘要会破坏签名，修改后重新签名又会因证书指纹变化而无法解密。该方案不依赖 Android Keystore，能够统一覆盖 API 19～36。

### 缓存命中的运行时载荷

含 PVM2 的新包另外生成 `assets/protector/mocika-runtime.bin`，复用 MSHD + DEXB v6/v7 封装及同一构建的密钥来源，每个容器独立生成 nonce。Manifest 的 `CACHE_RUNTIME_SHA256` 由最终 APK 签名保护，绑定这份运行时载荷；DEX 自身仍须逐文件复算原有根摘要。

缓存命中时，先验证 DEX 缓存；文件模式可将运行时载荷摘要、证书、取钥、AEAD 和 PVM2 初始化放入现有 SO 准备任务，与已验证 DEX 的注入重叠。原应用启动前必须等待任务完成。首次完整解包已初始化的进程不重复取钥；其余完整加载入口保持同步恢复语义。受保护资源的 Native overlay 仍由主线程在任务成功后激活。资源调用改写统一解析全部输入 DEX 的父类，覆盖 Activity、ContextWrapper 及可追溯的应用子类；桥参数保持 Context/Resources 基类，保留运行时虚分派。`invoke-super` 不改成虚调用，避免 getAssets 覆盖方法递归；未确认继承关系的同名方法不改写。在此缓存恢复路径中，声明存在但类型、格式、文件、大小、读取或摘要错误时均阻断，不能降级读取旧容器。字段不存在的旧包仍使用原路径；无 PVM2 或运行时载荷超过 16 MiB 的新包也保留原路径。

首次解包仍认证并解压主 DEX 容器。缓存命中认证实际使用的缓存 DEX 和独立运行时，不再读取未使用的主容器密文；这不是对 APK 所有磁盘字节的每次启动完整性证明。v7 的首次秘密仍须在包外；v6 的公开材料边界不变，文件缓存不防止 Root 读取明文。旧运行时忽略新增字段并继续读取主容器，只有配合新运行时才获得此优化。

文件模式在完成 DEX 验证、注入及顺序重排后，对 Android 10 及以上的常规系统加载器请求 ART 后台校验与加载器上报，复用系统生成的校验结果。JNI 工作线程仅启动系统任务，不等待全量后台校验结束；首次启动成本、缓存复用和内存仍须分别测量。该路径不关闭字节码校验，不将 DEX 标记为 trusted，也不新增全局隐藏接口豁免。系统接口缺失或调用失败时继续原有加载与校验；API 28 及更早系统、自定义加载器保持原路径，避免提前执行宿主重写方法。不同构建可能共享系统校验缓存，性能归因应排除历史候选被提前预热的影响。

### 缓存目录与验证

缓存目录调整为：

```text
app_app_dex/v{versionCode}-{cacheRootPrefix}/
```

摘要前缀只负责快速失效，完整根摘要才是安全判断。缓存命中必须同时满足：

- Schema 与 DEX 数量一致。
- 文件严格为 `c1.dex` 到 `cN.dex`，不存在缺失或额外 DEX。
- 规范路径位于当前缓存目录，拒绝符号链接和路径逃逸。
- 每个文件只读，大小与单文件摘要一致。
- 重新计算的规范化根摘要与 Manifest 一致。
- `.done` 标志在全部文件落盘并验证后最后创建。

允许缓存目录额外包含真实的 `oat/` 子目录，供 ART 保存优化产物；该目录不计入载荷文件数量，也不参与 DEX 根摘要。仍拒绝同名普通文件、顶层符号链接、未知目录和额外 DEX。优化产物由系统管理，允许其存在不代表本工具对其内容提供完整性认证。

Issue #117 暴露了旧版按目录项总数校验的缺陷：系统生成 `oat/` 后，未改变的 DEX 也会被误判失效，触发递归清理和重新解密。修复保持原缓存身份协议不变，加固工具更新后需重新加固 APK 才能使用新壳逻辑。缓存递归清理不得跟随符号链接删除目录外文件。

回归覆盖：只读缓存首次验证通过、加入模拟优化产物后连续验证仍通过、存在优化目录时篡改或缺失 DEX 仍被拒绝、额外 DEX 被拒绝，以及清理顶层和优化目录内部链接时保留外部文件。本地 JVM 测试验证缓存逻辑，不代替 Android 设备上的连续启动与 dex2oat 日志验证。

任一条件失败时删除整个缓存并重新解密；删除失败时失败关闭，不加载可疑缓存。

### 原子写入与只读要求

写入流程固定为：

```text
创建临时目录
  → 创建并打开 DEX 输出流
  → 立即将文件设为只读
  → 通过已打开的文件描述符写入
  → flush / sync / close
  → 计算并验证摘要
  → 创建 .done
  → 原子重命名为正式缓存目录
```

这样同时满足 Android 14 动态代码加载的只读要求，并避免把半写入文件识别为有效缓存。

## Root 环境策略

### 用户策略

首期只提供两个有明确运行意义的选项：

| GUI 文案 | 内部值 | 行为 |
|----------|--------|------|
| 兼容模式（默认） | `compatible` | 保留现有反调试；Root 信号不阻止启动 |
| 严格环境保护 | `strict` | 反调试、注入或高置信度 Root 信号命中后拒绝解密 |

不提供只有日志、没有用户消费入口的“仅告警”模式。Android 4.4 工控兼容任务默认使用 `compatible`；用户主动选择严格模式时，GUI 必须提示 Root 工控系统、测试系统和模拟器可能被拒绝。

### 配置流

```text
React 加固页
  → ProtectRequest.environmentPolicy
  → ProtectExecution
  → shield_core::ProtectOptions
  → AndroidManifest meta-data
  → RuntimeSecurity 每次启动读取
```

Manifest 字段：

```xml
<meta-data
    android:name="dev.mocika.shield.ENV_POLICY"
    android:value="strict" />
```

约束：

- 该选择属于当前加固任务，任务开始时固化，不写入全局 `config.toml`。
- 旧 GUI 请求缺少字段时默认 `compatible`。
- 新 Stub 读取不到字段时默认 `compatible`。
- 前端和 Tauri 只能传固定枚举，不得传任意 Manifest 值。
- CLI 使用同一核心枚举，默认值同样为 `compatible`。

### Root 信号分级

严格模式只根据高置信度组合阻止启动，例如明确可执行的 `su`、Magisk/Zygisk/KernelSU/APatch 注入或挂载痕迹、异常 UID，以及明确为 `service.adb.root=1` 的 Root ADB 等。`test-keys`、`userdebug/eng`、`ro.debuggable`、模拟器特征和单个可疑路径属于弱信号，不能单独触发阻止。

Native 内部可返回位标志用于自动化测试，但 Java 和业务日志只获得通用结果，避免暴露规则细节。

## 资源能力协议

加固端在解包和变换前核对 `metadata.json` 的 `runtime_protocol`、`cache_schema`、`environment_policy` 及内存加载能力。标准资源、API 19、PVM2、BYOS 和内存候选分别检查能力，不因同属一个发布包就假定互相兼容；缺字段、未知协议或所选策略不受支持时拒绝，不静默降级。

标准文件资源声明 `memory_dex=false`。显式内存资源使用独立构建与协议，最低 API 为 31；要求内存加载的资源还声明 `memory_dex_required=true`。预算、认证、组件初始化或加载失败时不能切换成明文文件路径。资源选择以实际元数据和[当前使用限制](../usage.md#必须内存加载的内部候选)为准。

## 验证矩阵

运行时变更至少覆盖：

- API 19：Android 4.4 Dalvik。
- API 23：Android 6.0 ART。
- API 28：Android 9共享库。
- API 35：16 KB 页大小，`getconf PAGE_SIZE` 必须为 `16384`。
- API 36 真机。
- 单 DEX、多 DEX、自定义 Application、Native 库。
- ARouter 编译期插入和运行期扫描。
- 首次安装、冷启动、二次启动、清除数据、同签名覆盖安装。
- 相同 `versionCode`、不同 APK 覆盖安装。
- 缓存缺文件、多文件、字节篡改、权限异常和中断写入。
- 不可调试正式包通过普通 ADB 访问私有目录应失败；可调试包必须记录 `run-as` 提取边界。
- Root 文件管理器、ADB Root 与进程注入场景分别验证首次启动、二次启动、设备重启后的明文 DEX 暴露。
- 对提取到的 `cN.dex` 区分壳兼容类与完整业务类，不能只根据文件存在判断业务 DEX 已完整暴露。
- Issue #17 Android 9 Apache HTTP 样本。
- 标准资源和 Android 4.4 兼容资源。

Root 策略验证覆盖普通真机误报与可控 Root 环境命中；内存候选验证记录冷启动耗时、峰值内存和 GC 后延迟类加载。

## 失败与恢复

- 缓存认证失败允许删除工具自管缓存后重建，不得跳过验证继续加载。
- Root 严格策略出现兼容问题时，用户可重新选择 `compatible` 加固；运行时不得自行降低策略。
- 标准文件路径和显式内存候选使用各自的资源契约；必须内存模式失败后仍拒绝文件降级。
- 恢复和清理只处理可再生成的工具缓存，不删除业务数据。

## 参考资料

- [Android 动态代码加载安全建议](https://developer.android.com/privacy-and-security/risks/dynamic-code-loading)
- [Android 14 更安全的动态代码加载要求](https://developer.android.com/about/versions/14/behavior-changes-14#safer-dynamic-code-loading)
- [InMemoryDexClassLoader API](https://developer.android.com/reference/dalvik/system/InMemoryDexClassLoader)


## 受限原生归档覆盖（2026-11-25）

新资源声明 `native_archive_refs=true`，strict 加固会检查 assets 下 `.tar.zst` 的受限 ustar 原生归档，将支持 ABI 下的 `lib*.so` 移入既有 PSO4 保护链路，再把原归档条目替换为 40 字节 `MSNR` 引用。所有移出的库必须逐一完成保护，否则停止出包；转换期还必须为每个归档库确认被接管的 `System.load` 或 `System.loadLibrary` 入口，反射、方法句柄或无法静态确认的入口会失败关闭。文件 SO 与 BYOS Native 内存候选均支持；API 19/旧资源没有此能力，遇到这类原生归档会明确拒绝 strict 出包，普通无原生归档的 API 19 路径保留。

仅支持直接 `System.load(String)` 调用；改写在原业务类保留分派方法，使命中保护库时的 `System.loadLibrary` 与普通磁盘回退都保留原 JNI 调用者。接口中的加载调用因 API 21 静态接口方法兼容性暂时拒绝，反射调用及其他归档格式不在本能力范围。USTAR 链接、PAX/长名称、路径穿越、名称冲突、过大或损坏归档均拒绝；不声称能处理任意私有打包格式。

PSO4 区域密钥以库密钥、库名、ELF class/machine 和区域偏移/长度为 HKDF-SHA256 输入，每个函数区域独立派生 ChaCha20 子密钥并从计数器 0 加密；不同区域、ABI 和构建不复用密钥流。运行时继续保留旧 PSOK/PSO2/PSO3 读取，其中旧 PSO3 仍按旧 RC4 区域协议解密，新严格产物只生成 PSO4。受保护同名库的 `System.load(path)` 仅接受 `MSNR` 归档引用，私有目录中的同名明文旧 ELF 会抛出 `SecurityException`，不再回退到未认证加载。

逐库报告的 `native_so` 包含 `path/protected/reason/file_bytes/source`，`source` 区分 `apk_lib` 与 `native_archive`。兼容策略跳过的库仍明确记录为未保护，不能按已保护库计数。BYOS 内存候选的私有目录采样只能说明采样时未发现明文 DEX/ELF 文件，不能证明受控进程无法读取已经解密的运行期内存。文件 SO 模式仍会产生受权限保护的解密库缓存。

文件 SO 缓存的 `manifest.txt` 使用 `NSC1 <HMAC-SHA256>` 认证头。认证密钥由当前构建的 Native 封装密钥经独立 HKDF 域派生，只在 Native 内使用；认证内容绑定缓存目录名（版本、ABI、密钥表摘要）和完整逐库 SHA-256 清单。读取时恒定时间比较标签，再核验各库实际字节摘要；最多四个读取任务，全部完成后才发布搜索目录。旧无认证清单或认证失效按缓存未命中处理，从 APK 的认证密文重新解密，不能回退到信任本地摘要。文件读取有长度上限，写入仍采用同步落盘与原子替换。

该认证针对无法取得密钥或调用运行时的文件篡改者；不能保证已攻破的进程或 Root 环境不可绕过。DEXB v6 的密钥仍能从 APK 恢复，因此它也不能把本地标签变成包外秘密；v7 需要另行受控预置或取钥。宿主回归入口为 `tests/scripts/check-native-cache-digest.py`，Native 固定向量和密钥/目录绑定检查为 `cargo test --manifest-path shield-stub/src/main/rust/Cargo.toml native_so::tests -- --test-threads=1`。

归档或外部模块新增 ABI 后，Runtime 按暂存目录补齐对应架构的壳库并将新增名称纳入别名避让。归档/模块若重新引入用户已排除的 ABI，会停止出包，要求先裁剪该归档/模块；不会悄悄输出缺少壳库的架构。
