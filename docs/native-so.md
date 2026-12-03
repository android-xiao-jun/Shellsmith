# Android SO 加固

Shellsmith 在 APK/AAB 的严格代码保护流程中，对符合条件的业务 `.so` 做 **PSO4 函数区域加密**，并由配套运行时校验、解密和加载。它处理安装包内的 Native 库；当前桌面 GUI 和 CLI 没有直接输入单个 `.so` 或整个 `jniLibs` 目录的独立加固入口。

## 能保护什么

| 能力 | 当前行为 |
|---|---|
| 业务 ELF 函数区域 | 根据可识别的函数符号确定安全范围，选择性加密代码区域，不把整份 ELF 都视为已加密 |
| PSO4 区域隔离 | 每个函数区域派生独立 ChaCha20 子密钥，不同区域、ABI 和构建不复用密钥流 |
| 密文完整性 | 认证密钥表绑定各 ABI 整份密文的 SHA-256，运行时匹配摘要后才解析、解密 SO |
| 多 ABI | 处理 `arm64-v8a`、`armeabi-v7a`、`x86`、`x86_64`；同名库按所有 ABI 一起保护或跳过，避免部分 ABI 被错误解密 |
| AAB Native 模块 | base 与 dynamic feature 的库共用 PSO4 变换及运行时密钥表；多模块未达到覆盖要求时拒绝出包 |
| 逐库记录 | 输出实际保护、跳过原因及文件来源，可逐项核对，不用一个总开关代替覆盖结果 |

受限 `.tar.zst` 原生归档也可进入同一保护链路，但要求配套资源声明 `native_archive_refs=true`、归档结构受支持且每个库都有可接管的加载入口；任一移出库未完成保护就停止出包。任意私有压缩格式、反射加载和自定义加载器不属于这项支持承诺，详见[原生归档与加载限制](design/runtime-security.md#受限原生归档覆盖2026-11-25)。

## 开始前准备

- 已签名的原 APK 或 AAB，以及对应签名材料。APK 的最终分发证书必须与运行时绑定一致；AAB 还需正确区分 upload key 与最终设备证书。
- 标准 Android 运行时、Java 17+、相互配套的 PVM2 Packer 和运行时资源。Android 4.4 工控兼容模式不提供这条 strict + PVM2 + PSO4 路径。
- 至少一段真实的自有 Java/Kotlin 业务类前缀，或 APK 支持的 PVM2 关键方法清单。当前 SO 保护随严格代码保护一起执行，不能只填写 SO 名称就绕过 PVM2 的构建条件。
- 待保护库及各 ABI 的可用函数符号、重定位和加载方式必须满足检查。仅改配置不能修复不受支持的 ELF。

这里的 `--profile strict` 是**代码保护级别**，与“运行环境保护”中的 Root/反调试严格策略是两个独立选项。只为启用 SO 加密，不需要把运行环境策略也改成严格。

## 在桌面 GUI 中使用

### APK

1. 在 **证书** 页面准备与原 APK 对应的证书，回到 **加固 → Android → APK 安装包**，选择已签名 APK。
2. 在调整设置中选择标准运行时，将 **保护级别** 设为 **严格代码保护（需 PVM2）**。
3. 在 **Xop PVM2 方法虚拟化** 中配置自有业务类前缀或关键方法清单。Packer 路径留空使用安装包内置版本；使用自定义版本时，需确保它与运行时资源兼容。
4. 如需调整 SO 选择范围，填写 **强制纳入的 Native 库（可选）**，例如 `libbusiness.so, librules.so`。默认留空，先看实际报告再决定是否增加。
5. 加固并使用匹配证书签名，检查日志中的 **Native SO 函数区域保护** 统计及输出旁的 `.protection.json`，再在目标设备验证 JNI 和实际业务。

### AAB

在 **加固 → Android → AAB · Google Play** 选择已签名 AAB，选择 **严格保护** 档，配置 PVM2 业务类前缀及签名/工具参数。该页同样提供 **强制纳入的 Native 库（可选）**。

base 和动态功能模块中的库一并检查；无法覆盖的模块会阻止出包。SO 保护完成不代表 Play 已验收，完整签名、模块交付及本地实验参数见 [AAB 加固与分发边界](usage.md#aab-加固与分发边界)。

## 在 CLI 中使用

下面示例对 APK 启用严格代码保护。把 Packer 路径、类前缀及库名换成自己项目中的实际值；不需要强制纳入时，去掉最后一行参数：

```bash
shield protect \
  --input input.apk \
  --output protected.apk \
  --profile strict \
  --xop-pvm2-packer /path/to/protector-packer.jar \
  --xop-true-vmp-prefix 'Lcom/example/business/' \
  --native-so-force-include libbusiness.so,librules.so
```

`--native-so-force-include` 接受**库文件名**，不是设备路径；可以用逗号分隔，也可以重复传入。CLI 的业务类前缀使用 DEX 描述符格式，不要直接填写 Java 的点分包名。完成后沿用[签名流程](usage.md#完整流程)得到可安装 APK，并核对签名后产物对应的报告。

`protect-aab --engine mocika` 接受同名 SO 参数，但仍需完整的 bundletool、aapt2、upload key、设备证书绑定及 PVM2 参数。请在[完整 AAB 示例](usage.md#aab-加固与分发边界)上增加 SO 选择参数，不要直接把 APK 示例的文件扩展名换成 `.aab`。

## 强制纳入与跳过原因

默认策略会为兼容性和体积预算跳过部分库。强制纳入会绕过策略、路径敏感及单库/总预算筛选，**不会绕过显式排除、缺少安全函数符号、不安全重定位等硬性检查**。它是选择策略，不是“指定库必定保护成功”的保证，仍须核对逐库报告。

| 日志或报告原因 | 含义与处理 |
|---|---|
| 策略跳过 | 常见系统、行业运行库或早期加载 SDK 不默认处理；先评估加载顺序与业务兼容性，再决定是否强制纳入 |
| `path_sensitive` | 库依赖原始路径或特殊加载方式；先验证实际入口，自行解压、Native `dlopen` 或自定义加载流程不能直接套用普通路径结论 |
| `size-budget ...` | 单库或整组库超出体积预算；可对已评估的业务库强制纳入，并重新测量安装包大小、首启和峰值内存 |
| `no_function_symbols` / `no .text` | 无法得到可安全保护的函数区域；回到 Native 构建检查 ELF，强制纳入不能补出函数边界 |
| `relocs patch .text` | 重定位会修改代码区域；需要调整原库构建或保留未保护，不能靠关闭检查宣称成功 |
| 同名库的其他 ABI 被阻断 | 为保证同名库处理一致，其余 ABI 也跳过；检查全部 ABI，不能只看一份 ARM64 库 |
| `exclude` | 显式排除优先，强制纳入不覆盖它 |
| Packer / Runtime 协议不匹配 | 使用同一版本配套的工具和资源；新严格产物要求 `native_so_format=4`，旧 PSO2/PSO3 生成器不能替代。源码构建时重新执行 `make build-stub` |

普通 APK 可以包含按策略跳过的库，因此任务成功不等于全部 SO 已保护。受限原生归档和多模块 AAB 还有更严格的覆盖门禁，不能把普通 APK 的跳过结果外推到它们。

## 查看保护报告

成功输出旁会生成例如 `protected.apk.protection.json` 或 `protected.aab.protection.json`。其中 `native_so` 按实际库条目记录：

| 字段 | 查看内容 |
|---|---|
| `path` | 库条目及 ABI；核对每个实际需要交付的架构 |
| `protected` | 该条目是否完成保护；`false` 不能算入已保护数 |
| `reason` | 跳过或处理原因，排查时保留原值 |
| `file_bytes` | 该库文件大小 |
| `source` | 库来源，例如 `apk_lib` 或 `native_archive` |

日志分别给出加密的 ABI 文件数、同名库数、函数区域数和跳过数。这三个数量口径不同：一个同名库有四个 ABI，可以对应四个文件；保护了一些函数区域不表示整个库或所有函数都已覆盖。没有 `native_so` 记录也不能记作 100% 覆盖。

使用 Shellsmith 自动签名或 `shield sign` 时，签名流程会更新报告的最终文件摘要；另用外部签名工具后，旧报告的摘要不再对应最终文件。报告是本地构建记录，不是设备执行或不可伪造的第三方安全证明。

## 加载、缓存与 16 KB 页

标准文件 SO 模式会在应用私有目录生成解密缓存，认证清单绑定缓存目录和逐库 SHA-256；缓存有效时可复用，认证或摘要不匹配则重新从包内密文恢复。**这仍存在磁盘明文代码**。

受保护同名库的 `System.load(path)` 仅接受经认证的 `MSNR` 归档引用；旧的同名明文 ELF 不会作为认证输入回退加载。使用绝对路径、自行解压或特殊 JNI 加载流程的 SDK，必须单独回归。[详细加载规则](design/runtime-security.md#受限原生归档覆盖2026-11-25)

打包会保留原 `android:extractNativeLibs` 策略：显式为 `false` 时，APK 内 `.so` 不压缩并按 16 KB ZIP 对齐。**ZIP 对齐与 ELF `LOAD` 段对齐是两项检查**，加密或 `zipalign` 不能把原本不兼容的 ELF 自动变成兼容 16 KB 页的库。[Native 打包说明](design/internals.md#native-打包与任务别名)

另有默认关闭的 **BYOS 业务 SO 内存候选**，要求输入 APK 最低 API 31、必须内存 DEX、PSO4 与包外密钥，通过密封 memfd 加载所选业务库。它不是标准文件模式，也不能仅由“开启 SO 加固”推导为已启用；配置和限制见[内存候选说明](usage.md#byos-业务-so-内存候选)。

## PSO4 与 Native VMP 如何区分

| 路线 | 输入与作用 |
|---|---|
| PSO4 SO 加固 | 处理 APK/AAB 中已编译的 ELF，选择性加密函数区域并校验密文；不把机器指令自动转换成 VM 字节码 |
| 源码级 Native VMP | 在业务 C/C++ 源码或 LLVM bitcode 构建阶段，转换明确标注且受支持的函数；需要业务构建链配合，不能用于无源码的任意第三方 `.so` |

两者可以叠加：先按 [Native VMP SDK](../native-vmp/README.md) 编译业务库，再通过 `--native-vmp-evidence` 绑定构建证据，最后由 strict PSO4 保护该库。证据接入见[使用指南](usage.md#native-vmp-构建证据与通用接入)。

PSO4 提高静态分析与篡改成本，不承诺代码无法恢复。默认包内离线密钥仍有[静态机密性边界](design/internals.md#dexb-v6-的机密性边界已知边界不是可修复的实现缺陷)；需要包外秘密时选择 [BYOS](design/byos-key-server.md) 或[受控预置](design/offline-key-provisioning.md)。已经解密并加载的代码，也不能保证对已控制的进程不可读取。

## 发布前验证什么

1. 逐项核对 `native_so`，确认目标库和全部目标 ABI 的结果，而不是只看任务成功。
2. 在目标设备执行安装、冷启动、缓存启动、JNI 调用和库对应的完整业务路径；音视频、推送、数据库等 SDK 按其实际用法测试。
3. 带真实业务数据做覆盖升级、回退与缓存重建，验证加载路径和数据保留。
4. 对照原包测量首次启动、预热启动、包体、PSS 和峰值内存；16 KB 页设备另做安装和业务验证。

完整发布范围沿用[兼容性与回归清单](process/test-checklist.md)。四 ABI 变换通过、逐库产物核验和真实设备业务通过是不同证据，不能相互替代。
