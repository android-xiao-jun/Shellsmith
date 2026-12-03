# Shellsmith 技术内参

本文维护当前包格式、密钥边界、模块接线与加载契约。命令参数见[使用指南](../usage.md)，环境和构建见[编译指南](../ops/build.md)，缓存与环境检查见[运行时安全](runtime-security.md)。

## 模块与桌面接线

| 模块 | 职责 |
|---|---|
| `crates/shield-core` | APK/AAB 预检、变换、对齐、签名与进度协议 |
| `crates/shield-ios` | Xcode 工作副本接线、Archive/Export 与签名验证 |
| `apps/shield-cli`、`apps/shellsmith-mcp` | CLI 参数/JSON 与 MCP stdio 适配 |
| `apps/shield-gui` | React 界面和 Tauri 后端，直接链接共享核心 |
| `shield-stub` | Android Java 引导、Native 解密与解释器 |
| `native-vmp` | 源码/bitcode 阶段的选择性 Native VMP |
| `tools/stats-worker` | 统计、确认报告与公开反馈接口 |

GUI 后端在阻塞任务中调用核心，任务状态由 `task_manager.rs` 统一修改，通过 `task-state` 推送不可变快照；前端按任务编号与类型过滤。`main.rs` 只做启动、状态注入和 command 注册。核心不依赖 Tauri 类型。

工具路径优先使用发布包/Tauri 资源，再使用用户及系统数据目录和开发目录；AppImage 使用 `$APPDIR` 对应资源。Windows 路径统一用 `dunce::simplified()`，子进程统一用 `no_window_command()`。具体查找实现以 `utils.rs`、`app_paths.rs` 为准，不维护逐文件目录树。

GUI 配置为 `config.toml`，证书、加密密码与项目身份在 `shield.db`，托管证书在 `keystores/`；CLI 使用独立且不保存密码的 `shield-cli.toml`。前端和任务事件只持有证书编号/元数据，密码由后端解析后进入签名调用。数据路径及恢复见[配置位置](../usage.md#配置与证书数据位置)。

## 三、加密数据格式（DEXB v6，兼容 v5）

加密 DEX 数据以 **MSHD 追加块**格式写在 `classes.dex` 文件末尾，并位于原始 DEX `file_size` 边界之后。追加完成后，最终 DEX header 的 `file_size` 会包含整个 MSHD 块；新构建默认使用 DEXB v6，运行时仍保留只读 v5 解析以支持迁移和回归：

```
[classes.dex 标准内容，原始 file_size 边界]
...
MSHD            (4 bytes ASCII magic，用于 runtime 侧定位追加块起点)
payload_len     (4 bytes u32 LE，不含 magic 和 payload_len 字段自身)
<DEXB 加密数据> (payload_len bytes，DEXB v6 格式完整内容；v5 仅兼容读取)

最终 DEX header 的 file_size = 上述标准内容 + MSHD 头部 + payload 的总长度。
```

追加块内的新 **DEXB payload** 采用 **Version 6** 格式：

```
Offset     Size      字段             说明
──────────────────────────────────────────────────────────────
0          4         magic            固定 ASCII "DEXB"
4          4         version          u32 LE = 6
8          4         dex_count        u32 LE，DEX 文件数量 N（上限 256）
12         4         flags            低 8 位为压缩层数 1/2/3；旧 v6 的 0 按 1 兼容
16         1         sig_len          签名指纹字节长度（0 表示无签名）
17         sig_len   signature        原始 APK 证书 SHA-256 指纹
                                      （大写 hex ASCII，64 字节；或空）
17+sig_len 16        build_id         每次构建随机的模块标识
33+sig_len 12        wrap_nonce       包裹 IKM 的随机 nonce
45+sig_len 2         wrapped_len      包裹 IKM 密文长度（u16 LE）
47+sig_len wrapped_len wrapped_ikm    ChaCha20-Poly1305 包裹后的 IKM
...        12        payload_nonce    业务 DEX 密文 nonce
...        *         ciphertext       ChaCha20-Poly1305 密文
                                      （含 16 字节 Poly1305 AEAD tag）
                                      解密后明文格式见下表
```

> **magic / version / dex_count / flags / sig_len / signature / build_id / nonce / wrapped_ikm 为头部字段**。v6 不直接保存明文 IKM；runtime 使用当前签名指纹和 build_id 派生包裹密钥后再解封 IKM。这里的签名指纹和 `build_id` 都会随 APK 暴露，因此该包裹层的安全收益是提高静态扫描和批量恢复成本，不是把客户端 IKM 变成不可获取的秘密；运行时仍必须假设有权限的分析者可以通过调试、Hook 或内存转储恢复解密材料。真正的授权秘密和高价值业务规则不能放在客户端。v5 仅作为迁移格式读取，新包不再生成 v5。

### 可选 BYOS：DEXB v7

默认仍输出 v6；CLI 显式配置用户 HTTPS 服务、构建凭据及 `--byos-auth` 时输出 v7。设备批准使用 `resources-byos.zip`（Android 7.0+），Play 使用 `resources-byos-play.zip`（Android 10+）。

| 顺序 | 字段 | 长度 |
|---|---|---|
| 1 | magic / version / dex_count / flags | 各 4 字节，version=7 |
| 2 | sig_len / 最终签名证书大写十六进制 SHA-256 | 1 + 64 字节 |
| 3 | build_id | 16 字节 |
| 4 | token_id_len / token_id | u16 LE + 对应字节 |
| 5 | server_url_len / server_url | u16 LE + 对应字节 |
| 6 | payload_nonce | 12 字节 |
| 7 | ciphertext + Poly1305 tag | 载荷长度 + 16 字节 |

v7 不包含 wrap_nonce、wrapped_ikm 或明文 IKM；第 1～6 行的所有字节作为 AEAD 附加认证数据。取钥成功后复用原 HKDF 与载荷结构，头部篡改、错误密钥和认证失败均拒绝。首次加载及缓存加载都访问用户服务，无离线降级。默认 DEX 缓存仍可能在应用私有目录落盘，这不是防动态提取方案。

服务须将 token 绑定到应用、最终证书和授权方式，按设备批准记录或 Google Play 证明授权。取钥协议 2 绑定本次响应公钥，使用 RSA-OAEP 加密 IKM，拒绝明文响应；详见 [BYOS 接入协议](byos-key-server.md)。只移除包内 IKM 不代表服务端授权已安全，也不代表运行后无法获得明文。

解密后的明文（payload）格式：

```
            ─── 循环 N 次（元数据区）───
字段             Size      说明
name_len         1         文件名字节长度
name             name_len  原始文件名（如 "classes.dex"）
compressed_size  4         u32 LE，Zstd 压缩后大小
original_size    4         u32 LE，原始 DEX 大小
            ─── 循环 N 次（数据区）───
compressed_data  comp_sz   按 flags 指定层数嵌套的 Zstd 压缩块（每层 level 19）
```

**格式要点：**
- `MSHD` magic：runtime 侧全文反向扫描，每个候选位置均做严格一致性校验（magic + payload_len + 文件末尾三者完全吻合），消除误命中风险
- 桌面端与 CLI 的加固状态预检会流式扫描完整 `classes.dex`，同样要求 `magic + payload_len` 恰好指向文件末尾；不依赖固定大小的尾部窗口，也不把完整 DEX 载入内存
- AEAD tag 校验失败立即报错，不返回任何明文
- 每次加固追加前，先读取 DEX header 的 `file_size` 并裁剪文件至原始边界，确保不会产生多份 MSHD
- Zstd 参数：`level = 19`（最高压缩比）

---

## 四、加解密算法

### 4.1 密钥派生（HKDF-SHA256）

```rust
pub fn derive_key(ikm: &[u8], nonce: &[u8; 12], cert_fingerprint: &[u8]) -> [u8; 32] {
    let hk = Hkdf::<Sha256>::new(Some(nonce), ikm);
    let mut okm = [0u8; 32];
    hk.expand(cert_fingerprint, &mut okm).unwrap();
    okm
}
```

- **IKM**：CLI 每次加固随机生成 32 字节，在 DEXB v6 中使用 ChaCha20-Poly1305 包裹
- **Salt**：nonce（12 字节，每次加固随机生成，写入 DEXB 头部明文区）
- **Info**：原始 APK 证书 SHA-256 指纹字节，使派生密钥绑定签名证书
- **OKM**：32 字节，直接作为 ChaCha20-Poly1305 密钥

### 4.2 ChaCha20-Poly1305 加密（CLI 侧）

```rust
pub fn encrypt(plaintext: &[u8], key: &[u8; 32], nonce: &[u8; 12]) -> Vec<u8> {
    let cipher = ChaCha20Poly1305::new(key.into());
    let nonce = Nonce::<ChaCha20Poly1305>::from_slice(nonce);
    cipher.encrypt(nonce, plaintext).expect("加密不应失败")
}
```

- 加密范围：`meta[] + data[]` 整体加密
- 输出：密文字节（末尾自带 16 字节 Poly1305 AEAD tag）
- nonce 由 `rand::thread_rng()` 每次加固随机生成，一次性使用

### 4.3 ChaCha20-Poly1305 解密（stub 侧）

```rust
pub fn decrypt(ciphertext: &[u8], key: &[u8; 32], nonce: &[u8; 12]) -> Result<Vec<u8>> {
    let cipher = ChaCha20Poly1305::new(key.into());
    let nonce = Nonce::<ChaCha20Poly1305>::from_slice(nonce);
    cipher.decrypt(nonce, ciphertext)
        .map_err(|_| anyhow!("AEAD 解密失败：密文被篡改或密钥错误"))
}
```

### 4.4 密钥材料与签名绑定

v6 不通过 Manifest 写入 `ENCRYPTION_KEY`，也不在头部直接存放 IKM。包裹密钥由 `HKDF(cert_fingerprint, build_id, info)` 派生，载荷密钥由 `HKDF(ikm, payload_nonce, cert_fingerprint)` 派生。安全边界在于：
- ChaCha20-Poly1305 AEAD 防密文篡改
- HKDF + 随机 IKM + 随机 nonce 使每次加固产生不同密文
- 证书指纹参与密钥派生，重签名后派生密钥不同，AEAD 解密直接失败
- 运行时仍会读取设备实际签名指纹并执行常数时间校验

---

### DEXB v6 的机密性边界（已知边界，不是可修复的实现缺陷）

「隐患 4」修的是**重打包防护**：v6 把证书指纹与 build_id 绑定到密钥派生，运行时会比对
实际签名，改包重签后无法解密、启动失败。这一点成立，并且有回归覆盖。

但它**不提供针对静态分析的机密性**，原因在协议的输入集合上：

- 包裹密钥 `derive_envelope_key(证书指纹, build_id)` 的两个输入都以明文写在 DEXB 头部；
- 包裹后的 IKM、载荷 nonce 与密文同样在头部可见。

因此仅凭 APK 文件本身（不需要设备、不需要原始证书、不需要 Root 或 Frida）即可算出包裹密钥、
还原 IKM，进而用同一份 IKM 派生 `dexb/v6`、`xop-pvm2`、`assets-pas2`、`native-so` 四路密钥，
解出全部业务 DEX、PVM2 虚拟化字节码、加密 assets 与业务 `.text`。该性质由
`crates/shield-core/src/dex_packer/packer.rs` 的 `parse_bin` 辅助函数与
「离线仅凭包内头部即可还原 IKM 与载荷」测试直接证明，`dex_packer/crypto.rs` 的注释也早已写明
「不是客户端秘密存储」。

要真正获得机密性，必须让**首次解密所需的秘密也不在 APK 中**，通过受控预置或鉴权取钥获得。单纯把已公开的 IKM 用设备 Keystore 重新包裹，只是换了密钥存储方式，不能满足“仅凭 APK 无法解密”：

默认 v6 的对外说明是提高逆向与篡改成本，不提供载荷机密性。当前可选的 [BYOS 模式](byos-key-server.md)通过使用方服务授权取钥，安装身份与设备上的密钥存储不能替代可信的首次秘密来源。

显式的 [USB 受控预置模式](offline-key-provisioning.md) 复用 v7 包外取钥载荷，首次解密秘密独立交给设备密钥提供器，
不经过 v6 的公开包裹恢复路径。默认安装即用模式和既有 v6 产物仍保留本节所述边界。

---


## 五、shield-stub 详解

### 5.1 Java 壳层启动时序

```
StubApp.attachBaseContext(base)
    │
    ├─[1] super.attachBaseContext(base)
    │
    ├─[2] exemptHiddenApi()
    │         VMRuntime.setHiddenApiExemptions(["L"])
    │         豁免所有 Android 9+ 隐藏 API 限制
    │
    ├─[3] Ld.extractDexFiles(ctx)
│         每次启动先执行 Native 环境安全检查
│         检查 app_dex/v{versionCode}/ 缓存目录
│         ├─ 命中缓存：直接返回已落地的 DEX 列表
│         └─ 未命中：
│               ZipFile 读取 APK 中的 classes.dex → byte[]
│               JNI → Rust: q(ctx, dexData)
│                   ├─ 全文反向扫描 MSHD magic（严格一致性校验）
│                   ├─ 读取 DEXB v6 头（签名、build_id、包裹 IKM）
│                   ├─ 当前签名指纹参与 HKDF-SHA256 派生 ChaCha20 密钥
│                   ├─ ChaCha20-Poly1305 解密（含 AEAD 校验）
│                   ├─ v5：回调 Ld.getSignatureSha256(ctx)
│                   │        → timing_safe_eq 比对签名指纹
│                   │        → 不匹配抛出 SecurityException
│                   └─ 逐个 Zstd 解压 → 落地到 app_dex/v{versionCode}/
│
    ├─[4] Ld.p(classLoader, dexPaths, optDirPath)
    │         JNI 层调用 DexPathList.addDexPath()（不受 hidden API 限制）
    │         返回 false 时降级到 Java 反射 addDexPath
    │         新增 elements 移到数组前端（app 类优先）
    │
    └─[5] makeRealApp(base.getClassLoader(), base)
              用 PathClassLoader（已含 app DEX）加载真实 Application
              反射调用 Application.attach(base)

StubApp.onCreate()
    ├─[6] replaceAppReferences(realApp)
    │         替换 ActivityThread.mInitialApplication
    │         替换 ActivityThread.mAllApplications 列表中的引用
    │         替换 LoadedApk.mApplication
    │
    ├─[7] ARouterCompat.prepareARouterRouteMap(this)（按需）
    │
    └─[8] realApp.onCreate()
```

### 5.2 JNI 接口

native 方法通过 `JNI_OnLoad` 中的 `RegisterNatives` 动态绑定，Rust 函数符号不出现在 `.dynsym` 动态符号表，切断可读性。
绑定的类名和方法名在编译期由环境变量常量注入，构建时由 `build.rs` 解析 R8 `mapping.txt` 后生成：

| 编译期常量 | 说明 |
|---|---|
| `env!("STUB_BINLOADER_CLASS")` | R8 混淆后的壳类内部路径（如 `msk/b`） |
| `env!("STUB_METHOD_INJECT_DEX")` | R8 混淆后的 DEX 注入方法名（对应 Java `p`） |
| `env!("STUB_METHOD_EXTRACT_DECRYPT")` | R8 混淆后的 DEX 解密提取方法名（对应 Java `q`） |
| `env!("STUB_METHOD_GET_SIG")` | R8 混淆后的签名获取方法名（对应 Java `getSignatureSha256`，此方法被 keep 故不变） |

绑定的两个函数：

```
f1  ←→  Ld.p(ClassLoader classLoader, String[] dexPaths, String optDirPath) → boolean
        DEX 注入：通过 JNI 将解密后的 DEX 插入 PathClassLoader。
        成功返回 JNI_TRUE，失败返回 JNI_FALSE（Java 层降级到反射方案）。

f2  ←→  Ld.q(Context ctx, byte[] dexData) → byte[][]
        DEX 解密：从 classes.dex 末尾提取 MSHD payload，解密解压后返回各 DEX 字节数组。
        ctx 由调用方（attachBaseContext 阶段）显式传入，规避 ActivityThread.currentApplication()
        在 Application 初始化阶段返回 null 的问题。
```

**签名校验流程（v6 格式）：**
1. 解析 DEXB v6 头，读取 `expected_signature` 与 `build_id`
2. 调用 `Ld.getSignatureSha256(ctx)` 获取设备当前 APK 实际签名指纹
   - 使用传入的 `ctx`，不依赖 `ActivityThread.currentApplication()`（该阶段返回 null）
   - Android 9 及以上读取 `SigningInfo.getApkContentsSigners()`，旧系统读取 `PackageInfo.signatures`
   - 两条路径都要求当前内容签名证书恰好一个，并对 `Signature.toByteArray()` 的证书 DER 计算 SHA-256
3. `timing_safe_eq(expected, actual)` 常数时间比对，防时序攻击
4. 不匹配时抛出 `java.lang.RuntimeException`，中断加载

### 5.3 DEX 注入机制

**核心原则：不创建任何中间 ClassLoader，所有 app 类的 defining loader 始终是原始 PathClassLoader。**

API 24 及以上优先使用 JNI 路径（不受 hidden API 限制）：

```rust
// f1（Ld.p JNI 实现）
FindClass("dalvik/system/BaseDexClassLoader")
→ GetFieldID → pathList 字段
→ GetObjectField → pathList 对象
→ FindClass("dalvik/system/DexPathList")
→ GetMethodID → addDexPath(String, File)
→ CallVoidMethod 调用
```

API 24 及以上的降级路径（Java 反射，`p` 返回 false 时）：

```java
Method addDexPath = pathList.getClass().getDeclaredMethod("addDexPath", String.class, File.class);
addDexPath.setAccessible(true);
addDexPath.invoke(pathList, dexFile.getAbsolutePath(), optDir);
```

`addDexPath` 内部将 DEX 直接注册到 PathClassLoader（`definingContext`），天然避免 `multiple class loaders` 问题。

API 21～23 没有 `addDexPath(String, File)`，由 `DexInjector` 直接调用系统的 Element 工厂并前插到原 `PathClassLoader`：

| 系统 | Element 工厂 | 参数签名 |
|------|--------------|----------|
| API 21～22 | `makeDexElements` | `ArrayList<File>, File, ArrayList<IOException>` |
| API 23 | `makePathElements` | `List<File>, File, List<IOException>` |

实现按系统版本确定首选方法名，并保留另一个名称作为厂商系统兼容回退。工厂返回的 Element 必须放在壳 Element 之前，确保业务类优先；构造过程中产生的 `dexElementsSuppressedExceptions` 会合并回系统字段并作为加载失败抛出，不允许静默丢失部分 DEX。

**兼容性：**
- Android 5.0～6.0（API 21～23）：Element 工厂注入，已通过 API 21/23 官方 ARM64 模拟器回归；Android 6.0 工控设备已验证首次安装、清除数据、覆盖安装、多 DEX、Native 库和主要业务功能
- Android 7.0（API 24）及以上：`addDexPath(String, File)` 注入
- API 26+ `optimizedDirectory` 参数被忽略（传 null）
- Android 4.4（API 19～20）：通过独立的工控兼容资源提供；r25c、Rust 1.77.2 的 Native 构建、Dalvik 双 DEX 注入、自定义 Application、首次安装、清除数据和覆盖安装已在 API 19 模拟器通过，同一 APK 也已通过 API 21、23 跨版本回归，Android 4.4.2 `armeabi-v7a`/NEON 工控真机已确认正常运行，详见 [Android 4.4 工控兼容设计](../ops/build.md#android-44-工控构建)

### 5.4 ARouter 路由表补注册

| 方式 | 检测标志 | 处理 |
|------|---------|------|
| arouter-register Gradle plugin | `LogisticsCenter.registerByPlugin = true` | 已通过 plugin 静态注入，跳过补注册 |
| 运行时扫描 | `registerByPlugin = false` | 加固阶段只收集 `Root`、`Providers`、`Interceptors` 注册入口；壳在真实 Application 启动前调用 `LogisticsCenter.register()` 并设置完成标志 |

补注册必须发生在真实 `Application.onCreate()` 之前。ARouter 1.5.1 的 `ARouter.init()` 会在 `LogisticsCenter.init()` 后立即执行 `_ARouter.afterInit()`，此时就会查找并缓存 `InterceptorService`；如果等宿主初始化完成后再补路由表，缓存字段已经是 `null`，后续普通路由跳转会触发空指针。

---

## Native 打包与任务别名

本文维护 Native 库压缩、ZIP 对齐、ELF 页大小和壳库任务别名的现行契约。用户操作见[使用指南](../usage.md)，源码级函数虚拟化见 [Native VMP SDK](../../native-vmp/README.md)。

### 压缩与对齐

加固流程读取原 Manifest 的 `android:extractNativeLibs`，按三态传递到核心 ZIP 重写阶段：

| 原值 | 输出规则 |
|---|---|
| `false` | 所有 `lib/**/*.so` 使用 ZIP `Stored`，数据偏移按 16 KB 对齐 |
| `true` | 保留重打包后的压缩策略，不改 Manifest |
| 未设置 | 保留平台和原构建策略，不主动写入属性 |

`extractNativeLibs=false` 要求系统直接映射 APK 中的库。压缩的 `.so` 即使通过 ZIP 对齐检查，仍可能报 `INSTALL_FAILED_INVALID_APK: Failed to extract native libraries`。原 APK 没有 Native 库、加固后首次注入壳库时也必须执行相同策略。

以下三项分别验证，不能互相替代：

- ZIP `Stored`：允许从 APK 直接映射。
- ZIP 16 KB 对齐：保证条目数据偏移符合要求。
- ELF `LOAD` 段对齐：保证库本身支持目标设备页大小。

`zipalign -c -P 16 -v 4` 只检查 ZIP 偏移。签名流程的通用对齐不能补救加固阶段错误的压缩策略；不得通过强制改成 `extractNativeLibs=true` 交付修复。

### 模块职责与失败处理

- `protect::manifest` 解析原属性，`protect_api` 在当前任务中传递策略。
- `zipalign` 按策略处理压缩与数据对齐，Native ELF 审计检查架构、依赖和段对齐。
- GUI/CLI 展示核心错误，不另设打包策略开关。
- 路径异常、重复条目、缺少 ABI 壳库、压缩或对齐不符时终止，不交付不完整输出。
- AAB 库可能位于 ABI split；运行时检查 `sourceDir` 与 `splitSourceDirs`。分发及证书边界见 [AAB 用法](../usage.md#aab-加固与分发边界)。

### 壳库任务别名

资源包内部保留规范名称 `libmocikashield.so`；每次加固为输出选择一个 16 字节的小写字母主体，同一任务各 ABI 使用同名库。名称不得覆盖原 APK 任意 ABI 下的业务库，不冒充应用或第三方 SDK，不增加 GUI 配置。

资源 `metadata.json` 的名称协议为：

```json
{
  "native_library": "libmocikashield.so",
  "native_name_placeholder": "mocikanativeslot",
  "native_name_length": 16,
  "native_name_scheme": 1
}
```

加固端同步改写库名和 Stub DEX 中完整的 `mocikanativeslot` 字符串，保持长度并重算 DEX 校验值。替换前必须检查实际相邻 `string_ids` 的排序；当前候选使用 `modular...`，不能恢复会越过 BYOS 字符串 `module` 的旧候选。未支持的排序边界、占位符异常或名称冲突均拒绝，失败时保留原 DEX。

标准与 API 19 资源使用同一名称契约。协议缺失、未知版本、无法生成无冲突候选、注入后仍有规范名称或占位符时失败，不回退到固定品牌名。实现和边界检查见 `crates/shield-core/src/protect/native_alias.rs`。

任务别名仅减少固定文件名特征，不改变密钥格式或 JNI 语义，也不隐藏 ELF 内容、加载行为或加固事实。

### 回归要求

同时覆盖原 APK 有/无 Native 库、Manifest 三态、各受支持 ABI，以及首次安装、缓存启动、清数据和同签覆盖升级。API 19、Android 9 共享库、ARouter 与 16 KB 路径按改动范围加入[兼容性矩阵](../process/test-checklist.md#兼容性矩阵)。

名称变更不得修改业务库、ELF 工具链、缓存身份或原始输入。发布前按[回归清单](../process/test-checklist.md)分别核验压缩、ZIP 偏移、ELF 段和设备安装启动；本地结构通过不能替代目标设备和 Play 分发验证。

## 统一 APK 预检模型

`shield-core::preflight_apk` 是加固前 ZIP、DEX、签名和 ABI 规则的唯一入口。它不修改输入 APK，也不依赖 GUI 状态；Tauri 在此基础上只读解析 APK 内的二进制 Manifest，补充安装形态与 Android 兼容事实，再统一映射为 IPC 数据。前端只按稳定检查代码展示本地化文案。

预检结果由三部分组成：

- `verdict`：`ready`、`warning`、`blocked`，按最严重检查项汇总。
- `checks`：稳定检查代码、严重级别与有限动态明细；检查代码不直接使用界面文案。
- `facts`：APK 大小、DEX 数量和总体积、Native 库数量与压缩数量、ABI 集合等只读事实。

当前稳定检查代码如下：

| 检查代码 | 含义 | 阻断条件 |
|----------|------|----------|
| `apk_structure` | 必要 ZIP 结构 | 缺少 `AndroidManifest.xml` 或根目录标准 `classes*.dex` |
| `already_protected` / `not_protected` | Shellsmith 载荷状态 | 已存在有效 MSHD 载荷 |
| `signature` / `unsigned` | APK 签名状态 | 未签名或签名验证失败 |
| `certificate` / `certificate_mismatch` | 原 APK 与输出证书关系 | 自动签名证书不一致或无法读取 |
| `dex_profile` | DEX 数量和总体积 | 仅记录事实，不单独阻断 |
| `runtime_abi` | 所选目标系统与 ABI 的关系 | Android 4.4 出现非 `armeabi-v7a`；标准运行时仅有未支持架构 |
| `native_packaging` | SO 数量和压缩情况 | 仅记录事实，最终打包仍服从 Manifest 策略 |
| `manifest_sdk` | `minSdkVersion`、`targetSdkVersion` | 仅记录事实，不因未知数值误判 |
| `split_apk` | 所选 APK 是否为 split | 检测到 `manifest split`，要求用户提供 base APK |
| `native_manifest` | `extractNativeLibs` 三态 | 仅记录事实；`false` 时加固过程按未压缩库策略重打包 |
| `http_legacy` | `org.apache.http.legacy` 声明 | 仅记录兼容信号，保留既有 Android 9 处理 |

Manifest 解析器直接读取 APK 内的 Android 二进制 XML 字符串池和元素属性，不调用 apktool、不展开资源、不创建临时目录；解析失败仅给出 `manifest_unreadable` 风险提示，不覆盖核心预检结论。未知 ABI 与支持 ABI 并存时标记为 `warning`，用户确认后可继续；确定会生成不可运行产物的条件使用 `blocked`。签名方案明细、ELF 16 KB 条件和第三方壳信号只有在能够稳定解析且不会误判后才加入，禁止用文件名猜测或把占位检查伪装成已支持能力。
