# Shellsmith — 编译指南

## 开发环境

| 工具 | 版本要求 | 说明 |
|------|----------|------|
| Rust | 与 CI 工具链一致 | 使用 rustup；API 19 另用 1.77.2 |
| Java / JDK | 17+ | 必须为完整 JDK，且 `java`、`javac`、`keytool` 均需在 PATH |
| Android SDK | Platform 35 | 需设置 `ANDROID_HOME` |
| Android build-tools | 35.0.0 | 提供 `d8` 等 Android 构建工具 |
| Android NDK | 29.0.14206865 + 25.2.9519653 | 标准资源使用 r29；Android 4.4 兼容资源使用 r25c |
| cargo-ndk | 最新 | Android 交叉编译 |
| Node.js / npm | Node.js 22+ | React 前端构建 |
| tauri-cli | 最新 | GUI 构建驱动（Tauri GUI 需要） |
| Xcode | 完整 Xcode，iOS 13+ SDK | 仅 macOS iOS Archive/导出需要；Command Line Tools 不够 |

---

### Linux 构建依赖

Linux 下构建 Tauri 桌面包时，除 Rust / Node.js / Java / Android SDK 外，还需要系统包：

```bash
sudo apt update
sudo apt install -y \
  build-essential \
  curl \
  wget \
  file \
  libwebkit2gtk-4.1-dev \
  libgtk-3-dev \
  libxdo-dev \
  libayatana-appindicator3-dev \
  librsvg2-dev \
  libssl-dev \
  pkg-config \
  patchelf \
  libfuse2
```

- `file`、`wget`：Tauri / linuxdeploy 在 AppImage 打包流程中会用到
- `libxdo-dev`、`librsvg2-dev`：属于 Tauri 官方 Linux 前置依赖
- `libfuse2`：用于 AppImage 运行时兼容，CI 也保持安装
- 发布构建建议使用 Ubuntu 22.04 或 Debian 12 作为基线，避免把 glibc 要求抬高

### Windows 构建环境

Windows 发布必须在原生 MSVC 环境完成。在已安装 Scoop 的主机，从仓库根目录执行 `scripts/setup-windows-dev.ps1`；Visual Studio Build Tools 的 C++ 桌面工作负载需手动安装。确认完整 JDK 17、Node.js 22+、Android SDK/NDK、NSIS 与 Rust targets 可用，再运行 `scripts/release-windows.ps1`。发布脚本会检查依赖，不以 Linux/macOS 交叉编译代替 Windows 原生验证。

## 快速开始（Makefile）

```bash
make build-stub             # ① 从源码重建 Packer，再构建 Android 壳
make build-cli              # ② 编译 shield 与 shellsmith-mcp
make build-mcp              # 仅编译 MCP Server
make build-gui              # ③ 构建桌面 GUI Tauri 版（需先 build-stub）
make build-all              # build-stub + build-cli + build-gui（Tauri）
make test                   # 运行 Android 核心、iOS 核心、CLI 与 MCP 单元测试
make test-pvm2              # 从源码重建并验证通用 DEX 方法保护
make clean                  # 清理所有构建产物
```

> **构建顺序约束**：`shield`（CLI）和 GUI 运行时均依赖 `resources.zip`，必须先执行 `make build-stub`。

日常释放磁盘空间时，不要直接使用 `make clean` 或 `cargo clean`：当前验收 APK、逐产物
报告、设备测量和本机 `.app` 也保存在 `target/`，整体清理会一起删除。确认没有构建正在
执行后，可以清理各 Cargo 构建配置目录下的 `incremental/`、`deps/`、`build/` 和
`.fingerprint/`；这些缓存可重新生成，下次编译会变慢。保留最终二进制及其 `tools/`、
`resources/`、`licenses/`、`bundle/`，并保留 `shield-stub/build/outputs/resources/`
及仍需复核的验收目录。`node_modules/` 是本机开发依赖，有继续开发需求时不必删除。

源码、测试样本、`third_party/`、`tools/` 和历史设计文档不能仅凭目录名称判定无用；删除
前须检查构建、运行及文档引用。应用数据目录中的 `shield.db`、`config.toml`、证书和
项目保护备份不属于构建缓存。

iOS 代码本身可以在没有完整 Xcode 时编译和执行静态检查；只有 `protect-ios` 的 Archive/Export 阶段需要在 macOS 选择完整 Xcode：

```bash
sudo xcode-select -s /Applications/Xcode.app/Contents/Developer
xcodebuild -version
cargo test -p shield-ios
```

如果 `xcodebuild -version` 指向 `/Library/Developer/CommandLineTools` 并报错，Shellsmith 会阻断构建，不会把静态检查伪报为已完成 Archive。

---

## 分步说明

### 1. 构建 shield-stub（Android 壳模块）

```bash
make build-stub
# 等价于：bash scripts/build-stub.sh
```

**Linux / macOS**：运行 `scripts/build-stub.sh`
**Windows**：运行 `scripts\build-stub.ps1`（Makefile 自动选择）

输出：`shield-stub/build/outputs/resources/resources.zip`

壳运行时（静态链入的 Xop PVM2 解释器）直接编译仓库内的 `third_party/xopprotector/native/src/main/cpp`，
不需要检出外部仓库。该目录同时保存了内置打包器 `tools/xop-pvm2-packer.jar` 的 Java 源码，
使用 `make build-pvm2` 重建打包器，`make build-stub` 已将它作为前置步骤。打包器构建复用 `tools/xop-pvm2-packer.jar` 中锁定摘要的外部依赖，但全部 `com/yqsh/` 类由当前源码重编译。`python3 scripts/build_pvm2_packer.py --check` 可核对分发 JAR；旧 JAR 的来源信息不能由同一个镜像版本替代。
若要用更新版本的 XopProtector 覆盖，设置 `MOCIKA_XOP_ROOT` 指向新的检出即可，
但必须同时确认内置打包器与该检出同源（发布流程会校验两侧的镜像格式版本）。

首次执行前需添加 Android Rust 编译目标：

```bash
rustup target add aarch64-linux-android armv7-linux-androideabi \
                  i686-linux-android x86_64-linux-android
```

### 2. 编译 shield-cli 与 MCP Server

```bash
make build-cli
# 等价于：cargo build --release -p shield-cli -p shellsmith-mcp

make build-mcp
# 仅编译：cargo build --release -p shellsmith-mcp
```

输出（Linux / macOS）：`target/release/shield`、`target/release/shellsmith-mcp`
输出（Windows）：`target\release\shield.exe`、`target\release\shellsmith-mcp.exe`

MCP Server 的启动参数、客户端配置、工具清单和安全边界见 [MCP Server](../mcp.md)。

### 3. 构建 shield-gui（Tauri 桌面应用）

```bash
make build-gui
# 等价于：cd apps/shield-gui && cargo tauri build --no-bundle
```

Linux 首次构建前请先安装 Tauri 所需系统依赖，见 [environment.md](build.md#linux-构建依赖)。

输出（Linux / macOS）：`target/release/mocika-shield`
输出（Windows）：`target\\release\\mocika-shield.exe`

如需生成 `.AppImage`、`.deb`、`.dmg`、NSIS `.exe` 等正式 bundle，请使用下方发布脚本，而不是 `make build-gui`。

GUI bundle 会把 `tools/xop-pvm2-packer.jar` 作为默认 PVM2 Packer 内置，并同时携带 `tools/licenses/XopProtector-*` 的 Apache-2.0 许可与 NOTICE。Packer 产物要求 Java 17+；用户在 GUI 中选择外部兼容 JAR 时会覆盖内置版本。

> **本机测试规则**：如果目的是在本机实际验证 GUI 效果、签名、加固等完整桌面流程，不要只使用 `make build-gui` 产出的裸二进制。应构建对应平台的正式应用包；在 macOS 上默认使用 `.app` / `.dmg` 产物进行测试。

## 发布包构建

### Linux / macOS

```bash
# CLI-only 发布包（维护者本地使用）
make release VERSION=x.y.z

# 仅 CLI 发布包（本地生成，不由 GitHub Release 上传）
bash scripts/release-cli.sh x.y.z

# Linux 本地发布（默认 GUI + CLI；CI 设置 SKIP_CLI_RELEASE=1 只上传 GUI）
VERSION=x.y.z make release-linux

# macOS 本地发布（默认 GUI + CLI；CI 设置 SKIP_CLI_RELEASE=1 只上传 GUI）
VERSION=x.y.z make release-macos
```

macOS 默认生成仅供本机测试的 adhoc 包。对外分发必须先把 Apple Developer ID
证书导入钥匙串，并把公证凭据存进钥匙串（不把密码写进脚本或环境变量）：

```bash
xcrun notarytool store-credentials mocika-notary \
  --apple-id you@example.com \
  --team-id TEAMID \
  --password APP_SPECIFIC_PASSWORD

MACOS_RELEASE_MODE=developer-id \
MACOS_SIGN_IDENTITY="Developer ID Application: Example Corp (TEAMID)" \
MACOS_NOTARY_PROFILE=mocika-notary \
VERSION=x.y.z make release-macos
```

`developer-id` 模式会启用 hardened runtime，签署 `.app` 和 `.dmg`，等待 Apple
公证，装订并验证 ticket，再执行 Gatekeeper 检查。证书、钥匙串 profile、公证或
Gatekeeper 任一步缺失/失败都会终止构建，不会退回 adhoc 包。成功产物文件名带
`_notarized`；不带该后缀的本地包不得作为免提示外部分发包。

### Windows（必须在 Windows 原生环境执行）

```powershell
# Windows 本地发布（默认 GUI + CLI；CI 设置 SKIP_CLI_RELEASE=1 只上传 GUI）
.\scripts\release-windows.ps1 -Version x.y.z
```

---

## 发布包结构

### CLI 本地发布包

```
Shellsmith-x.y.z/
├── bin/
│   └── shield              # 可执行文件（Windows 为 shield.exe）
├── lib/
│   ├── apktool.jar
│   ├── apksigner.jar
│   └── xop-pvm2-packer.jar
├── resources/
│   ├── resources.zip       # Android 5+ 完整运行时
│   └── resources-api19.zip # Android 4.4 ARMv7 兼容运行时
├── licenses/               # XopProtector 许可证与声明
└── README.md
```

### GUI 发布包

| 平台 | 产物 |
|------|------|
| Linux（Tauri） | `Shellsmith_x.y.z_linux_amd64.AppImage`、`Shellsmith_x.y.z_linux_amd64.deb` |
| macOS（Tauri） | `Shellsmith_x.y.z_macos_universal.dmg` |
| Windows | `Shellsmith_x.y.z_windows_x64_setup.exe` |

---

## Android 4.4 工控构建

标准资源使用 NDK `29.0.14206865`；API 19 资源固定使用 NDK r25c `25.2.9519653`、Rust `1.77.2` 和独立的 `shield-stub/compat/api19-rust/Cargo.toml`/版本 3 锁文件，引用同一份生产源码。目标只包含 `armeabi-v7a`/NEON，不能混入现代 ARM64/x86 库，也不降低原应用自身的最低系统要求。

缺少工具链、目标或 ELF/API19 审计失败时不生成兼容包，不将标准资源复制改名为 `resources-api19.zip`。自定义 NDK 可用 `ANDROID_NDK_API19_ROOT`，仍须精确匹配 r25c。新增 Native 依赖后执行：

```bash
bash scripts/verify-android-api19-native.sh
ANDROID_SERIAL=目标设备 tests/scripts/run-api19-native-probe.sh
ANDROID_SERIAL=目标设备 tests/scripts/run-api19-protect-e2e.sh
```

产物位于 `shield-stub/build/experiments/api19/`。工控 GUI 选择、Dalvik 多 DEX、真实 Application、首次/缓存启动、清数据及同签升级均按声明设备范围验收；ARMv7/NEON 的证据不能外推到非 NEON 或其他硬件业务。

## 常见问题

### cargo-ndk / tauri-cli / npm 未安装

```bash
cargo install cargo-ndk
cargo install tauri-cli --version '^2'
node --version
npm --version
```

Windows 发布脚本会自动检测并安装缺失的 cargo 工具。

### Linux：`failed to run linuxdeploy`

这通常不是代码问题，而是 Linux Tauri / AppImage 打包依赖不完整。

优先检查是否已安装 [environment.md](build.md#linux-构建依赖) 中列出的系统包，尤其是：

- `file`
- `wget`
- `libxdo-dev`
- `librsvg2-dev`
- `libfuse2`

仓库的完整手动 `CI` 包含 Linux Tauri bundle 冒烟检查；修改 Tauri 打包链路后应主动运行，无需等到打 tag 再排查。

### NDK 未找到

```bash
# 检查已安装版本
ls $ANDROID_HOME/ndk/

# 设置环境变量（优先级高于 build.gradle 内硬编码路径）
export ANDROID_NDK_ROOT=$ANDROID_HOME/ndk/29.0.14206865
```

如果本机没有 CI 固定的 NDK，可在标准 Stub 构建时显式选择已安装的兼容版本；这只用于本地验证，发布 CI 仍使用锁定版本：

```bash
MOCIKA_NDK_VERSION=28.2.13676358 \
MOCIKA_RUST_TOOLCHAIN=stable \
MOCIKA_GRADLE_BIN=/path/to/gradle \
  ./scripts/build-stub.sh
```

### Rust 目标未安装

```bash
rustup target add aarch64-linux-android armv7-linux-androideabi \
                  i686-linux-android x86_64-linux-android

# Windows GUI（MSVC 工具链）
rustup target add x86_64-pc-windows-msvc
```

### Gradle 构建失败

```bash
# 清理缓存后重新构建
./shield-stub/gradlew -p shield-stub clean
make build-stub
```

### Windows：`make` 命令不存在

通过 Scoop 安装：

```powershell
scoop install make
```

### Windows：路径问题（UNC 前缀）

VirtualBox 共享文件夹等场景下 `current_exe()` 可能返回 `\\?\UNC\...` 格式路径。
代码已通过 `dunce` crate 自动规范化，无需手动处理。

### Stub DEX 结构预算

`make audit-stub-dex` 使用 `scripts/stub-dex-limits.json` 检查字节数、类、方法、字段和字符串。1.12.0 新增 Native 缓存认证、ELF 内存布局与包外密钥接入后，Linux 干净构建的标准 Stub 为 78,036 字节、43 类、641 方法、151 字段、939 字符串；已完成真机业务与性能验收的固定资源为 78,040 字节，其余四项相同。

本轮按新增功能更新结构预算为 80,000 字节、44 类、650 方法、155 字段、960 字符串，保留小幅构建差异余量。结构超限仍阻断构建；启动 20% 和 PSS 30 MiB 的性能门禁保持独立，不以修改结构预算替代性能验收。
