#!/bin/bash

# Shellsmith - Runtime库构建脚本
# 用途：生成stub-classes.dex和Native库资源包

set -e

# 脚本位于 scripts/，PROJECT_ROOT 为上一级
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

# 颜色定义
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m'

echo -e "${GREEN}================================================${NC}"
echo -e "${GREEN}Shellsmith - shield-stub 构建${NC}"
echo -e "${GREEN}================================================${NC}"
echo ""

# 切换到项目根目录
cd "$PROJECT_ROOT"

# 检查是否在项目根目录
if [ ! -f "Cargo.toml" ] || [ ! -d "shield-stub" ]; then
    echo -e "${RED}错误: 请在项目根目录运行此脚本${NC}"
    exit 1
fi

# 检查必要工具
echo -e "${BLUE}检查必要工具...${NC}"

if ! command -v java &> /dev/null; then
    echo -e "${RED}错误: 未找到Java，请安装JDK 17+${NC}"
    exit 1
fi

if [ ! -f "shield-stub/gradlew" ]; then
    echo -e "${RED}错误: 未找到 shield-stub/gradlew${NC}"
    exit 1
fi

# 检查 Android SDK
if [ -z "$ANDROID_HOME" ] && [ -z "$ANDROID_SDK_ROOT" ]; then
    echo -e "${RED}错误: 未设置ANDROID_HOME或ANDROID_SDK_ROOT环境变量${NC}"
    echo -e "${YELLOW}请安装Android SDK并设置环境变量${NC}"
    exit 1
fi

ANDROID_SDK="${ANDROID_HOME:-$ANDROID_SDK_ROOT}"
echo -e "${GREEN}✓ Android SDK: $ANDROID_SDK${NC}"

# CI 默认使用 Android NDK 29；本机校验可以选择已安装的兼容版本。
NDK_VERSION="${MOCIKA_NDK_VERSION:-29.0.14206865}"
PINNED_NDK_PATH="$ANDROID_SDK/ndk/$NDK_VERSION"
if [ -d "$PINNED_NDK_PATH" ]; then
    ANDROID_NDK_PATH="$PINNED_NDK_PATH"
else
    ANDROID_NDK_PATH="${ANDROID_NDK_ROOT:-${NDK_HOME:-$PINNED_NDK_PATH}}"
fi
if [ ! -d "$ANDROID_NDK_PATH" ]; then
    echo -e "${RED}错误: 未找到 Android NDK $NDK_VERSION${NC}"
    echo -e "${YELLOW}  期望路径: $ANDROID_NDK_PATH${NC}"
    echo -e "${YELLOW}  请通过 Android Studio SDK Manager 安装 NDK $NDK_VERSION${NC}"
    echo -e "${YELLOW}  或设置环境变量: export ANDROID_NDK_ROOT=/path/to/ndk/$NDK_VERSION${NC}"
    exit 1
fi
echo -e "${GREEN}✓ Android NDK: $ANDROID_NDK_PATH${NC}"
export ANDROID_NDK_ROOT="$ANDROID_NDK_PATH"

# 检查 Rust 工具链（rustup + cargo）
if ! command -v rustup &> /dev/null; then
    echo -e "${RED}错误: 未找到 rustup，请先安装 Rust 工具链${NC}"
    echo -e "${YELLOW}  下载: https://rustup.rs/${NC}"
    exit 1
fi
if ! command -v cargo &> /dev/null; then
    echo -e "${RED}错误: 未找到 cargo，请先安装 Rust 工具链${NC}"
    echo -e "${YELLOW}  下载: https://rustup.rs/${NC}"
    exit 1
fi
echo -e "${GREEN}✓ Rust 工具链: 已安装${NC}"

# 检查 cargo-ndk
if ! command -v cargo-ndk &> /dev/null; then
    echo -e "${RED}错误: 未安装 cargo-ndk${NC}"
    echo -e "${YELLOW}  请运行: cargo install cargo-ndk${NC}"
    exit 1
fi
echo -e "${GREEN}✓ cargo-ndk: $(cargo-ndk --version 2>/dev/null || echo '已安装')${NC}"

# 检查 Android Rust 目标架构
REQUIRED_TARGETS=(
    "aarch64-linux-android"
    "armv7-linux-androideabi"
    "i686-linux-android"
    "x86_64-linux-android"
)
MISSING_TARGETS=()
INSTALLED_TARGETS=$(rustup target list --installed 2>/dev/null)
for t in "${REQUIRED_TARGETS[@]}"; do
    if ! echo "$INSTALLED_TARGETS" | grep -q "^$t"; then
        MISSING_TARGETS+=("$t")
    fi
done
if [ ${#MISSING_TARGETS[@]} -gt 0 ]; then
    echo -e "${YELLOW}⚠ 缺少 Android Rust 目标架构，正在安装...${NC}"
    for t in "${MISSING_TARGETS[@]}"; do
        echo -e "  安装: $t"
        rustup target add "$t"
    done
fi
echo -e "${GREEN}✓ Android Rust targets: 全部就绪${NC}"

# 创建输出目录
STUB_BUILD_DIR="shield-stub/build"
RUNTIME_MIN_API=21
DEX_MIN_API=19
BYOS_CAPABILITY=false
PROTECTED_RESOURCES_V1=false
BYOS_AUTH=none
BYOS_RESOURCE=resources-byos.zip
if [ "${MOCIKA_BYOS_RUNTIME:-0}" = "1" ]; then
    STUB_BUILD_DIR="shield-stub/build-byos"
    BYOS_AUTH=device_approval
    PROTECTED_RESOURCES_V1=true
    RUNTIME_MIN_API=24
    if [ "${MOCIKA_BYOS_PLAY_INTEGRITY:-0}" = "1" ]; then
        STUB_BUILD_DIR="shield-stub/build-byos-play"
        BYOS_AUTH=play_integrity
        PROTECTED_RESOURCES_V1=false
        RUNTIME_MIN_API=29
        BYOS_RESOURCE=resources-byos-play.zip
    fi
    DEX_MIN_API=$RUNTIME_MIN_API
    BYOS_CAPABILITY=true
fi
OUTPUT_DIR="$STUB_BUILD_DIR/outputs/resources"
mkdir -p "$OUTPUT_DIR"
echo -e "${GREEN}✓ 创建输出目录: $OUTPUT_DIR${NC}"
echo ""

# ==========================================
# 步骤1: 构建Native库（Rust）
# ==========================================
echo -e "${BLUE}步骤1: 构建Rust Native库...${NC}"
echo -e "${YELLOW}架构: arm64-v8a, armeabi-v7a, x86, x86_64${NC}"

# Rust构建通过buildRustLibs任务自动执行，无需单独调用
echo -e "${GREEN}✓ Rust构建将在AAR构建时自动执行${NC}"
echo ""

# ==========================================
# 步骤2: 构建 shield-stub AAR（含 R8 混淆）
# ==========================================
echo -e "${BLUE}步骤2: 构建 shield-stub AAR（含 R8 混淆）...${NC}"

GRADLE_CMD="${MOCIKA_GRADLE_BIN:-./shield-stub/gradlew}"
"$GRADLE_CMD" --no-daemon -p shield-stub assembleRelease

if [ $? -ne 0 ]; then
    echo -e "${RED}错误: shield-stub AAR构建失败${NC}"
    exit 1
fi

AAR_FILE="$STUB_BUILD_DIR/outputs/aar/shield-stub-release.aar"
if [ ! -f "$AAR_FILE" ]; then
    echo -e "${RED}错误: 未找到AAR文件: $AAR_FILE${NC}"
    exit 1
fi

# R8 mapping 文件路径（Gradle 固定输出位置）
if [ "$BYOS_CAPABILITY" = "true" ]; then
    "$GRADLE_CMD" --no-daemon -p shield-stub exportByosDependencies
    python3 scripts/prepare-byos-runtime.py "$PROJECT_ROOT" "$PROJECT_ROOT/$STUB_BUILD_DIR" "$ANDROID_SDK"
fi
MAPPING_FILE="$STUB_BUILD_DIR/outputs/mapping/release/mapping.txt"
if [ ! -f "$MAPPING_FILE" ]; then
    echo -e "${RED}错误: 未找到 R8 mapping 文件: $MAPPING_FILE${NC}"
    echo -e "${YELLOW}  请确认 proguard-rules.pro 已启用混淆且 R8 正常运行${NC}"
    exit 1
fi
if [ "$PROTECTED_RESOURCES_V1" = "true" ] && ! grep -Fq \
    'dev.mocika.shield.loader.MocikaProtectedResources -> dev.mocika.shield.loader.MocikaProtectedResources:' \
    "$MAPPING_FILE"; then
    echo "设备批准运行时缺少业务资源读取入口" >&2
    exit 1
fi

echo -e "${GREEN}✓ AAR构建完成: $AAR_FILE${NC}"
echo -e "${GREEN}✓ R8 mapping: $MAPPING_FILE${NC}"
echo ""

# ==========================================
# 步骤3: 解析 mapping，导出混淆后的类名/方法名
# ==========================================
echo -e "${BLUE}步骤3: 解析 R8 mapping，提取混淆后的类名/方法名...${NC}"

# 从 mapping.txt 提取指定原始类/成员对应的混淆名
# mapping.txt 格式：
#   原始类名 -> 混淆类名:
#       返回类型 原始方法名(参数) -> 混淆方法名
parse_mapping_class() {
    local original_class="$1"
    local mapping="$2"
    grep "^${original_class} ->" "$mapping" | sed 's/.*-> //' | tr -d ':'
}

parse_mapping_method() {
    local original_class="$1"
    local original_method="$2"
    local mapping="$3"
    # 提取类块内、原始方法名匹配的行，取混淆方法名
    awk "/^${original_class} ->/{found=1} found && / ${original_method}\(/{print \$NF; exit}" "$mapping"
}

ORIG_BINLOADER="dev.mocika.shield.loader.Ld"
ORIG_STUBAPP="dev.mocika.shield.loader.StubApp"
ORIG_STUB_FACTORY="dev.mocika.shield.loader.StubComponentFactory"
ORIG_XOP_BRIDGE="dev.mocika.shield.loader.XopVmBridge"
ORIG_ASSETS_BRIDGE="dev.mocika.shield.loader.MocikaAssets"

OBF_BINLOADER=$(parse_mapping_class "$ORIG_BINLOADER" "$MAPPING_FILE")
OBF_STUBAPP=$(parse_mapping_class "$ORIG_STUBAPP" "$MAPPING_FILE")
OBF_STANDARD_FACTORY=$(parse_mapping_class "dev.mocika.shield.loader.StandardComponentFactory" "$MAPPING_FILE")
OBF_STUB_FACTORY=$(parse_mapping_class "$ORIG_STUB_FACTORY" "$MAPPING_FILE")
OBF_XOP_BRIDGE=$(parse_mapping_class "$ORIG_XOP_BRIDGE" "$MAPPING_FILE")
OBF_ASSETS_BRIDGE=$(parse_mapping_class "$ORIG_ASSETS_BRIDGE" "$MAPPING_FILE")

if [ -z "$OBF_BINLOADER" ] || [ -z "$OBF_STUBAPP" ] || [ -z "$OBF_STUB_FACTORY" ] || [ -z "$OBF_STANDARD_FACTORY" ] || [ -z "$OBF_XOP_BRIDGE" ] || [ -z "$OBF_ASSETS_BRIDGE" ]; then
    echo -e "${RED}错误: 无法从 mapping.txt 提取混淆类名${NC}"
    echo -e "${YELLOW}  BinLoader: '${OBF_BINLOADER}', StubApp: '${OBF_STUBAPP}', StubFactory: '${OBF_STUB_FACTORY}'${NC}"
    echo -e "${YELLOW}  请检查 proguard-rules.pro 是否正确配置了 allowobfuscation${NC}"
    exit 1
fi

# 提取 native 方法和 getSignatureSha256 的混淆名
OBF_METHOD_INJECT=$(parse_mapping_method "$ORIG_BINLOADER" "p" "$MAPPING_FILE")
OBF_METHOD_EXTRACT=$(parse_mapping_method "$ORIG_BINLOADER" "q" "$MAPPING_FILE")
OBF_METHOD_CHECK_ENV=$(parse_mapping_method "$ORIG_BINLOADER" "r" "$MAPPING_FILE")
OBF_METHOD_GET_SIG=$(parse_mapping_method "$ORIG_BINLOADER" "getSignatureSha256" "$MAPPING_FILE")
OBF_METHOD_XOP_INTERPRET=$(parse_mapping_method "$ORIG_BINLOADER" "v" "$MAPPING_FILE")
OBF_METHOD_DECRYPT_ASSET=$(parse_mapping_method "$ORIG_BINLOADER" "u" "$MAPPING_FILE")
OBF_METHOD_NATIVE_SO_KEYS=$(parse_mapping_method "$ORIG_BINLOADER" "w" "$MAPPING_FILE")
OBF_METHOD_DECRYPT_SO=$(parse_mapping_method "$ORIG_BINLOADER" "x" "$MAPPING_FILE")
OBF_XOP_BRIDGE_METHOD=$(parse_mapping_method "$ORIG_XOP_BRIDGE" "interpret" "$MAPPING_FILE")

# 方法名解析失败时保留原名（R8 可能因覆盖关系保留原方法名）
OBF_METHOD_INJECT="${OBF_METHOD_INJECT:-p}"
OBF_METHOD_EXTRACT="${OBF_METHOD_EXTRACT:-q}"
OBF_METHOD_CHECK_ENV="${OBF_METHOD_CHECK_ENV:-r}"
OBF_METHOD_GET_SIG="${OBF_METHOD_GET_SIG:-getSignatureSha256}"
OBF_METHOD_XOP_INTERPRET="${OBF_METHOD_XOP_INTERPRET:-v}"
OBF_METHOD_DECRYPT_ASSET="${OBF_METHOD_DECRYPT_ASSET:-u}"
OBF_METHOD_NATIVE_SO_KEYS="${OBF_METHOD_NATIVE_SO_KEYS:-w}"
OBF_METHOD_DECRYPT_SO="${OBF_METHOD_DECRYPT_SO:-x}"
OBF_XOP_BRIDGE_METHOD="${OBF_XOP_BRIDGE_METHOD:-interpret}"

# JVM 内部路径格式（点 → 斜线）
OBF_BINLOADER_JVM="${OBF_BINLOADER//.//}"
OBF_STUBAPP_DOTTED="$OBF_STUBAPP"
OBF_XOP_BRIDGE_JVM="${OBF_XOP_BRIDGE//.//}"

echo -e "${GREEN}  Ld: ${ORIG_BINLOADER} → ${OBF_BINLOADER}${NC}"
echo -e "${GREEN}  StubApp:   $(echo $ORIG_STUBAPP | sed 's/.*\.//') → ${OBF_STUBAPP}${NC}"
echo -e "${GREEN}  StubFactory: $(echo $ORIG_STUB_FACTORY | sed 's/.*\.//') → ${OBF_STUB_FACTORY}${NC}"
echo -e "${GREEN}  XopVmBridge: $(echo $ORIG_XOP_BRIDGE | sed 's/.*\.//') → ${OBF_XOP_BRIDGE}.${OBF_XOP_BRIDGE_METHOD}${NC}"
echo -e "${GREEN}  MocikaAssets: $(echo $ORIG_ASSETS_BRIDGE | sed 's/.*\.//') → ${OBF_ASSETS_BRIDGE}.open${NC}"
echo -e "${GREEN}  方法: p→${OBF_METHOD_INJECT}, q→${OBF_METHOD_EXTRACT}, r→${OBF_METHOD_CHECK_ENV}, v→${OBF_METHOD_XOP_INTERPRET}, u→${OBF_METHOD_DECRYPT_ASSET}, w→${OBF_METHOD_NATIVE_SO_KEYS}, x→${OBF_METHOD_DECRYPT_SO}, getSignatureSha256→${OBF_METHOD_GET_SIG}${NC}"
echo ""

# ==========================================
# 步骤4: 使用混淆名重新编译 Rust（生成最终 .so）
# ==========================================
echo -e "${BLUE}步骤4: 使用混淆后的类名/方法名重新编译 Rust Native 库...${NC}"

RUST_SRC="shield-stub/src/main/rust"

export STUB_BINLOADER_CLASS="$OBF_BINLOADER_JVM"
export STUB_METHOD_INJECT_DEX="$OBF_METHOD_INJECT"
export STUB_METHOD_EXTRACT_DECRYPT="$OBF_METHOD_EXTRACT"
export STUB_METHOD_CHECK_ENV="$OBF_METHOD_CHECK_ENV"
export STUB_METHOD_GET_SIG="$OBF_METHOD_GET_SIG"
export STUB_METHOD_XOP_INTERPRET="$OBF_METHOD_XOP_INTERPRET"
export STUB_METHOD_DECRYPT_ASSET="$OBF_METHOD_DECRYPT_ASSET"
export STUB_METHOD_NATIVE_SO_KEYS="$OBF_METHOD_NATIVE_SO_KEYS"
export STUB_METHOD_DECRYPT_SO="$OBF_METHOD_DECRYPT_SO"
# 用项目根路径替换编译期嵌入的源码绝对路径，消除 .so 字符串段中的本机路径信息
# arm64 复用依赖已有的 NEON 后端；其余架构仍由依赖选择原有实现。
export RUSTFLAGS="--remap-path-prefix ${PROJECT_ROOT}=. --remap-path-prefix ${HOME}/.cargo=.cargo --remap-path-prefix ${HOME}/.rustup=.rustup --cfg chacha20_force_neon -C link-arg=-Wl,-z,max-page-size=16384"

(
    cd "$RUST_SRC"
    CARGO_NDK_ARGS=(
        ndk
        -t arm64-v8a
        -t armeabi-v7a
        -t x86
        -t x86_64
        -o ../../../build/jniLibs
        build --release
    )
    RUST_TOOLCHAIN="${MOCIKA_RUST_TOOLCHAIN:-$(rustup show active-toolchain | awk '{print $1}')}"
    RUST_TOOLCHAIN_BIN="$(dirname "$(rustup which cargo --toolchain "${RUST_TOOLCHAIN}")")"
    PATH="${RUST_TOOLCHAIN_BIN}:${PATH}" rustup run "${RUST_TOOLCHAIN}" cargo "${CARGO_NDK_ARGS[@]}" 2>&1
)

READELF_CANDIDATES=("$ANDROID_NDK_PATH"/toolchains/llvm/prebuilt/*/bin/llvm-readelf)
READELF="${READELF_CANDIDATES[0]}"
"$PROJECT_ROOT/scripts/verify-elf-load-alignment.sh" \
    "$READELF" 16384 \
    "$PROJECT_ROOT/shield-stub/build/jniLibs/arm64-v8a/libmocikashield.so" \
    "$PROJECT_ROOT/shield-stub/build/jniLibs/armeabi-v7a/libmocikashield.so" \
    "$PROJECT_ROOT/shield-stub/build/jniLibs/x86/libmocikashield.so" \
    "$PROJECT_ROOT/shield-stub/build/jniLibs/x86_64/libmocikashield.so"

for elf in "$PROJECT_ROOT/shield-stub/build/jniLibs"/*/libmocikashield.so; do
    unresolved_cxx="$($READELF --dyn-syms --wide "$elf" \
        | awk '$7 == "UND" { sub(/@.*/, "", $8); print $8 }' \
        | grep -E '^(_Z|__cxa_|__gxx|_Unwind)' \
        | grep -Ev '^__cxa_(atexit|finalize)$' || true)"
    if [ -n "$unresolved_cxx" ]; then
        echo -e "${RED}错误: $elf 仍依赖未解析的 C++ runtime 符号:${NC}"
        echo "$unresolved_cxx"
        exit 1
    fi
done

echo -e "${GREEN}✓ Rust 二次编译完成（.so 字符串已使用混淆名）${NC}"
echo ""

# ==========================================
# 步骤5: 从AAR提取资源，替换为混淆版 .so
# ==========================================
echo -e "${BLUE}步骤5: 提取资源文件...${NC}"

# 创建临时目录
TEMP_DIR=$(mktemp -d)
echo -e "${YELLOW}临时目录: $TEMP_DIR${NC}"

# 解压AAR（classes.jar 已被 R8 混淆）
cd "$TEMP_DIR"
unzip -q "$OLDPWD/$AAR_FILE"
cd "$OLDPWD"

# 提取classes.jar并转换为DEX
if [ "$BYOS_CAPABILITY" = "true" ]; then
    cp "$STUB_BUILD_DIR/byos-runtime.jar" "$TEMP_DIR/classes.jar"
fi
echo -e "${YELLOW}提取并转换classes.jar -> stub-classes.dex${NC}"

if [ ! -f "$TEMP_DIR/classes.jar" ]; then
    echo -e "${RED}错误: AAR中未找到classes.jar${NC}"
    rm -rf "$TEMP_DIR"
    exit 1
fi

# 使用d8工具将JAR转换为DEX
D8_TOOL="$ANDROID_SDK/build-tools"
BUILD_TOOLS_VERSION=$(ls "$D8_TOOL" | tr ' ' '\n' | sort -t. -k1,1n -k2,2n -k3,3n | tail -n 1)
D8_CMD="$D8_TOOL/$BUILD_TOOLS_VERSION/d8"

if [ ! -f "$D8_CMD" ]; then
    echo -e "${RED}错误: 未找到d8工具: $D8_CMD${NC}"
    rm -rf "$TEMP_DIR"
    exit 1
fi

echo -e "${YELLOW}使用d8工具: $D8_CMD${NC}"

# 查找 android.jar（取已安装的最高版本 platform）
ANDROID_JAR=""
PLATFORMS_DIR="$ANDROID_SDK/platforms"
if [ -d "$PLATFORMS_DIR" ]; then
    LATEST_PLATFORM=$(ls "$PLATFORMS_DIR" | tr ' ' '\n' | sort -t- -k2,2n | tail -n 1)
    CANDIDATE="$PLATFORMS_DIR/$LATEST_PLATFORM/android.jar"
    if [ -f "$CANDIDATE" ]; then
        ANDROID_JAR="$CANDIDATE"
    fi
fi

if [ -n "$ANDROID_JAR" ]; then
    echo -e "${YELLOW}使用 android.jar: $ANDROID_JAR${NC}"
    # 单独编译公开 API，而不是从 R8 实现类导出，避免把优化后内部成员暴露给业务。
    API_SOURCE="$PROJECT_ROOT/shield-stub/runtime-api/dev/mocika/shield/loader"
    API_STAGE="$TEMP_DIR/runtime-api"
    API_JAR="$PROJECT_ROOT/$OUTPUT_DIR/mocika-play-delivery-api.jar"
    mkdir -p "$API_STAGE"
    javac --release 8 -encoding UTF-8 -classpath "$ANDROID_JAR" -d "$API_STAGE" \
        "$API_SOURCE/MocikaPlayDelivery.java" "$API_SOURCE/MocikaProtectedResources.java" \
        "$API_SOURCE/MocikaInstallationProof.java"
    rm -f "$API_JAR"
    jar cf "$API_JAR" -C "$API_STAGE" dev/mocika/shield/loader
    echo -e "${GREEN}✓ Play Delivery compileOnly API: $API_JAR${NC}"
    "$D8_CMD" --output "$OUTPUT_DIR" "$TEMP_DIR/classes.jar" --min-api "$DEX_MIN_API" --lib "$ANDROID_JAR"
else
    echo -e "${RED}错误: 未找到 android.jar，无法生成 Play Delivery compileOnly API${NC}"
    rm -rf "$TEMP_DIR"
    exit 1
fi

# 重命名为stub-classes.dex
if [ -f "$OUTPUT_DIR/classes.dex" ]; then
    mv "$OUTPUT_DIR/classes.dex" "$OUTPUT_DIR/stub-classes.dex"
    echo -e "${GREEN}✓ stub-classes.dex生成成功${NC}"
else
    echo -e "${RED}错误: DEX文件生成失败${NC}"
    rm -rf "$TEMP_DIR"
    exit 1
fi

# 使用步骤4重新编译的 .so（字符串已混淆），不用 AAR 里的旧版本
echo -e "${YELLOW}复制混淆版 Native 库...${NC}"

LIB_OUTPUT="$OUTPUT_DIR/lib"
mkdir -p "$LIB_OUTPUT"

JNI_LIBS_DIR="shield-stub/build/jniLibs"
for arch in arm64-v8a armeabi-v7a x86 x86_64; do
    if [ -f "$JNI_LIBS_DIR/$arch/libmocikashield.so" ]; then
        mkdir -p "$LIB_OUTPUT/$arch"
        cp "$JNI_LIBS_DIR/$arch/libmocikashield.so" "$LIB_OUTPUT/$arch/"
        echo -e "${GREEN}  ✓ $arch/libmocikashield.so${NC}"
    else
        echo -e "${YELLOW}  ⚠ $arch: libmocikashield.so未找到${NC}"
    fi
done

# 清理临时目录
rm -rf "$TEMP_DIR"
echo -e "${GREEN}✓ 资源提取完成${NC}"
echo ""

# ==========================================
# 步骤6: 生成metadata.json（含混淆后的类名）
# ==========================================
echo -e "${BLUE}步骤6: 生成metadata.json...${NC}"

BUILD_DATE=$(date +"%Y-%m-%d %H:%M:%S")
BUILD_VERSION="${SHIELD_VERSION:-1.0.0}"

# 壳运行时静态链入的 Xop 解释器支持的最高 PVM2 镜像格式版本。
# 加固前会与打包器 JAR 声明的版本比对：打包器更新就拒绝打包，避免产出启动即崩的包。
XOP_ROOT_DIR="${MOCIKA_XOP_ROOT:-$PROJECT_ROOT/third_party/xopprotector}"
XOP_PVM2_FORMAT_HEADER="$XOP_ROOT_DIR/native/src/main/cpp/vm/pvm2_format.h"
XOP_PVM2_FORMAT_FIELD=""
if [ -f "$XOP_PVM2_FORMAT_HEADER" ]; then
    XOP_PVM2_FORMAT_VERSION=$(grep -oE 'PVM2_VERSION_V[0-9]+[[:space:]]*=[[:space:]]*[0-9]+' "$XOP_PVM2_FORMAT_HEADER" \
        | grep -oE '[0-9]+$' | sort -n | tail -1)
    if [ -n "$XOP_PVM2_FORMAT_VERSION" ]; then
        XOP_PVM2_FORMAT_FIELD="  \"xop_pvm2_format\": $XOP_PVM2_FORMAT_VERSION,"
        echo -e "${GREEN}✓ PVM2 格式版本: v${XOP_PVM2_FORMAT_VERSION}（来自 $XOP_PVM2_FORMAT_HEADER）${NC}"
    fi
else
    echo -e "${RED}✗ 未找到 $XOP_PVM2_FORMAT_HEADER，无法声明 PVM2 版本${NC}"
    exit 1
fi

if [ -z "$XOP_PVM2_FORMAT_FIELD" ]; then
    echo "无法读取 PVM2 格式版本，停止构建" >&2
    exit 1
fi

cat > "$OUTPUT_DIR/metadata.json" << EOF
{
  "version": "$BUILD_VERSION",
  "build_date": "$BUILD_DATE",
  "stub_dex": "stub-classes.dex",
  "stub_application": "$OBF_STUBAPP_DOTTED",
  "file_component_factory": "$OBF_STANDARD_FACTORY",
  "compression": "Zstd (level 19)",
  "supported_modes": [
    "traditional",
    "bin"
  ],
  "supported_architectures": [
    "arm64-v8a",
    "armeabi-v7a",
    "x86",
    "x86_64"
  ],
  "min_android_api": $RUNTIME_MIN_API,
  "byos_remote_key": $BYOS_CAPABILITY,
  "byos_auth": "$BYOS_AUTH",
  "byos_fetch_protocol": 2,
  "risk_events_v1": $PROTECTED_RESOURCES_V1,
  "protected_resources_v1": $PROTECTED_RESOURCES_V1,
  "business_login_proof_v1": $PROTECTED_RESOURCES_V1,
  "target_android_api": 35,
  "native_library": "libmocikashield.so",
  "native_name_placeholder": "mocikanativeslot",
  "native_name_length": 16,
  "native_name_scheme": 1,
  "runtime_protocol": 2,
  "cache_schema": 1,
  "environment_policy": true,
  "memory_dex": false,
  "xop_pvm2": true,
$XOP_PVM2_FORMAT_FIELD
  "xop_vm_bridge": "$OBF_XOP_BRIDGE",
  "xop_vm_bridge_method": "$OBF_XOP_BRIDGE_METHOD",
  "runtime_ui": true,
  "assets_pas2": true,
  "assets_bridge": "$OBF_ASSETS_BRIDGE",
  "assets_bridge_method": "open",
  "native_so_text": true,
  "native_so_format": 4,
  "native_archive_refs": true,
  "dex_file_streaming": true,
  "offline_key_provider": true,
  "native_so_functions": true
}
EOF

echo -e "${GREEN}✓ metadata.json生成完成（stub_application: ${OBF_STUBAPP_DOTTED}）${NC}"
echo ""

# ==========================================
# 步骤7: 创建资源包ZIP
# ==========================================
echo -e "${BLUE}步骤7: 创建资源包...${NC}"

cd "$OUTPUT_DIR"
RESOURCES_ZIP="mocika-runtime-resources-${BUILD_VERSION}.zip"

rm -f "$RESOURCES_ZIP" resources.zip
zip -r "$RESOURCES_ZIP" stub-classes.dex lib/ metadata.json \
    -x '*.DS_Store' '__MACOSX/*' > /dev/null

if [ $? -eq 0 ]; then
    RESOURCES_SIZE=$(du -h "$RESOURCES_ZIP" | cut -f1)
    echo -e "${GREEN}✓ 资源包创建成功${NC}"
    echo -e "${GREEN}  文件: $OUTPUT_DIR/$RESOURCES_ZIP${NC}"
    echo -e "${GREEN}  大小: $RESOURCES_SIZE${NC}"
else
    echo -e "${RED}错误: 资源包创建失败${NC}"
    cd "$OLDPWD"
    exit 1
fi

cd "$OLDPWD"

# 创建符号链接指向最新版本
ln -sf "mocika-runtime-resources-${BUILD_VERSION}.zip" "$OUTPUT_DIR/resources.zip"

if [ "$BYOS_CAPABILITY" = "true" ]; then
    # 专用包可与标准资源并存；不覆盖默认离线入口和 API 19 资源。
    mkdir -p shield-stub/build/outputs/resources
    cp "$OUTPUT_DIR/$RESOURCES_ZIP" "shield-stub/build/outputs/resources/$BYOS_RESOURCE"
    cp "$API_JAR" shield-stub/build/outputs/resources/mocika-play-delivery-api.jar
    echo "BYOS 资源：shield-stub/build/outputs/resources/$BYOS_RESOURCE"
    python3 scripts/prepare-memory-required-resources.py \
        "shield-stub/build/outputs/resources/$BYOS_RESOURCE" \
        "shield-stub/build/outputs/resources/${BYOS_RESOURCE%.zip}-memory-required.zip" \
        --component-factory "$OBF_STUB_FACTORY"
    if [ "$BYOS_AUTH" = "device_approval" ]; then
        python3 scripts/prepare-native-memory-resources.py \
            "shield-stub/build/outputs/resources/resources-byos-memory-required.zip" \
            "shield-stub/build/outputs/resources/resources-byos-native-memory-required.zip" \
            --sdk "$ANDROID_SDK" --ndk "$ANDROID_NDK_PATH"
    fi
    exit 0
fi

# 候选资源复用同一份已混淆 Stub，只改变受核心严格校验的运行时能力声明。
# 自动资源发现仍只返回 resources.zip；resources-memory.zip 仅供显式内部回归。
cp "$OUTPUT_DIR/metadata.json" "$OUTPUT_DIR/metadata-standard.json"
cat > "$OUTPUT_DIR/metadata.json" << EOF
{
  "version": "$BUILD_VERSION",
  "build_date": "$BUILD_DATE",
  "stub_dex": "stub-classes.dex",
  "stub_application": "$OBF_STUBAPP_DOTTED",
  "stub_component_factory": "$OBF_STUB_FACTORY",
  "supported_architectures": ["arm64-v8a", "armeabi-v7a", "x86", "x86_64"],
  "min_android_api": 28,
  "target_android_api": 35,
  "native_library": "libmocikashield.so",
  "native_name_placeholder": "mocikanativeslot",
  "native_name_length": 16,
  "native_name_scheme": 1,
  "runtime_protocol": 3,
  "cache_schema": 1,
  "environment_policy": true,
  "memory_dex": true,
  "memory_dex_min_api": 31,
  "xop_pvm2": true,
$XOP_PVM2_FORMAT_FIELD
  "xop_vm_bridge": "$OBF_XOP_BRIDGE",
  "xop_vm_bridge_method": "$OBF_XOP_BRIDGE_METHOD",
  "runtime_ui": true,
  "assets_pas2": true,
  "assets_bridge": "$OBF_ASSETS_BRIDGE",
  "assets_bridge_method": "open",
  "native_so_text": true,
  "native_so_format": 4,
  "native_archive_refs": true,
  "dex_file_streaming": true,
  "offline_key_provider": true,
  "native_so_functions": true
}
EOF
cd "$OUTPUT_DIR"
rm -f "resources-memory.zip"
zip -r "resources-memory.zip" stub-classes.dex lib/ metadata.json \
    -x '*.DS_Store' '__MACOSX/*' > /dev/null
cd "$OLDPWD"
mv "$OUTPUT_DIR/metadata-standard.json" "$OUTPUT_DIR/metadata.json"
echo -e "${GREEN}✓ 内存 DEX 候选资源: $OUTPUT_DIR/resources-memory.zip${NC}"
python3 scripts/prepare-memory-required-resources.py \
    "$OUTPUT_DIR/resources-memory.zip" "$OUTPUT_DIR/resources-memory-required.zip"

echo ""
echo -e "${GREEN}================================================${NC}"
echo -e "${GREEN}构建完成！${NC}"
echo -e "${GREEN}================================================${NC}"
echo ""
echo -e "${BLUE}资源包位置:${NC}"
echo -e "  $OUTPUT_DIR/$RESOURCES_ZIP"
echo -e "  $OUTPUT_DIR/resources.zip (符号链接)"
echo ""
echo -e "${BLUE}包含内容:${NC}"
echo -e "  ✓ stub-classes.dex (运行时Java类，R8已混淆)"
echo -e "  ✓ lib/*/libmocikashield.so (Native库，字符串已使用混淆名)"
echo -e "  ✓ metadata.json (元数据，含混淆后的壳类名)"
echo ""
echo -e "${YELLOW}下一步:${NC}"
echo -e "  使用 ${GREEN}shield-cli${NC} 加固APK"
  echo -e "  示例: ${GREEN}./target/release/shield protect -i input.apk -o output.apk${NC}"
echo ""
