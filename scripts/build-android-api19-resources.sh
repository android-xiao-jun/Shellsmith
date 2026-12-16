#!/usr/bin/env bash

# 构建 Android 4.4 兼容资源包，不覆盖标准 resources.zip。

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
MAPPING_FILE="$PROJECT_ROOT/shield-stub/build/outputs/mapping/release/mapping.txt"
STANDARD_RESOURCES="$PROJECT_ROOT/shield-stub/build/outputs/resources/resources.zip"
API19_OUTPUT="$PROJECT_ROOT/shield-stub/build/experiments/api19"
LEGACY_RESOURCES="$PROJECT_ROOT/shield-stub/build/outputs/resources/resources-api19.zip"

for python_bin in python3 python; do
    if "$python_bin" -c 'import sys; sys.exit(sys.version_info < (3, 8))' 2>/dev/null; then
        break
    fi
    python_bin=""
done
[[ -n "$python_bin" ]] || { echo "错误：请安装 Python 3.8+ 并加入 PATH" >&2; exit 1; }

if [[ "${SKIP_STANDARD_STUB_BUILD:-0}" != "1" ]]; then
    if [[ "${OS:-}" == "Windows_NT" ]]; then
        powershell.exe -NoProfile -NonInteractive -File "$(cygpath -w "$SCRIPT_DIR/build-stub.ps1")"
    else
        "$PROJECT_ROOT/scripts/build-stub.sh"
    fi
fi

ANDROID_SDK="${ANDROID_HOME:-${ANDROID_SDK_ROOT:-}}"
NDK_VERSION="${MOCIKA_API19_NDK_VERSION:-25.2.9519653}"
API19_RUST_TOOLCHAIN="${ANDROID_API19_RUST_TOOLCHAIN:-1.77.2}"
if [[ -z "$ANDROID_SDK" ]]; then
    echo "错误：未设置 ANDROID_HOME 或 ANDROID_SDK_ROOT"
    exit 1
fi
NDK_ROOT="${ANDROID_NDK_API19_ROOT:-$ANDROID_SDK/ndk/$NDK_VERSION}"
if [[ ! -f "$NDK_ROOT/source.properties" ]]; then
    echo "错误：未安装 Android 4.4 兼容构建所需的 NDK（${NDK_VERSION}）"
    echo "请先安装对应 NDK，或设置 ANDROID_NDK_API19_ROOT 指向已安装版本目录"
    exit 1
fi
if ! grep -q "Pkg.Revision = $NDK_VERSION" "$NDK_ROOT/source.properties"; then
    echo "错误：API19 NDK 路径与要求版本 $NDK_VERSION 不一致：$NDK_ROOT"
    echo "如果使用本地实验版本，请同时设置 MOCIKA_API19_NDK_VERSION"
    exit 1
fi
if ! rustup run "$API19_RUST_TOOLCHAIN" rustc --version >/dev/null 2>&1; then
    echo "错误：未安装 Android 4.4 兼容 Rust 工具链 $API19_RUST_TOOLCHAIN"
    echo "请先安装对应 Rust 工具链并添加 armv7-linux-androideabi target"
    exit 1
fi
if ! rustup target list --toolchain "$API19_RUST_TOOLCHAIN" --installed | grep -qx armv7-linux-androideabi; then
    echo "错误：Rust $API19_RUST_TOOLCHAIN 未安装 armv7-linux-androideabi target"
    echo "请先安装对应工具链并添加 armv7-linux-androideabi target"
    exit 1
fi

for required in "$MAPPING_FILE" "$STANDARD_RESOURCES"; do
    if [[ ! -f "$required" ]]; then
        echo "错误：缺少标准 Stub 构建产物：$required"
        exit 1
    fi
done

parse_mapping_class() {
    local original_class="$1"
    grep "^${original_class} ->" "$MAPPING_FILE" | sed 's/.*-> //' | tr -d ':'
}

parse_mapping_method() {
    local original_class="$1"
    local original_method="$2"
    awk "/^${original_class} ->/{found=1} found && / ${original_method}\\(/{print \$NF; exit}" \
        "$MAPPING_FILE"
}

ORIGINAL_LD="dev.mocika.shield.loader.Ld"
OBFUSCATED_LD="$(parse_mapping_class "$ORIGINAL_LD")"
OBFUSCATED_INJECT="$(parse_mapping_method "$ORIGINAL_LD" "p")"
OBFUSCATED_EXTRACT="$(parse_mapping_method "$ORIGINAL_LD" "q")"
OBFUSCATED_CHECK_ENV="$(parse_mapping_method "$ORIGINAL_LD" "r")"
OBFUSCATED_SIGNATURE="$(parse_mapping_method "$ORIGINAL_LD" "getSignatureSha256")"

if [[ -z "$OBFUSCATED_LD" ]]; then
    echo "错误：无法从 mapping.txt 解析 Ld 类名"
    exit 1
fi

STUB_BINLOADER_CLASS="${OBFUSCATED_LD//.//}" \
STUB_METHOD_INJECT_DEX="${OBFUSCATED_INJECT:-p}" \
STUB_METHOD_EXTRACT_DECRYPT="${OBFUSCATED_EXTRACT:-q}" \
STUB_METHOD_CHECK_ENV="${OBFUSCATED_CHECK_ENV:-r}" \
STUB_METHOD_GET_SIG="${OBFUSCATED_SIGNATURE:-getSignatureSha256}" \
    "$PROJECT_ROOT/scripts/verify-android-api19-native.sh"

"$python_bin" "$SCRIPT_DIR/package_api19.py" "$STANDARD_RESOURCES" \
    "$API19_OUTPUT/jniLibs/armeabi-v7a/libmocikashield.so" "$LEGACY_RESOURCES"
echo "Android API 19 兼容资源包构建完成：$LEGACY_RESOURCES"
