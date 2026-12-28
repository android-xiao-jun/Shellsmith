#!/usr/bin/env bash
# 仅供托管运行器从当前提交构建一次，所有分片使用同一份 CLI 和资源。
set -euo pipefail
[[ "$RUNNER_ENVIRONMENT" == github-hosted && "$GITHUB_ACTIONS" == true ]]
sdkmanager "platforms;android-35" "build-tools;35.0.0" "ndk;29.0.14206865" "ndk;25.2.9519653"
export ANDROID_NDK_ROOT="$ANDROID_HOME/ndk/29.0.14206865"
rustup target add aarch64-linux-android armv7-linux-androideabi i686-linux-android x86_64-linux-android
cargo install cargo-ndk --locked
rustup toolchain install 1.77.2 --profile minimal --target armv7-linux-androideabi
bash scripts/ci-gradle.sh make build-stub
cargo build --locked --release -p shield-cli
bundle="$RUNNER_TEMP/source"
mkdir -p "$bundle/bin" "$bundle/lib" "$bundle/resources"
cp target/release/shield "$bundle/bin/shield"
cp -L shield-stub/build/outputs/resources/resources.zip "$bundle/resources/resources.zip"
cp tools/apktool_3.0.3.jar "$bundle/lib/apktool.jar"
cp tools/apksigner.jar "$bundle/lib/apksigner.jar"
# Sugar ORM 的模型索引在兼容模式也依赖此工具，分片机器上没有源码目录可回退。
cp tools/xop-pvm2-packer.jar "$bundle/lib/xop-pvm2-packer.jar"
test -s "$bundle/lib/xop-pvm2-packer.jar"
echo "LAB_BUNDLE=$bundle" >> "$GITHUB_ENV"
tar -C "$RUNNER_TEMP" -czf "$RUNNER_TEMP/source.tar.gz" source
echo "digest=$(sha256sum "$RUNNER_TEMP/source.tar.gz" | cut -d' ' -f1)" >> "$GITHUB_OUTPUT"
