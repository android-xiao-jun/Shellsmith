#!/usr/bin/env bash
set -Eeuo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
FIXTURE="$ROOT/tests/fixtures/android-smoke-app"
PACKAGE_NAME="dev.mocika.shield.smoke"
COMPONENT="$PACKAGE_NAME/.MainActivity"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/mocika-protect-e2e.XXXXXX")"
trap 'echo "端到端检查失败，第 $LINENO 行：${BASH_COMMAND}；产物保留在 $WORK" >&2' ERR
trap 'status=$?; if [[ "$status" == 0 ]]; then rm -rf "$WORK"; fi' EXIT

for command in java javac keytool cargo unzip python3; do
  command -v "$command" >/dev/null || { echo "缺少命令: $command" >&2; exit 1; }
done

hash_stream() {
  if command -v sha256sum >/dev/null; then
    sha256sum | awk '{print $1}'
  elif command -v shasum >/dev/null; then
    shasum -a 256 | awk '{print $1}'
  else
    echo "缺少 sha256sum 或 shasum，无法复验 Native 完整性摘要" >&2
    exit 1
  fi
}

test -f "$ROOT/shield-stub/build/outputs/resources/resources.zip" || {
  echo "缺少 resources.zip，请先执行 make build-stub" >&2
  exit 1
}

python3 "$ROOT/tests/scripts/check-dex-cache-processes.py"
bash "$ROOT/scripts/ci-gradle.sh" "$ROOT/shield-stub/gradlew" -p "$FIXTURE" :app:assembleRelease --no-daemon
cargo build --release -p shield-cli --manifest-path "$ROOT/Cargo.toml"

BASE_UNSIGNED="$FIXTURE/app/build/outputs/apk/release/app-release-unsigned.apk"
UNSIGNED="$WORK/input-multidex-unsigned.apk"
SIGNED="$WORK/input-signed.apk"
PROTECTED="$WORK/output-protected.apk"
FINAL="$WORK/output-protected-signed.apk"
KEYSTORE="$WORK/smoke.p12"
PASSWORD="mocika-test-123"

"$ROOT/tests/scripts/build-smoke-multidex.sh" "$BASE_UNSIGNED" "$UNSIGNED" 19

# 可选构造旧 SDK 附带多余 ABI 的样本；占位库不由业务加载。
if [[ "${ABI_FILTER_TEST:-0}" == "1" ]]; then
  command -v zip >/dev/null
  for abi in arm64-v8a armeabi-v7a x86 x86_64 mips mips64 armeabi; do
    mkdir -p "$WORK/lib/$abi"
    printf 'ABI过滤回归占位库' > "$WORK/lib/$abi/libabi_fixture.so"
  done
  (cd "$WORK" && zip -qr "$UNSIGNED" lib)
fi

keytool -genkeypair -noprompt -storetype PKCS12 \
  -keystore "$KEYSTORE" -storepass "$PASSWORD" -keypass "$PASSWORD" \
  -alias smoke -keyalg RSA -keysize 2048 -validity 3650 \
  -dname "CN=Shellsmith Smoke, O=MocikaDev, C=CN"

java -jar "$ROOT/tools/apksigner.jar" sign \
  --ks "$KEYSTORE" --ks-pass "pass:$PASSWORD" --ks-key-alias smoke \
  --out "$SIGNED" "$UNSIGNED"

PROTECT_COMMAND=(
  "$ROOT/target/release/shield" protect
  --input "$SIGNED"
  --output "$PROTECTED"
  --resources "$ROOT/shield-stub/build/outputs/resources/resources.zip"
)
if [[ "${PVM2_STRICT_TEST:-0}" == "1" ]]; then
  PROTECT_COMMAND+=(
    --profile strict
    --ai-resistance high
    --xop-pvm2-packer "$ROOT/tools/xop-pvm2-packer.jar"
    --xop-true-vmp-prefix 'Ldev/mocika/shield/smoke/'
  )
fi
if [[ "${ENVIRONMENT_POLICY:-compatible}" == "strict" ]]; then
  PROTECT_COMMAND+=(--environment-policy strict)
fi
if [[ "${ABI_FILTER_TEST:-0}" == "1" ]]; then
  if "${PROTECT_COMMAND[@]}" > "$WORK/rejected.log" 2>&1; then
    echo "错误：未确认排除时不应允许混合旧架构加固" >&2
    exit 1
  fi
  grep -q '不受支持的 ABI' "$WORK/rejected.log"
  PROTECT_COMMAND+=(--exclude-abis mips,mips64,armeabi)
fi
"${PROTECT_COMMAND[@]}"

if [[ "${ABI_FILTER_TEST:-0}" == "1" ]]; then
  for abi in mips mips64 armeabi; do
    unzip -p "$SIGNED" "lib/$abi/libabi_fixture.so" > /dev/null
    if unzip -Z1 "$PROTECTED" | grep -q "^lib/$abi/"; then
      echo "错误：输出仍包含已排除架构 $abi" >&2
      exit 1
    fi
  done
  for abi in arm64-v8a armeabi-v7a x86 x86_64; do
    cmp <(unzip -p "$SIGNED" "lib/$abi/libabi_fixture.so") <(unzip -p "$PROTECTED" "lib/$abi/libabi_fixture.so")
  done
fi

java -jar "$ROOT/tools/apksigner.jar" sign \
  --ks "$KEYSTORE" --ks-pass "pass:$PASSWORD" --ks-key-alias smoke \
  --out "$FINAL" "$PROTECTED"
java -jar "$ROOT/tools/apksigner.jar" verify --verbose "$FINAL"

CHECK_RESULT="$("$ROOT/target/release/shield" check-apk "$FINAL")"
printf '%s\n' "$CHECK_RESULT" | grep -q '"already_protected":true'
printf '%s\n' "$CHECK_RESULT" | grep -q '"is_signed":true'

# 渠道包：先签名后写渠道，产物仍需通过 apksigner 校验且可回读渠道号。
CHANNEL_DIR="$WORK/channels"
CHANNELS_FILE="$WORK/channels.txt"
printf 'oppo\nvivo\n' > "$CHANNELS_FILE"
FINAL_HASH_BEFORE="$(hash_stream < "$FINAL")"
"$ROOT/target/release/shield" channel batch \
  --input "$FINAL" \
  --channels-file "$CHANNELS_FILE" \
  --output-dir "$CHANNEL_DIR" \
  --force
for channel in oppo vivo; do
  CHANNEL_APK="$CHANNEL_DIR/$(basename "${FINAL%.apk}")_${channel}.apk"
  test -f "$CHANNEL_APK"
  java -jar "$ROOT/tools/apksigner.jar" verify --verbose "$CHANNEL_APK" >/dev/null
  test "$("$ROOT/target/release/shield" channel get "$CHANNEL_APK")" = "$channel"
  unzip -t "$CHANNEL_APK" >/dev/null
done
test "$(hash_stream < "$FINAL")" = "$FINAL_HASH_BEFORE"

unzip -p "$FINAL" classes.dex > "$WORK/classes.dex"
LC_ALL=C grep -a -q 'MSHD' "$WORK/classes.dex"
ARM64_STUB_LIBRARIES="$(unzip -Z1 "$FINAL" | awk '$0 ~ /^lib\/arm64-v8a\/libmodular[a-z]+\.so$/')"
if [[ "$(printf '%s\n' "$ARM64_STUB_LIBRARIES" | awk 'NF { count++ } END { print count + 0 }')" != "1" ]]; then
  echo "arm64-v8a 目录未包含唯一的任务级 Native 别名库：" >&2
  printf '%s\n' "$ARM64_STUB_LIBRARIES" >&2
  exit 1
fi
if unzip -Z1 "$FINAL" | grep -q '/libmocikashield\.so$'; then
  echo "最终 APK 仍包含固定名称 libmocikashield.so" >&2
  exit 1
fi

DECODED="$WORK/output-decoded"
java -jar "$ROOT/tools/apktool_3.0.3.jar" d "$FINAL" -o "$DECODED" -f --no-src >/dev/null
EXTRACT_NATIVE_LIBS="$(sed -n \
  's/.*android:extractNativeLibs="\([^"]*\)".*/\1/p' \
  "$DECODED/AndroidManifest.xml")"
case "$EXTRACT_NATIVE_LIBS" in
  false|true) ;;
  *)
    echo "最终 APK 缺少可识别的 extractNativeLibs 策略" >&2
    exit 1
    ;;
esac
grep -q 'android:enableOnBackInvokedCallback="true"' "$DECODED/AndroidManifest.xml"

NATIVE_INTEGRITY="$(sed -n \
  's/.*android:name="dev\.mocika\.shield\.NATIVE_INTEGRITY" android:value="\([^"]*\)".*/\1/p' \
  "$DECODED/AndroidManifest.xml")"
if [ -z "$NATIVE_INTEGRITY" ]; then
  echo "最终 APK 缺少 NATIVE_INTEGRITY 元数据" >&2
  exit 1
fi
for abi in arm64-v8a armeabi-v7a x86 x86_64; do
  alias_path="$(unzip -Z1 "$FINAL" | awk -v abi="$abi" '$0 ~ ("^lib/" abi "/libmodular[a-z]+\\.so$") { print; exit }')"
  if [ -z "$alias_path" ]; then
    echo "最终 APK 缺少 $abi 壳库别名，无法复验 NATIVE_INTEGRITY" >&2
    exit 1
  fi
  digest="$(unzip -p "$FINAL" "$alias_path" | hash_stream)"
  if ! grep -qF "$abi:$digest" <<< "$NATIVE_INTEGRITY"; then
    echo "NATIVE_INTEGRITY 与 $alias_path 字节不一致" >&2
    exit 1
  fi
done

if [[ "${PVM2_STRICT_TEST:-0}" == "1" ]]; then
  unzip -p "$SIGNED" lib/arm64-v8a/libmocikasmoke.so > "$WORK/native-before.so"
  unzip -p "$FINAL" lib/arm64-v8a/libmocikasmoke.so > "$WORK/native-after.so"
  if cmp -s "$WORK/native-before.so" "$WORK/native-after.so"; then
    echo "严格模式未改变业务 Native SO" >&2
    exit 1
  fi
  unzip -p "$FINAL" assets/protector/mocika-sokeys.bin > "$WORK/mocika-sokeys.bin"
  LC_ALL=C grep -a -q '^PSO4' "$WORK/mocika-sokeys.bin"
fi

if [ "$EXTRACT_NATIVE_LIBS" = "false" ]; then
  COMPRESSED_SO="$(unzip -lv "$FINAL" | awk '$NF ~ /^lib\/.+\.so$/ && $2 != "Stored" { print $NF }')"
  if [ -n "$COMPRESSED_SO" ]; then
    echo "extractNativeLibs=false 时存在压缩 Native 库：" >&2
    printf '%s\n' "$COMPRESSED_SO" >&2
    exit 1
  fi
fi

verify_launch() {
  local scenario="$1"
  "${ADB_COMMAND[@]}" logcat -c
  "${ADB_COMMAND[@]}" shell am force-stop "$PACKAGE_NAME" >/dev/null 2>&1 || true
  "${ADB_COMMAND[@]}" shell am start -W -n "$COMPONENT" >/dev/null
  for _ in $(seq 1 30); do
    local logs
    logs="$("${ADB_COMMAND[@]}" logcat -d -s MocikaSmoke:I AndroidRuntime:E '*:S')"
    if grep -q 'MOCIKA_SMOKE_APPLICATION_OK' <<< "$logs" \
      && grep -q 'MOCIKA_SMOKE_PROVIDER_OK' <<< "$logs" \
      && grep -q 'MOCIKA_SMOKE_RECEIVER_OK' <<< "$logs" \
      && grep -q 'MOCIKA_SMOKE_REMOTE_SERVICE_OK' <<< "$logs" \
      && grep -q 'MOCIKA_SMOKE_ACTIVITY_OK' <<< "$logs" \
      && grep -q 'MOCIKA_SMOKE_NATIVE_OK' <<< "$logs" \
      && grep -q 'MOCIKA_SMOKE_OPEN_FD_OK' <<< "$logs" \
      && grep -q 'MOCIKA_SMOKE_SECONDARY_OK' <<< "$logs"; then
      echo "$scenario 验证通过"
      return 0
    fi
    sleep 1
  done
  echo "错误：$scenario 未观察到完整启动标记" >&2
  "${ADB_COMMAND[@]}" logcat -d -s MocikaSmoke:V AndroidRuntime:E '*:S' >&2
  return 1
}

verify_rejected() {
  local scenario="$1"
  "${ADB_COMMAND[@]}" logcat -c
  "${ADB_COMMAND[@]}" shell am force-stop "$PACKAGE_NAME" >/dev/null 2>&1 || true
  "${ADB_COMMAND[@]}" shell am start -W -n "$COMPONENT" >/dev/null 2>&1 || true
  for _ in $(seq 1 15); do
    local logs
    logs="$("${ADB_COMMAND[@]}" logcat -d -s AndroidRuntime:E '*:S')"
    if grep -q 'SecurityException: S01' <<< "$logs" \
      && ! grep -q 'MOCIKA_SMOKE_APPLICATION_OK' <<< "$logs"; then
      echo "$scenario 验证通过"
      return 0
    fi
    sleep 1
  done
  echo "错误：$scenario 未观察到环境策略拒绝" >&2
  "${ADB_COMMAND[@]}" logcat -d -s AndroidRuntime:E '*:S' >&2
  return 1
}

if [[ "${RUN_DEVICE_TEST:-0}" == "1" ]]; then
  command -v adb >/dev/null || { echo "缺少命令：adb" >&2; exit 1; }
  if [[ -z "${ANDROID_SERIAL:-}" ]]; then
    ONLINE_DEVICES="$(adb devices | awk 'NR > 1 && $2 == "device" { print $1 }')"
    DEVICE_COUNT="$(printf '%s\n' "$ONLINE_DEVICES" | awk 'NF { count++ } END { print count + 0 }')"
    if [[ "$DEVICE_COUNT" != "1" ]]; then
      echo "检测到 $DEVICE_COUNT 台在线设备；请设置 ANDROID_SERIAL，或使用 run-device-matrix.sh 逐台验证" >&2
      exit 1
    fi
    ANDROID_SERIAL="$ONLINE_DEVICES"
  fi
  ADB_COMMAND=(adb -s "$ANDROID_SERIAL")

  "${ADB_COMMAND[@]}" get-state >/dev/null
  "${ADB_COMMAND[@]}" uninstall "$PACKAGE_NAME" >/dev/null 2>&1 || true
  "${ADB_COMMAND[@]}" install "$SIGNED" | grep -q '^Success'
  verify_launch "未加固双 DEX 基线"
  "${ADB_COMMAND[@]}" install -r "$FINAL" | grep -q '^Success'
  if [[ "${EXPECT_PROTECTED_REJECTION:-0}" == "1" ]]; then
    verify_rejected "严格策略拒绝 Root 环境"
  else
    verify_launch "同签名覆盖安装加固包首次启动"
    verify_launch "加固包缓存命中后二次启动"
  fi
fi

echo "端到端加固回归测试通过"
