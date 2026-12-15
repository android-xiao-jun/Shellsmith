# Shellsmith - Runtime 库构建脚本（PowerShell）
# 用途：生成 stub-classes.dex 和 Native 库资源包
#
# 用法:
#   .\scripts\build-stub.ps1
#   .\scripts\build-stub.ps1 -ShieldVersion 1.2.3

param(
    [string]$ShieldVersion = $env:SHIELD_VERSION
)

$ErrorActionPreference = "Stop"
Set-StrictMode -Version Latest

$previousPythonUtf8 = $env:PYTHONUTF8
$ProjectRoot = Split-Path -Parent $PSScriptRoot
$byosRuntime = $env:MOCIKA_BYOS_RUNTIME -eq "1"
$byosPlay = $byosRuntime -and $env:MOCIKA_BYOS_PLAY_INTEGRITY -eq "1"
$buildName = if ($byosPlay) { "build-byos-play" } elseif ($byosRuntime) { "build-byos" } else { "build" }
$stubBuildDir = Join-Path $ProjectRoot "shield-stub\$buildName"
$OutputDir = Join-Path $stubBuildDir "outputs\resources"
$runtimeMinApi = if ($byosPlay) { 29 } elseif ($byosRuntime) { 24 } else { 21 }
$byosAuth = if ($byosPlay) { "play_integrity" } elseif ($byosRuntime) { "device_approval" } else { "none" }
$byosJson = $byosRuntime.ToString().ToLowerInvariant()

if (-not $ShieldVersion) { $ShieldVersion = "1.0.0" }

function Info($msg)    { Write-Host "==> $msg" -ForegroundColor Blue }
function Success($msg) { Write-Host "✓ $msg"   -ForegroundColor Green }
function Warn($msg)    { Write-Host "⚠ $msg"   -ForegroundColor Yellow }
function Err($msg)     { Write-Host "✗ $msg"   -ForegroundColor Red; exit 1 }

function Run($cmd, $argList) {
    & $cmd @argList
    if ($LASTEXITCODE -ne 0) { Err "命令失败: $cmd $($argList -join ' ')" }
}

# 从 mapping.txt 提取原始类名对应的混淆类名
# mapping.txt 格式：原始类名 -> 混淆类名:
function Parse-MappingClass($originalClass, $mappingFile) {
    $escaped = [regex]::Escape($originalClass)
    $line = Get-Content $mappingFile | Where-Object { $_ -match "^$escaped ->" } | Select-Object -First 1
    if ($line -match " -> (.+?):\s*$") { return $matches[1] }
    if ($line -match " -> (.+)$")       { return $matches[1].TrimEnd(':').Trim() }
    return $null
}

# 从 mapping.txt 提取原始方法名在指定类内的混淆方法名
function Parse-MappingMethod($originalClass, $originalMethod, $mappingFile) {
    $lines   = Get-Content $mappingFile
    $inClass = $false
    $escaped = [regex]::Escape($originalClass)
    foreach ($line in $lines) {
        if ($line -match "^$escaped ->") { $inClass = $true; continue }
        if ($inClass) {
            if ($line -match "^#") { continue }    # 跳过 R8 注释行（# {"id":...}），不能 break
            if ($line -notmatch "^\s") { break }   # 遇到下一个类块（非空白、非注释）才停止
            if ($line -match " $([regex]::Escape($originalMethod))\(") {
                if ($line -match "-> (\S+)\s*$") { return $matches[1] }
            }
        }
    }
    return $null
}

Write-Host "================================================" -ForegroundColor Green
Write-Host "Shellsmith - shield-stub 构建" -ForegroundColor Green
Write-Host "================================================" -ForegroundColor Green
Write-Host ""

# 检查项目根目录
Push-Location $ProjectRoot
try {
# Python 工具统一使用 UTF-8，结束后恢复调用环境。
$env:PYTHONUTF8 = "1"

if (-not (Test-Path "Cargo.toml") -or -not (Test-Path "shield-stub")) {
    Err "请在项目根目录运行此脚本"
}

Info "检查必要工具..."

if (-not (Get-Command java -ErrorAction SilentlyContinue)) {
    Err "未找到 Java，请安装 JDK 17+`n  下载: https://adoptium.net/"
}

if (-not (Test-Path "shield-stub\gradlew.bat") -and -not (Test-Path "shield-stub\gradlew")) {
    Err "未找到 shield-stub\gradlew 或 gradlew.bat"
}

# Android SDK
$androidSdk = $env:ANDROID_HOME
if (-not $androidSdk) { $androidSdk = $env:ANDROID_SDK_ROOT }
if (-not $androidSdk -or -not (Test-Path $androidSdk)) {
    Err "未设置 ANDROID_HOME 或 ANDROID_SDK_ROOT 环境变量`n  请安装 Android SDK 并设置环境变量"
}
Success "Android SDK: $androidSdk"

# CI 默认使用 Android NDK 29.0.14206865；本机可用环境变量选择已安装版本。
$ndkVersion = if ($env:MOCIKA_NDK_VERSION) { $env:MOCIKA_NDK_VERSION } else { "29.0.14206865" }
$pinnedNdkPath = Join-Path $androidSdk "ndk\$ndkVersion"
if (Test-Path $pinnedNdkPath) {
    $ndkPath = $pinnedNdkPath
} else {
    $ndkPath = $env:ANDROID_NDK_ROOT
    if (-not $ndkPath) { $ndkPath = $env:NDK_HOME }
    if (-not $ndkPath) { $ndkPath = $pinnedNdkPath }
}
if (-not (Test-Path $ndkPath)) {
    Err "未找到 Android NDK $ndkVersion`n  期望路径: $ndkPath`n  请通过 Android Studio SDK Manager 安装 NDK $ndkVersion`n  或设置: `$env:ANDROID_NDK_ROOT = '<NDK路径>'"
}
Success "Android NDK: $ndkPath"

# Rust 工具链
if (-not (Get-Command rustup -ErrorAction SilentlyContinue)) {
    Err "未找到 rustup，请先安装 Rust 工具链`n  下载: https://rustup.rs/"
}
if (-not (Get-Command cargo -ErrorAction SilentlyContinue)) {
    Err "未找到 cargo，请先安装 Rust 工具链`n  下载: https://rustup.rs/"
}
Success "Rust 工具链: 已安装"

# cargo-ndk
if (-not (Get-Command cargo-ndk -ErrorAction SilentlyContinue)) {
    Err "未安装 cargo-ndk`n  请运行: cargo install cargo-ndk"
}
Success "cargo-ndk: 已安装"

# Android Rust 目标架构
$androidTargets = @(
    "aarch64-linux-android",
    "armv7-linux-androideabi",
    "i686-linux-android",
    "x86_64-linux-android"
)
$installedTargets = (rustup target list --installed 2>$null) -join "`n"
foreach ($t in $androidTargets) {
    if ($installedTargets -notmatch "(?m)^$([regex]::Escape($t))$") {
        Warn "未安装 Android Rust target $t，正在安装..."
        Run "rustup" @("target", "add", $t)
    }
}
Success "Android Rust targets: 全部就绪"

New-Item -ItemType Directory -Path $OutputDir -Force | Out-Null
Success "创建输出目录: $OutputDir"
Write-Host ""

# ==========================================
# 步骤 1: 构建 shield-stub AAR（含 R8 混淆，Rust Native 库由 Gradle 触发）
# ==========================================
Info "步骤1: 构建 shield-stub AAR（含 R8 混淆）..."
Write-Host "  架构: arm64-v8a, armeabi-v7a, x86, x86_64" -ForegroundColor Yellow

$gradlew = if (Test-Path (Join-Path $ProjectRoot "shield-stub\gradlew.bat")) {
    Join-Path $ProjectRoot "shield-stub\gradlew.bat"
} else {
    Join-Path $ProjectRoot "shield-stub\gradlew"
}
Run $gradlew @("--no-daemon", "-p", "shield-stub", "assembleRelease")

$aarFile = Join-Path $stubBuildDir "outputs\aar\shield-stub-release.aar"
if (-not (Test-Path $aarFile)) { Err "未找到 AAR 文件: $aarFile" }
Success "AAR 构建完成: $aarFile"
Write-Host ""

# ==========================================
# 步骤 2: 解析 R8 mapping，提取混淆后的类名/方法名
# ==========================================
Info "步骤2: 解析 R8 mapping，提取混淆后的类名/方法名..."

if ($byosRuntime) {
    Run $gradlew @("--no-daemon", "-p", "shield-stub", "exportByosDependencies")
    $python = Get-Command python -ErrorAction SilentlyContinue
    if (-not $python) { $python = Get-Command python3 -ErrorAction SilentlyContinue }
    if (-not $python) { Err "BYOS 构建需要 Python 3" }
    Run $python.Source @("scripts/prepare-byos-runtime.py", $ProjectRoot, $stubBuildDir, $androidSdk)
}
$mappingFile = Join-Path $stubBuildDir "outputs\mapping\release\mapping.txt"
if (-not (Test-Path $mappingFile)) {
    Err "未找到 R8 mapping 文件: $mappingFile`n  请确认 proguard-rules.pro 已启用混淆且 R8 正常运行"
}
Success "R8 mapping: $mappingFile"

$origBinLoader = "dev.mocika.shield.loader.Ld"
$origStubApp   = "dev.mocika.shield.loader.StubApp"
$origStubFactory = "dev.mocika.shield.loader.StubComponentFactory"
$origXopBridge = "dev.mocika.shield.loader.XopVmBridge"
$origAssetsBridge = "dev.mocika.shield.loader.MocikaAssets"

$obfBinLoader = Parse-MappingClass $origBinLoader $mappingFile
$obfStubApp   = Parse-MappingClass $origStubApp   $mappingFile
$obfStandardFactory = Parse-MappingClass "dev.mocika.shield.loader.StandardComponentFactory" $mappingFile
$obfStubFactory = Parse-MappingClass $origStubFactory $mappingFile
$obfXopBridge = Parse-MappingClass $origXopBridge $mappingFile
$obfAssetsBridge = Parse-MappingClass $origAssetsBridge $mappingFile

if (-not $obfBinLoader -or -not $obfStubApp -or -not $obfStubFactory -or -not $obfStandardFactory -or -not $obfXopBridge -or -not $obfAssetsBridge) {
    Err "无法从 mapping.txt 提取混淆类名`n  Ld: '$obfBinLoader'  StubApp: '$obfStubApp'  StubFactory: '$obfStubFactory'`n  请检查 proguard-rules.pro 是否正确配置了 allowobfuscation"
}

$obfMethodInject  = Parse-MappingMethod $origBinLoader "p"                 $mappingFile
$obfMethodExtract = Parse-MappingMethod $origBinLoader "q"                 $mappingFile
$obfMethodCheckEnv = Parse-MappingMethod $origBinLoader "r"                $mappingFile
$obfMethodGetSig  = Parse-MappingMethod $origBinLoader "getSignatureSha256" $mappingFile
$obfMethodXopInterpret = Parse-MappingMethod $origBinLoader "v" $mappingFile
$obfMethodDecryptAsset = Parse-MappingMethod $origBinLoader "u" $mappingFile
$obfMethodNativeSoKeys = Parse-MappingMethod $origBinLoader "w" $mappingFile
$obfMethodDecryptSo = Parse-MappingMethod $origBinLoader "x" $mappingFile
$obfXopBridgeMethod = Parse-MappingMethod $origXopBridge "interpret" $mappingFile

# 方法名解析失败时保留原名（R8 可能因覆盖关系保留原方法名）
if (-not $obfMethodInject)  { $obfMethodInject  = "p" }
if (-not $obfMethodExtract) { $obfMethodExtract = "q" }
if (-not $obfMethodCheckEnv) { $obfMethodCheckEnv = "r" }
if (-not $obfMethodGetSig)  { $obfMethodGetSig  = "getSignatureSha256" }
if (-not $obfMethodXopInterpret) { $obfMethodXopInterpret = "v" }
if (-not $obfMethodDecryptAsset) { $obfMethodDecryptAsset = "u" }
if (-not $obfMethodNativeSoKeys) { $obfMethodNativeSoKeys = "w" }
if (-not $obfMethodDecryptSo) { $obfMethodDecryptSo = "x" }
if (-not $obfXopBridgeMethod) { $obfXopBridgeMethod = "interpret" }

# JVM 内部路径格式（点 → 斜线）
$obfBinLoaderJvm = $obfBinLoader.Replace(".", "/")
$obfXopBridgeJvm = $obfXopBridge.Replace(".", "/")

Write-Host "  Ld:      $origBinLoader → $obfBinLoader" -ForegroundColor Green
Write-Host "  StubApp: $origStubApp → $obfStubApp" -ForegroundColor Green
Write-Host "  StubFactory: $origStubFactory → $obfStubFactory" -ForegroundColor Green
Write-Host "  XopVmBridge: $origXopBridge → $obfXopBridge.$obfXopBridgeMethod" -ForegroundColor Green
Write-Host "  MocikaAssets: $origAssetsBridge → $obfAssetsBridge.open" -ForegroundColor Green
Write-Host "  方法: p→$obfMethodInject, q→$obfMethodExtract, r→$obfMethodCheckEnv, v→$obfMethodXopInterpret, u→$obfMethodDecryptAsset, w→$obfMethodNativeSoKeys, x→$obfMethodDecryptSo, getSignatureSha256→$obfMethodGetSig" -ForegroundColor Green
Write-Host ""

# ==========================================
# 步骤 3: 使用混淆后的类名/方法名重新编译 Rust Native 库
# ==========================================
Info "步骤3: 使用混淆后的类名/方法名重新编译 Rust Native 库..."

$rustSrc = Join-Path $ProjectRoot "shield-stub\src\main\rust"

# VBOXSF 大文件写入限制：Rust 链接器（lld）通过 mmap 写 .so 到 VBOXSF 共享目录时
# 产生大小正确但内容全零的文件（VirtualBox Guest Additions 已知缺陷）。
# 解决方案：CARGO_TARGET_DIR 指向本地磁盘（C:\Temp\mocika-shield-rust-target），
# 链接器写到本地 NTFS 后，再 Copy-Item（LOCAL→VBOXSF 跨卷传输，数据完整）到 OutputDir。
$localTargetDir = Join-Path $env:TEMP "mocika-shield-rust-target"
New-Item -ItemType Directory -Path $localTargetDir -Force | Out-Null
Write-Host "  Rust 本地编译缓存: $localTargetDir" -ForegroundColor Yellow

# 设置环境变量（build.rs 通过这些变量把混淆后的符号名嵌入 .so）
$env:STUB_BINLOADER_CLASS        = $obfBinLoaderJvm
$env:STUB_METHOD_INJECT_DEX      = $obfMethodInject
$env:STUB_METHOD_EXTRACT_DECRYPT = $obfMethodExtract
$env:STUB_METHOD_CHECK_ENV        = $obfMethodCheckEnv
$env:STUB_METHOD_GET_SIG         = $obfMethodGetSig
$env:STUB_METHOD_XOP_INTERPRET    = $obfMethodXopInterpret
$env:STUB_METHOD_DECRYPT_ASSET    = $obfMethodDecryptAsset
$env:STUB_METHOD_NATIVE_SO_KEYS   = $obfMethodNativeSoKeys
$env:STUB_METHOD_DECRYPT_SO       = $obfMethodDecryptSo
$env:ANDROID_NDK_ROOT            = $ndkPath
$env:CARGO_TARGET_DIR            = $localTargetDir   # 强制输出到本地磁盘

# 消除 .so 字符串段中的本机路径信息
$userHome = $env:USERPROFILE
if (-not $userHome) { $userHome = $env:HOMEPATH }
# arm64 复用依赖已有的 NEON 后端；其余架构仍由依赖选择原有实现。
$env:RUSTFLAGS = "--remap-path-prefix `"${ProjectRoot}`"=. --remap-path-prefix `"${userHome}\.cargo`"=.cargo --remap-path-prefix `"${userHome}\.rustup`"=.rustup --cfg chacha20_force_neon -C link-arg=-Wl,-z,max-page-size=16384"

Push-Location $rustSrc
try {
    Run "cargo" @("ndk",
        "-t", "arm64-v8a",
        "-t", "armeabi-v7a",
        "-t", "x86",
        "-t", "x86_64",
        "-o", "..\..\..\build\jniLibs",
        "build", "--release")
} finally {
    Pop-Location
    # 清理临时环境变量（CARGO_TARGET_DIR 不清理，步骤4 通过 $localTargetDir 变量读取）
    Remove-Item Env:STUB_BINLOADER_CLASS        -ErrorAction SilentlyContinue
    Remove-Item Env:STUB_METHOD_INJECT_DEX      -ErrorAction SilentlyContinue
    Remove-Item Env:STUB_METHOD_EXTRACT_DECRYPT -ErrorAction SilentlyContinue
    Remove-Item Env:STUB_METHOD_CHECK_ENV        -ErrorAction SilentlyContinue
    Remove-Item Env:STUB_METHOD_GET_SIG         -ErrorAction SilentlyContinue
    Remove-Item Env:STUB_METHOD_XOP_INTERPRET    -ErrorAction SilentlyContinue
    Remove-Item Env:STUB_METHOD_DECRYPT_ASSET    -ErrorAction SilentlyContinue
    Remove-Item Env:STUB_METHOD_NATIVE_SO_KEYS   -ErrorAction SilentlyContinue
    Remove-Item Env:STUB_METHOD_DECRYPT_SO       -ErrorAction SilentlyContinue
    Remove-Item Env:RUSTFLAGS                   -ErrorAction SilentlyContinue
    Remove-Item Env:CARGO_TARGET_DIR            -ErrorAction SilentlyContinue
}

$readelf = Get-ChildItem (Join-Path $ndkPath "toolchains\llvm\prebuilt\*\bin\llvm-readelf.exe") `
    -ErrorAction SilentlyContinue | Select-Object -First 1
if (-not $readelf) { Err "NDK 中未找到 llvm-readelf.exe，无法验证 16 KB ELF 对齐" }
$nativeOutput = Join-Path $ProjectRoot "shield-stub\build\jniLibs"
foreach ($abi in @("arm64-v8a", "armeabi-v7a", "x86", "x86_64")) {
    $elf = Join-Path $nativeOutput "$abi\libmocikashield.so"
    if (-not (Test-Path $elf)) { Err "缺少 Native ELF：$elf" }
    $loads = @(& $readelf.FullName -lW $elf | Where-Object { $_ -match '^\s*LOAD\s+' })
    if ($loads.Count -eq 0) { Err "无法读取 $abi 的 ELF LOAD 段" }
    foreach ($line in $loads) {
        $fields = @($line -split '\s+' | Where-Object { $_ })
        $alignment = $fields[-1]
        if ($alignment -notmatch '^0x([0-9A-Fa-f]+)$' -or [Convert]::ToInt64($matches[1], 16) -lt 16384) {
            Err "$abi 的 ELF LOAD 段对齐 $alignment 小于 16 KB"
        }
    }
    $unresolvedCxx = @(& $readelf.FullName --dyn-syms --wide $elf | ForEach-Object {
        $fields = @($_ -split '\s+' | Where-Object { $_ })
        if ($fields.Count -ge 8 -and $fields[6] -eq "UND") { $fields[7] -replace '@.*$', '' }
    } | Where-Object {
        $_ -match '^(_Z|__cxa_|__gxx|_Unwind)' -and $_ -notmatch '^__cxa_(atexit|finalize)$'
    })
    if ($unresolvedCxx.Count -gt 0) {
        Err "$abi 仍依赖未解析的 C++ runtime 符号: $($unresolvedCxx -join ', ')"
    }
    Success "$abi ELF LOAD 段均按至少 16 KB 对齐"
}

Success "Rust 二次编译完成（.so 字符串已使用混淆名）"
Write-Host ""

# ==========================================
# 步骤 4: 从 AAR 提取 classes.jar → stub-classes.dex，并复制混淆版 .so
# ==========================================
Info "步骤4: 提取资源文件..."

$tempDir = Join-Path ([System.IO.Path]::GetTempPath()) ([System.IO.Path]::GetRandomFileName())
New-Item -ItemType Directory -Path $tempDir | Out-Null
Write-Host "  临时目录: $tempDir" -ForegroundColor Yellow

try {
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    [System.IO.Compression.ZipFile]::ExtractToDirectory($aarFile, $tempDir)

    $classesJar = Join-Path $tempDir "classes.jar"
    if (-not (Test-Path $classesJar)) { Err "AAR 中未找到 classes.jar" }
    if ($byosRuntime) { Copy-Item (Join-Path $stubBuildDir "byos-runtime.jar") $classesJar -Force }

    # 找最新 build-tools 版本（版本号数字排序）
    $buildToolsDir = Join-Path $androidSdk "build-tools"
    $latestBuildTools = Get-ChildItem $buildToolsDir -Directory |
        Sort-Object { [version]($_.Name -replace '[^0-9.]', '') } |
        Select-Object -Last 1
    if (-not $latestBuildTools) { Err "未找到 build-tools，请通过 SDK Manager 安装" }

    $d8 = Join-Path $latestBuildTools.FullName "d8.bat"
    if (-not (Test-Path $d8)) { Err "未找到 d8 工具: $d8" }
    Write-Host "  使用 d8: $d8" -ForegroundColor Yellow

    # 查找 android.jar
    $androidJar = ""
    $platformsDir = Join-Path $androidSdk "platforms"
    if (Test-Path $platformsDir) {
        $latestPlatform = Get-ChildItem $platformsDir -Directory |
            Where-Object { $_.Name -match "^android-\d+$" } |
            Sort-Object { [int]($_.Name -replace "android-", "") } |
            Select-Object -Last 1
        if ($latestPlatform) {
            $candidate = Join-Path $latestPlatform.FullName "android.jar"
            if (Test-Path $candidate) { $androidJar = $candidate }
        }
    }

    if ($androidJar) {
        Write-Host "  使用 android.jar: $androidJar" -ForegroundColor Yellow
        $apiSource = Join-Path $ProjectRoot "shield-stub\runtime-api\dev\mocika\shield\loader"
        $apiStage = Join-Path $tempDir "runtime-api"
        $apiJar = Join-Path $OutputDir "mocika-play-delivery-api.jar"
        New-Item -ItemType Directory -Path $apiStage | Out-Null
        Run "javac" @("--release", "8", "-encoding", "UTF-8", "-classpath", $androidJar,
            "-d", $apiStage, (Join-Path $apiSource "MocikaPlayDelivery.java"),
            (Join-Path $apiSource "MocikaProtectedResources.java"),
            (Join-Path $apiSource "MocikaInstallationProof.java"))
        Remove-Item $apiJar -Force -ErrorAction SilentlyContinue
        Run "jar" @("cf", $apiJar, "-C", $apiStage,
            "dev/mocika/shield/loader")
        Success "Play Delivery compileOnly API: $apiJar"
        Run $d8 @("--output", $OutputDir, $classesJar, "--min-api", "$runtimeMinApi", "--lib", $androidJar)
    } else {
        Err "未找到 android.jar，无法生成 Play Delivery compileOnly API"
    }

    $classesDex = Join-Path $OutputDir "classes.dex"
    $stubDex    = Join-Path $OutputDir "stub-classes.dex"
    if (-not (Test-Path $classesDex)) { Err "DEX 文件生成失败" }
    Move-Item $classesDex $stubDex -Force
    Success "stub-classes.dex 生成成功"

    # 使用步骤3重新编译的 .so（JNI 符号已使用混淆名），不使用 AAR 内的旧版本。
    # 从本地磁盘（$localTargetDir，NTFS）Copy-Item 到 OutputDir\lib（VBOXSF）：
    # 跨卷复制不触发 VirtualBox server-side copy 快捷，数据完整传输。
    Write-Host "  复制混淆版 Native 库..." -ForegroundColor Yellow
    $libOutput = Join-Path $OutputDir "lib"
    New-Item -ItemType Directory -Path $libOutput -Force | Out-Null

    $archTriples = @{
        "arm64-v8a"   = "aarch64-linux-android"
        "armeabi-v7a" = "armv7-linux-androideabi"
        "x86"         = "i686-linux-android"
        "x86_64"      = "x86_64-linux-android"
    }
    foreach ($arch in @("arm64-v8a", "armeabi-v7a", "x86", "x86_64")) {
        $triple = $archTriples[$arch]
        # 从本地 NTFS 读取（步骤3 CARGO_TARGET_DIR=$localTargetDir，链接器输出在此）
        $soSrc = Join-Path $localTargetDir "$triple\release\libmocikashield.so"
        if (Test-Path $soSrc) {
            $soSize = (Get-Item $soSrc).Length
            if ($soSize -lt 100000) {
                Err "  $arch/libmocikashield.so 大小异常（$soSize bytes）：本地编译产物可能为空"
            }
            $dstDir = Join-Path $libOutput $arch
            New-Item -ItemType Directory -Path $dstDir -Force | Out-Null
            # LOCAL (NTFS C:\Temp) → VBOXSF (E:\)：跨卷 CopyFile，数据完整传输
            Copy-Item $soSrc (Join-Path $dstDir "libmocikashield.so") -Force
            Success "  $arch/libmocikashield.so ($([int]($soSize / 1024)) KB)"
        } else {
            Warn "  $($arch): $soSrc 未找到（步骤3 可能未编译此架构）"
        }
    }
} finally {
    Remove-Item $tempDir -Recurse -Force -ErrorAction SilentlyContinue
}

Success "资源提取完成"
Write-Host ""

# ==========================================
# 步骤 5: 生成 metadata.json（含混淆后的类名）
# ==========================================
Info "步骤5: 生成 metadata.json..."

# 与实际编译的 Native 源码保持一致；缺少声明不能生成可用于 PVM2 的资源包。
$xopRoot = if ($env:MOCIKA_XOP_ROOT) { $env:MOCIKA_XOP_ROOT } else { Join-Path $ProjectRoot "third_party\xopprotector" }
$xopHeader = Join-Path $xopRoot "native\src\main\cpp\vm\pvm2_format.h"
$xopVersions = [regex]::Matches((Get-Content $xopHeader -Raw -ErrorAction Stop), 'PVM2_VERSION_V[0-9]+\s*=\s*([0-9]+)')
$xopFormat = ($xopVersions | ForEach-Object { [int]$_.Groups[1].Value } | Measure-Object -Maximum).Maximum
if (-not $xopFormat) { throw "无法读取 PVM2 格式版本，停止构建" }
$buildDate = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
@"
{
  "version": "$ShieldVersion",
  "build_date": "$buildDate",
  "stub_dex": "stub-classes.dex",
  "stub_application": "$obfStubApp",
  "file_component_factory": "$obfStandardFactory",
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
  "min_android_api": $runtimeMinApi,
  "byos_remote_key": $byosJson,
  "byos_auth": "$byosAuth",
  "byos_fetch_protocol": 2,
  "risk_events_v1": $(if ($byosAuth -eq "device_approval") { "true" } else { "false" }),
  "business_login_proof_v1": $(if ($byosAuth -eq "device_approval") { "true" } else { "false" }),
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
  "xop_pvm2_format": $xopFormat,
  "xop_vm_bridge": "$obfXopBridge",
  "xop_vm_bridge_method": "$obfXopBridgeMethod",
  "runtime_ui": true,
  "assets_pas2": true,
  "assets_bridge": "$obfAssetsBridge",
  "assets_bridge_method": "open",
  "native_so_text": true,
  "native_so_format": 4,
  "native_archive_refs": true,
  "dex_file_streaming": true,
  "offline_key_provider": true,
  "native_so_functions": true
}
"@ | Set-Content (Join-Path $OutputDir "metadata.json") -Encoding UTF8

Success "metadata.json 生成完成（stub_application: $obfStubApp）"
Write-Host ""

# ==========================================
# 步骤 6: 创建资源包 ZIP
# ==========================================
# 根本原因：步骤4 原用 Copy-Item 在 VBOXSF 内部（E:\→E:\）复制 .so，
# VirtualBox 共享文件夹驱动将其作服务端快捷复制，导致文件大小正确但内容全为零。
# 已在步骤4 改用 ReadAllBytes→WriteAllBytes，OutputDir\lib 现在有真实内容。
# 步骤6 直接用 Compress-Archive 打包即可，无需外部工具。
Info "步骤6: 创建资源包..."

$resourcesZipName = "mocika-runtime-resources-$ShieldVersion.zip"
$resourcesZip     = Join-Path $OutputDir $resourcesZipName
$resourcesZipLink = Join-Path $OutputDir "resources.zip"

if (Test-Path $resourcesZip)     { Remove-Item $resourcesZip     -Force }
if (Test-Path $resourcesZipLink) { Remove-Item $resourcesZipLink -Force }

$filesToPack = @(
    (Join-Path $OutputDir "stub-classes.dex"),
    (Join-Path $OutputDir "lib"),
    (Join-Path $OutputDir "metadata.json")
)
Compress-Archive -Path $filesToPack -DestinationPath $resourcesZip
Copy-Item $resourcesZip $resourcesZipLink -Force

$sizeMB = "{0:N1} MB" -f ((Get-Item $resourcesZip).Length / 1MB)
$sizeBytes = (Get-Item $resourcesZip).Length
if ($sizeBytes -lt 500000) {
    Err "resources.zip 大小异常（$sizeBytes bytes < 500KB）：.so 内容可能仍为零，请检查步骤4输出"
}

$sizeMB = "{0:N1} MB" -f ((Get-Item $resourcesZip).Length / 1MB)
Success "资源包创建成功"
Write-Host "  文件: $resourcesZip" -ForegroundColor Green
Write-Host "  大小: $sizeMB" -ForegroundColor Green
Success "resources.zip 已更新"

if ($byosRuntime) {
    $sharedOutput = Join-Path $ProjectRoot "shield-stub\build\outputs\resources"
    New-Item -ItemType Directory -Path $sharedOutput -Force | Out-Null
    $byosName = if ($byosPlay) { "resources-byos-play.zip" } else { "resources-byos.zip" }
    Copy-Item $resourcesZip (Join-Path $sharedOutput $byosName) -Force
    Success "BYOS 资源已生成: $byosName"
    Run $python.Source @("scripts/prepare-memory-required-resources.py", (Join-Path $sharedOutput $byosName), (Join-Path $sharedOutput ($byosName.Replace(".zip", "-memory-required.zip"))), "--component-factory", $obfStubFactory)
    if (-not $byosPlay) {
        Run $python.Source @("scripts/prepare-native-memory-resources.py", (Join-Path $sharedOutput "resources-byos-memory-required.zip"), (Join-Path $sharedOutput "resources-byos-native-memory-required.zip"), "--sdk", $androidSdk, "--ndk", $ndkPath)
    }
    return
}

# 候选资源只通过显式资源路径用于内部回归，不参与自动资源发现。
$standardMetadata = Get-Content (Join-Path $OutputDir "metadata.json") -Raw
@"
{
  "version": "$ShieldVersion",
  "build_date": "$buildDate",
  "stub_dex": "stub-classes.dex",
  "stub_application": "$obfStubApp",
  "stub_component_factory": "$obfStubFactory",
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
  "xop_pvm2_format": $xopFormat,
  "xop_vm_bridge": "$obfXopBridge",
  "xop_vm_bridge_method": "$obfXopBridgeMethod",
  "runtime_ui": true,
  "assets_pas2": true,
  "assets_bridge": "$obfAssetsBridge",
  "assets_bridge_method": "open",
  "native_so_text": true,
  "native_so_format": 4,
  "native_archive_refs": true,
  "dex_file_streaming": true,
  "offline_key_provider": true,
  "native_so_functions": true
}
"@ | Set-Content (Join-Path $OutputDir "metadata.json") -Encoding UTF8
$memoryResources = Join-Path $OutputDir "resources-memory.zip"
if (Test-Path $memoryResources) { Remove-Item $memoryResources -Force }
Compress-Archive -Path $filesToPack -DestinationPath $memoryResources
$standardMetadata | Set-Content (Join-Path $OutputDir "metadata.json") -Encoding UTF8
Success "内存 DEX 候选资源: $memoryResources"
$python = Get-Command python -ErrorAction SilentlyContinue
if (-not $python) { $python = Get-Command python3 -ErrorAction SilentlyContinue }
if (-not $python) { Err "必须内存候选构建需要 Python 3" }
Run $python.Source @("scripts/prepare-memory-required-resources.py", $memoryResources, (Join-Path $OutputDir "resources-memory-required.zip"))

Write-Host ""
Write-Host "================================================" -ForegroundColor Green
Write-Host "构建完成！" -ForegroundColor Green
Write-Host "================================================" -ForegroundColor Green
Write-Host ""
Write-Host "资源包位置:" -ForegroundColor Blue
Write-Host "  $resourcesZip"
Write-Host "  $resourcesZipLink"
Write-Host ""
Write-Host "包含内容:" -ForegroundColor Blue
Write-Host "  ✓ stub-classes.dex（运行时 Java 类，R8 已混淆）"
Write-Host "  ✓ lib\*\libmocikashield.so（Native 库，JNI 符号已使用混淆名）"
Write-Host "  ✓ metadata.json（元数据，含混淆后的壳类名）"
Write-Host ""
Write-Host "下一步:" -ForegroundColor Yellow
Write-Host "  使用 shield-cli 加固 APK"
Write-Host "  示例: .\target\release\shield.exe -i input.apk -o output.apk"
Write-Host ""

} finally {
    $env:PYTHONUTF8 = $previousPythonUtf8
    Pop-Location
}
