"""在 GitHub 托管的 16 KB 只读模拟器中验证自有 APK 和同签名升级。"""
import json
import os
from pathlib import Path
import re
import tempfile
import time

import build
import device
from catalog import DATA, save

PACKAGE = "dev.mocika.shield.smoke.page16k"
ACTIVITY = "dev.mocika.shield.smoke.MainActivity"
MARKERS = {"APPLICATION", "PROVIDER", "ACTIVITY", "SECONDARY", "NATIVE", "OPEN_FD", "RECEIVER"}


def verify_device(spec):
    if spec["abi"] != "x86_64" or spec["page"] != "16384":
        raise RuntimeError("16 KB 模拟器的 ABI 或内存页大小不符")


def verify_libraries(libs, protected):
    required = {"lib/" + abi + "/libmocikasmoke.so" for abi in ("x86_64", "arm64-v8a")}
    if not required.issubset({lib["name"] for lib in libs}):
        raise ValueError("缺少自有应用的 64 位原生库")
    if protected:
        for abi in ("x86_64", "arm64-v8a"):
            if not any(lib["abi"] == abi and lib["name"] not in required for lib in libs):
                raise ValueError("加固包缺少对应架构的运行时库")
    if any(lib["abi_mismatch"] or not lib["elf_16k"] or lib["zip_16k"] is not True for lib in libs):
        raise ValueError("原生库 ABI、ELF 或未压缩 ZIP 对齐不符合 16 KB 要求")


def check_apk(apk, version, protected):
    build.run(build.TOOLS / "zipalign", "-c", "-P", "16", "4", apk)
    application = build.inspect(apk, dict(package=PACKAGE, version=version))
    if application["activity"] != ACTIVITY or (not protected and application["dex"] < 2):
        raise ValueError("样本入口或多 DEX 数量异常")
    manifest = build.run(build.TOOLS / "aapt2", "dump", "xmltree", apk, "--file", "AndroidManifest.xml")
    if not re.search(r":extractNativeLibs\(0x010104ea\)=false\b", manifest):
        raise ValueError("样本丢失 extractNativeLibs=false")
    info = json.loads(build.run(build.CLI, "inspect-artifact", apk))
    verify_libraries(info["libraries"], protected)
    if protected:
        status = build.run(build.CLI, "check-apk", apk, "--apksigner", build.SIGNER)
        state = json.loads(status.strip().splitlines()[-1])
        if not state.get("already_protected") or not state.get("is_signed") or state.get("error"):
            raise ValueError("未确认加固与签名状态")
    return dict(sha256=info["sha256"], libraries=len(info["libraries"]))


def prepare(report):
    build.key()
    signing_cert = None
    paths = {"原包": [], "加固包": []}
    for version in (1, 2):
        original = DATA / f"original-{version}.apk"
        unsigned = DATA / f"unsigned-{version}.apk"
        for label, apk in (("原包", original), ("加固包", DATA / f"final-{version}.apk")):
            report["stage"] = f"{label} v{version} 构建及静态检查"
            if label == "加固包":
                build.protect(original, unsigned)
            cert = build.sign(unsigned if label == "加固包" else DATA / f"fixture-{version}.apk", apk)
            if signing_cert is not None and signing_cert != cert:
                raise ValueError("对照或升级证书不同")
            signing_cert = cert
            meta = check_apk(apk, version, label == "加固包")
            report["artifacts"].append(dict(group=label, version=version, **meta))
            paths[label].append(apk)
            print(report["stage"], "通过，SO 数量", meta["libraries"], flush=True)
    return paths


def markers(log, pid):
    # 服务处理完成就会 stopSelf，不能用稍后的 pidof 判断是否真的执行过。
    # 只接纳当前主进程 Activity 之后、另一个进程产生的服务记录。
    main, remote = set(), set()
    for match in re.finditer(r"\b(\d+)\s+\d+\s+I\s+MocikaSmoke\s*:\s*MOCIKA_SMOKE_(\w+)_OK\s*$", log, re.M):
        process, event = match.groups()
        if process == pid:
            main.add(event)
            if event == "ACTIVITY":
                remote.clear()
        elif "ACTIVITY" in main and event == "REMOTE_SERVICE":
            remote.add(event)
    return main, remote


def verify_markers(main, remote, previous, version):
    # 每个主进程只允许一条页大小和升级记录，避免误用上一次启动的成功标记。
    pages = {key for key in main if key.startswith("PAGE_")}
    if pages != {f"PAGE_16384_{previous}_{version}"}:
        observed = sorted(key for key in pages if re.fullmatch(r"PAGE_\d{1,6}_\d_\d", key))
        raise RuntimeError(f"应用页大小或升级数据不符，实测 {observed}，预期 16384/{previous}/{version}")
    missing = MARKERS - main
    if "REMOTE_SERVICE" not in remote:
        missing.add("REMOTE_SERVICE")
    if missing:
        raise RuntimeError("应用检查点未全部通过，缺少 " + "、".join(sorted(missing)))


def launch(previous, version):
    output = device.launch_activity(PACKAGE + "/" + ACTIVITY)
    time.sleep(2)
    device.foreground(PACKAGE)
    pid = device.shell("pidof", PACKAGE)
    if not pid.isdigit():
        raise RuntimeError("无法确定主进程")
    for attempt in range(6):
        log = device.adb("logcat", "-b", "main", "-d", "-v", "threadtime", "MocikaSmoke:I", "*:S")
        main, remote = markers(log, pid)
        if remote and MARKERS <= main:
            break
        if attempt < 5:
            time.sleep(0.5)
    verify_markers(main, remote, previous, version)
    result = dict(page=16384, previous=previous, version=version)
    device.cold_readings(PACKAGE, output, result)
    if device.shell("pidof", PACKAGE) != pid:
        raise RuntimeError("主进程在检查期间发生变化")
    return result


def resume():
    pid = device.shell("pidof", PACKAGE)
    device.shell("input", "keyevent", "KEYCODE_HOME")
    for _ in range(10):
        time.sleep(0.5)
        current = device.focus()
        if " u0 " in current and f" u0 {PACKAGE}/" not in current:
            break
    else:
        raise RuntimeError("应用未进入后台")
    device.launch_activity(PACKAGE + "/" + ACTIVITY)
    device.foreground(PACKAGE)
    if device.shell("pidof", PACKAGE) != pid:
        # 仅记录旧进程的系统退出原因编号，不保存原始日志。
        history = device.shell("dumpsys", "activity", "exit-info", PACKAGE)
        reason = re.search(rf"\bpid={re.escape(pid)}\b[^\n]*?\breason=(\d+)", history)
        raise RuntimeError("回前台时主进程改变，系统退出原因 " + (reason[1] if reason else "未知"))


def exercise(label, paths, report):
    if device.shell("pm", "list", "packages", PACKAGE):
        raise RuntimeError("拒绝覆盖已有包")
    added = False
    try:
        for version, apk in enumerate(paths, start=1):
            report["stage"] = f"{label} v{version} " + ("新装" if version == 1 else "覆盖升级")
            if "Success" not in device.adb("install", "-r" if added else "-R", apk, timeout=150):
                raise RuntimeError("安装失败")
            added = True
            for index in range(4):
                if index:
                    report["stage"] = f"{label} v{version} 第 {index} 次冷启动"
                    device.stop_for_cold_start(PACKAGE)
                row = launch(version if index else version - 1, version)
                row.update(group=label, stage=report["stage"])
                if not index:
                    report["stage"] = f"{label} v{version} 回前台"
                    resume()
                    row["resume"] = True
                report["checks"].append(row)
                print(row["stage"], "通过，进程页大小", row["page"], flush=True)
    finally:
        if added:
            if "Success" not in device.adb("uninstall", PACKAGE) or device.shell("pm", "list", "packages", PACKAGE):
                raise RuntimeError("样本清理未通过")
            report["cleaned"].append(label)


def main():
    if os.getenv("GITHUB_ACTIONS") != "true" or os.getenv("RUNNER_ENVIRONMENT") != "github-hosted":
        raise SystemExit("仅限 GitHub 托管运行器")
    api = {"35-source": 35, "36-source": 36}[os.environ["SHARD"]]
    os.umask(0o077)
    report = dict(api=api, commit=os.environ["GITHUB_SHA"], artifacts=[], checks=[], cleaned=[],
                  stage="准备测试包", passed=False)
    try:
        paths = prepare(report)
        report["stage"] = "启动只读模拟器并核对环境"
        with tempfile.TemporaryDirectory(dir=DATA) as home, device.emulator(
                DATA / "emulator.log", Path(home), f"ShellsmithLab{api}_16k", api, "original", page16k=True):
            spec = device.check_device(api, DATA / "device.json")
            report.update(abi=spec["abi"], page=spec["page"])
            print("系统", api, spec["abi"], "页大小", spec["page"], flush=True)
            verify_device(spec)
            # 系统报告开机完成后，首次解锁仍可能触发桌面初始化和窗口重建。
            device.shell("input", "keyevent", "KEYCODE_HOME")
            time.sleep(10)
            device.offline(api)
            for label, apks in paths.items():
                exercise(label, apks, report)
        if len(report["checks"]) != 16 or len(report["cleaned"]) != 2:
            raise RuntimeError("启动或清理记录不完整")
        report.update(stage="完成", passed=True)
    finally:
        save(DATA / "page-size.json", report)
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a") as out:
            print(f"## 16 KB 自有应用验证 · API {api} · {report['stage']}\n", file=out)
            print(f"系统页大小 {report.get('page', '未确认')}，架构 {report.get('abi', '未确认')}。"
                  f"静态验签及对齐通过 {len(report['artifacts'])}/4，启动检查通过 {len(report['checks'])}/16。"
                  "每次均检查进程页大小、升级数据、原生库、资源、多 DEX、广播和独立服务。\n", file=out)
            print("|检查|进程页大小|上次版本 → 当前版本|启动 ms|主进程 PSS KiB|\n|---|---|---|---|---|", file=out)
            for row in report["checks"]:
                print(f"|{row['stage']}|{row['page']}|{row['previous']} → {row['version']}|"
                      f"{row.get('cold_ms', '—')}|{row.get('pss_kb', '—')}|", file=out)


if __name__ == "__main__":
    main()
