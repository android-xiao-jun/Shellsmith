"""仅在 GitHub 托管运行器，用同一份自有样本隔离主 DEX 存储方式的影响。"""
import hashlib
import os
from pathlib import Path
import re
import statistics
import tempfile
import time
import zipfile


def inventory(path):
    with zipfile.ZipFile(path) as z:
        entries = {}
        for info in z.infolist():
            if info.filename in entries:
                raise ValueError("性能样本包含重复条目")
            entries[info.filename] = (hashlib.sha256(z.read(info)).hexdigest(), info.compress_type)
        return entries


def verify_pair(stored, compressed):
    a, b = inventory(stored), inventory(compressed)
    if (a.get("classes.dex", (None, None))[1] != zipfile.ZIP_STORED or
            b.get("classes.dex") != (a["classes.dex"][0], zipfile.ZIP_DEFLATED)):
        raise ValueError("主 DEX 内容或压缩方式不符")
    if any(a.get(k) != b.get(k) for k in (a.keys() | b.keys()) - {"classes.dex"}):
        raise ValueError("除主 DEX 存储方式外还有条目变化")


def variants():
    import build
    from catalog import DATA
    build.key()
    apk = DATA / "fixture.apk"
    control = DATA / "control.apk"
    cert = build.sign(apk, control)
    unsigned = DATA / "unsigned.apk"
    start = time.monotonic()
    build.protect(control, unsigned)
    ms = round(1000 * (time.monotonic() - start))
    # 两组都用相同工具重写、对齐，避免把不同压缩器和时间戳的差异计入结果。
    with zipfile.ZipFile(unsigned) as src:
        for stem, method in (("stored", zipfile.ZIP_STORED), ("deflated", zipfile.ZIP_DEFLATED)):
            other = DATA / (stem + "-raw.apk")
            with zipfile.ZipFile(other, "w") as dst:
                for entry in src.infolist():
                    info = zipfile.ZipInfo(entry.filename)
                    info.compress_type = method if entry.filename == "classes.dex" else entry.compress_type
                    dst.writestr(info, src.read(entry))
            build.run(build.TOOLS / "zipalign", "-P", "16", "4", other, DATA / (stem + ".apk"))
    stored, compressed = DATA / "stored.apk", DATA / "deflated.apk"
    verify_pair(stored, compressed)
    paths = {}
    for label, source in (("直接存储", stored), ("压缩", compressed)):
        final = DATA / (source.stem + "-signed.apk")
        if build.sign(source, final) != cert:
            raise ValueError("对照证书不一致")
        build.run(build.TOOLS / "zipalign", "-c", "-P", "16", "4", final)
        paths[label] = final
    return paths, ms


def measure(paths):
    import device
    from catalog import DATA
    pkg = "dev.mocika.shield.smoke"
    samples = {k: [] for k in paths}
    with tempfile.TemporaryDirectory(dir=DATA) as home, device.emulator(
            DATA / "perf.log", Path(home), "ShellsmithLab35_perf", 35, "original") as proc:
        device.check_device(35, DATA / "device.json")
        if device.shell("pm", "list", "packages", pkg):
            raise RuntimeError("拒绝覆盖已有包")
        for label in ("压缩", "直接存储", "直接存储", "压缩", "压缩", "直接存储"):
            if proc.poll() is not None:
                raise RuntimeError("模拟器提前退出")
            if "Success" not in device.adb("install", "-R", paths[label], timeout=150):
                raise RuntimeError("样本安装失败")
            for i in range(5):
                if i:
                    device.stop_for_cold_start(pkg)
                launch = device.shell("am", "start", "-W", "-n", pkg + "/.MainActivity")
                time.sleep(2)
                device.foreground(pkg)
                elapsed = re.search(r"^TotalTime:\s*(\d+)$", launch, re.M)
                if ("Status: ok" not in launch or "LaunchState: COLD" not in launch
                        or not elapsed or int(elapsed[1]) <= 0):
                    raise ValueError("冷启动读数缺失")
                if i:
                    pid = device.shell("pidof", pkg)
                    if not pid.isdigit():
                        raise ValueError("无法确认主进程")
                    pss = device.memory_pss_kb(device.adb("shell", "dumpsys", "meminfo", pid, timeout=15))
                    if not pss or device.shell("pidof", pkg) != pid:
                        raise ValueError("内存读数缺失")
                    samples[label].append((int(elapsed[1]), pss))
            if "Success" not in device.adb("uninstall", pkg):
                raise RuntimeError("样本清理失败")
    return samples


if __name__ == "__main__":
    if os.getenv("GITHUB_ACTIONS") != "true" or os.getenv("RUNNER_ENVIRONMENT") != "github-hosted":
        raise SystemExit("仅限 GitHub 托管运行器")
    paths, ms = variants()
    samples = measure(paths)
    with open(os.environ["GITHUB_STEP_SUMMARY"], "a") as out:
        print(f"## API 35 自有样本对照 · 加固 {ms} ms\n", file=out)
        print("每组 3 批，每批全新安装后排除首次启动；只统计确认旧进程已退出的冷启动。\n", file=out)
        print("|主 DEX|次数|冷启动中位数 ms|主进程 PSS 中位数 KiB|包体字节|\n|---|---|---|---|---|", file=out)
        for label, values in samples.items():
            elapsed, pss = zip(*values)
            row = f"|{label}|{len(values)}|{statistics.median(elapsed)}|{statistics.median(pss)}|{paths[label].stat().st_size}|"
            print(row, file=out)
            print(row)
            print(label, "样本（ms, KiB）", values)
