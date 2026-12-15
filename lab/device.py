"""三轮独立的只读 Android 模拟器，只操作本工具启动的实例。"""
from contextlib import contextmanager
import json
import os
from pathlib import Path
import re
import socket
import subprocess
import tempfile
import time
import xml.etree.ElementTree as ET

from build import SDK, run
from catalog import DATA, PACKAGE, MIB, digest, reserve, save

PORT = None
CALC = "com.darkempire78.opencalculator"
VARIANTS = ("original", "baseline", "protected")


def adb(*args, timeout=40):
    return run(SDK / "platform-tools/adb", "-s", f"emulator-{PORT}", *args, timeout=timeout).strip()


def shell(*args):
    return adb("shell", *args)


@contextmanager
def emulator(log, home, avd, api, variant):
    reserve(2048 * MIB)
    env = dict(os.environ, ANDROID_AVD_HOME=str(home), ANDROID_SDK_ROOT=str(SDK))
    subprocess.run(["avdmanager", "create", "avd", "-n", avd, "-p", home / avd,
                    "-k", f"system-images;android-{api};google_apis;x86_64"],
                   input="no\n", text=True, check=True, env=env, timeout=90,
                   stdout=subprocess.DEVNULL)
    global PORT
    for port in range(5582 - 2 * VARIANTS.index(variant), 5553, -6):
        try:
            with socket.socket() as console, socket.socket() as bridge:
                console.bind(("127.0.0.1", port))
                bridge.bind(("127.0.0.1", port + 1))
            PORT = port
            break
        except OSError:
            continue
    else:
        raise RuntimeError("没有空闲模拟器端口")
    print(avd, "检查硬件加速", flush=True)
    subprocess.run([SDK / "emulator/emulator", "-accel-check"], check=True, timeout=20, env=env)
    with log.open("w") as f:
        gpu = "software" if api == 28 else "swiftshader"
        proc = subprocess.Popen([SDK / "emulator/emulator", "-avd", avd, "-port", str(PORT),
                                 "-read-only", "-no-snapshot", "-no-window", "-no-boot-anim",
                                 "-no-audio", "-camera-back", "none", "-gpu", gpu],
                                stdout=f, stderr=subprocess.STDOUT, env=env)
        try:
            deadline = time.monotonic() + 180
            while time.monotonic() < deadline:
                if proc.poll() is not None:
                    # 只记录启动阶段的模拟器错误，不输出应用日志或界面内容。
                    errors = [line[:300] for line in log.read_text(errors="replace").splitlines()
                              if line.startswith(("ERROR", "FATAL", "PANIC")) or "acceleration status" in line]
                    raise RuntimeError(f"{avd} 提前退出 {proc.returncode} {errors[-3:]}")
                try:
                    if adb("shell", "getprop", "sys.boot_completed", timeout=5) == "1":
                        break
                except (RuntimeError, subprocess.TimeoutExpired):
                    pass
                time.sleep(2)
            else:
                raise RuntimeError("模拟器启动超时")
            if adb("emu", "avd", "name").splitlines()[0] != avd or shell("getprop", "ro.kernel.qemu") != "1":
                raise RuntimeError("实验模拟器身份不匹配")
            shell("svc", "wifi", "disable")
            shell("svc", "data", "disable")
            shell("input", "keyevent", "KEYCODE_WAKEUP")
            shell("wm", "dismiss-keyguard")
            # 干净系统首次进入全屏时的手势教学会抢走应用焦点。仅在只读 AVD 预置教学状态。
            shell("settings", "put", "secure", "immersive_mode_confirmations", "confirmed")
            yield proc
        finally:
            if proc.poll() is None:
                try:
                    if adb("emu", "avd", "name", timeout=5).partition("\n")[0] != avd:
                        raise RuntimeError("模拟器身份已改变")
                    adb("emu", "kill", timeout=10)
                    proc.wait(timeout=30)
                except (RuntimeError, subprocess.TimeoutExpired):
                    proc.terminate()
                    proc.wait(timeout=45)


def tree(pkg):
    for attempt in range(3):
        raw = adb("exec-out", "uiautomator", "dump", "/dev/tty")
        if "null root node returned" not in raw or "</hierarchy>" in raw:
            break
        if attempt < 2:
            print(pkg, "界面树尚未就绪，重新读取", attempt+1, flush=True)
            time.sleep(1)
    if "<?xml" not in raw or "</hierarchy>" not in raw:
        raise RuntimeError("UI Automator 没有返回完整界面树 " + raw[:160])
    xml = raw[raw.index("<?xml"):raw.index("</hierarchy>")+12]
    return [n.attrib for n in ET.fromstring(xml).iter("node") if n.get("package") == pkg]


def fields(nodes):
    return {n["resource-id"].split("/")[-1]: n for n in nodes if n.get("resource-id")}


def tap(pkg, nodes, name):
    node = fields(nodes)[name]
    x, y, right, bottom = map(int, re.findall(r"\d+", node["bounds"]))
    if x >= right or y >= bottom or node.get("enabled") == "false":
        raise ValueError("控件不可操作 " + name)
    foreground(pkg)
    shell("input", "tap", str((x+right)//2), str((y+bottom)//2))
    time.sleep(0.4)
    return tree(pkg)


def calculate(nodes, pkg=CALC):
    keys = ("twoButton", "addButton", "threeButton", "equalsButton")
    output = "input"
    if pkg == "org.fossify.math":
        keys = ("btn_2", "btn_plus", "btn_3", "btn_equals")
        output = "result"
    for name in keys:
        nodes = tap(pkg,nodes,name)
    if fields(nodes)[output]["text"] != "5":
        raise ValueError("2+3 按等号后结果不符 " + str(fields(nodes)[output].get("text")))
    return "2+3=5"


def explore(pkg, nodes, result):
    # 只有已审查的离线流程可以点击。其他应用只盘点可见控件。
    result["controls"] = sum(n.get("clickable") == "true" for n in nodes)
    if pkg in (CALC,"org.fossify.math"):
        result["step"] = "运算"
        result["business"] = calculate(nodes,pkg)
        result["exploration"] = ["2","+","3","="]
    elif pkg == "net.gsantner.markor":
        result["step"] = "引导翻页"
        before = fields(nodes)["title"]["text"]
        after = tap(pkg,nodes,"next")
        if not fields(after).get("title",{}).get("text") or fields(after)["title"]["text"] == before:
            raise ValueError("下一页标题未变化")
        result["business"] = "引导页已切换"
        result["exploration"] = ["下一页"]
    elif pkg == "org.fossify.notes":
        result["step"] = "笔记搜索"
        search = tap(pkg,nodes,"open_search")
        if not any(n.get("class","").endswith("EditText") and n.get("focused")=="true" for n in search):
            raise ValueError("未发现焦点搜索框")
        foreground(pkg)
        shell("input","text","LabProbe52")
        if not any(n.get("text")=="LabProbe52" and n.get("focused")=="true" for n in tree(pkg)):
            raise ValueError("搜索词未进入搜索框")
        result["business"] = "搜索框输入已确认"
        result["exploration"] = ["打开搜索","输入测试词"]


def foreground(pkg):
    focus = shell("dumpsys", "window", "windows")
    if not any("mCurrentFocus=" in line and " " + pkg + "/" in line for line in focus.splitlines()):
        # 部分系统只在完整窗口转储中提供焦点。
        focus = shell("dumpsys", "window")
        if not any("mCurrentFocus=" in line and " " + pkg + "/" in line for line in focus.splitlines()):
            current = next((ln.strip() for ln in focus.splitlines() if "mCurrentFocus=" in ln), "未知")
            raise ValueError("目标窗口未获得焦点 " + current)
    if not shell("pidof", pkg):
        raise ValueError("主进程不存在")


def test_one(path, expected, pkg, activity, result):
    if not PACKAGE.fullmatch(pkg) or (activity and not re.fullmatch(r"[a-zA-Z0-9_.$]+", activity)):
        raise ValueError("非法应用入口")
    if digest(path) != expected:
        raise ValueError("APK 摘要发生变化")
    result["step"] = "安装"
    if pkg in shell("pm", "list", "packages", pkg).replace("package:", "").splitlines():
        raise ValueError("已存在同包名应用，拒绝覆盖")
    install = adb("install", "-R", path, timeout=150)
    if "Success" not in install or not shell("pm", "path", pkg).startswith("package:"):
        raise ValueError(install[-500:])
    result["installed"] = True
    result["step"] = "查找入口"
    component = shell("cmd", "package", "resolve-activity", "--brief", "-a", "android.intent.action.MAIN",
                      "-c", "android.intent.category.LAUNCHER", pkg).splitlines()
    component = component[-1].strip() if component else ""
    if not re.fullmatch(re.escape(pkg) + r"/[a-zA-Z0-9_.$]+", component):
        if not activity:
            raise ValueError("无唯一桌面入口 " + component)
        component = pkg + "/" + activity
    result["component"] = component
    for step in ("首启", "回前台", "二次冷启"):
        result["step"] = step
        if step == "回前台":
            shell("input", "keyevent", "KEYCODE_HOME")
            time.sleep(1)
        elif step == "二次冷启":
            shell("am", "force-stop", pkg)
        launch = shell("am", "start", "-W", "-n", "'" + component + "'")
        if not re.search(r"^Status: ok$", launch, re.M):
            raise ValueError(launch[-500:])
        time.sleep(2)
        foreground(pkg)
        result[step] = launch
        if step == "首启":
            result["step"] = "界面检查"
            nodes = tree(pkg)
            result["nodes"] = len(nodes)
            if not any(n.get("text") or n.get("content-desc") or n.get("clickable") == "true" for n in nodes):
                raise ValueError("界面树缺乏可验证内容")
            explore(pkg,nodes,result)
    result["step"] = "通过"


def smoke(rows, api):
    if api not in (28, 35):
        raise ValueError("仅支持专用 API 28 / 35 模拟器")
    target = DATA / f"ShellsmithLab{api}"
    target.mkdir()
    usable = [r for r in rows if r.get("protected")]
    if not usable:
        return
    meta = target / "device.json"
    for variant in VARIANTS:
        log = target / (variant + ".log")
        # 每组单独创建并回收 AVD，防止上轮文件锁、端口或用户数据影响下一组。
        avd = f"ShellsmithLab{api}_{variant}"
        with tempfile.TemporaryDirectory(dir=target) as tmp, emulator(log, Path(tmp), avd, api, variant) as proc:
            if int(shell("getprop", "ro.build.version.sdk")) != api:
                raise RuntimeError("系统版本与指定模拟器不一致")
            try:
                page = shell("getconf", "PAGE_SIZE")
            except RuntimeError:
                page = "unknown"
            spec = dict(suite="offline-v2", api=api, abi=shell("getprop", "ro.product.cpu.abi"),
                        fingerprint=shell("getprop", "ro.build.fingerprint"),
                        page=page)
            if meta.exists() and json.loads(meta.read_text()) != spec:
                raise RuntimeError("模拟器配置在测试期间发生改变")
            save(meta, spec)
            for r in usable:
                if proc.poll() is not None or adb("emu", "avd", "name").splitlines()[0] != avd:
                    raise RuntimeError("模拟器身份已改变")
                pkg = r["app"]["package"]
                if not PACKAGE.fullmatch(pkg):
                    raise ValueError("无效包名")
                sha = r["app"]["file"]["sha256"] if variant == "original" else r[variant]
                if not re.fullmatch("[0-9a-f]{64}", sha):
                    raise ValueError("无效摘要")
                path = DATA / "apk" / (sha + ".apk") if variant == "original" else DATA / pkg / (variant + ".apk")
                result = {"sha256": sha, "step": "校验"}
                try:
                    test_one(path, sha, pkg, r["activity"], result)
                except (RuntimeError, OSError, ValueError, KeyError, ET.ParseError, subprocess.SubprocessError) as e:
                    if proc.poll() is not None:
                        raise RuntimeError(f"模拟器已退出，保留 {log}") from e
                    result["error"] = type(e).__name__
                if result.get("installed"):
                    shell("am", "force-stop", pkg)
                yield pkg, variant, result
                print(variant, pkg, result["step"], flush=True)
