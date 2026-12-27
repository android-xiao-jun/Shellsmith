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


def adb_command(*args):
    return [SDK / "platform-tools/adb", "-s", f"emulator-{PORT}", *args]


def adb(*args, timeout=40):
    return run(*adb_command(*args), timeout=timeout).strip()


def shell(*args):
    return adb("shell", *args)


def offline(api):
    # 在 API 35 及以上直接关闭无线电并检查实际默认网络。移动数据偏好不代表当前连接。
    reason = "等待网络服务"
    for attempt in range(12):
        try:
            reason = "关闭 Wi-Fi"
            shell("svc", "wifi", "disable")
            if api >= 35:
                reason = "开启飞行模式"
                shell("cmd", "connectivity", "airplane-mode", "enable")
            else:
                reason = "关闭移动数据"
                shell("svc", "data", "disable")
            time.sleep(1)
            reason = "核对 Wi-Fi"
            if shell("settings", "get", "global", "wifi_on") == "0":
                if api >= 35:
                    reason = "核对飞行模式"
                    if shell("cmd", "connectivity", "airplane-mode") == "enabled":
                        reason = "核对默认网络"
                        state = shell("dumpsys", "connectivity")
                        if re.search(r"(?m)^[ \t]*Active default network: none[ \t]*$", state):
                            return
                else:
                    reason = "核对移动数据"
                    if shell("settings", "get", "global", "mobile_data") == "0":
                        return
        except (RuntimeError, subprocess.TimeoutExpired):
            pass
        if attempt in (4, 11):
            print("模拟器离线检查未通过", reason, attempt + 1, flush=True)
        time.sleep(2)
    raise RuntimeError(f"无法确认模拟器离线（{reason}）")


def graphics_backend(api, fallback=False):
    if api == 28:
        return "software"
    requested = os.getenv("LAB_RENDERER") if os.getenv("SHARD") == "35-source" else None
    gpu = requested or "swiftshader"
    if gpu not in ("swiftshader", "lavapipe", "swangle"):
        raise ValueError("不支持的模拟器图形后端")
    if fallback:
        return "swangle" if gpu == "lavapipe" else "lavapipe"
    return gpu


@contextmanager
def emulator(log, home, avd, api, variant, *, fallback=False, page16k=False):
    reserve(2048 * MIB)
    env = dict(os.environ, ANDROID_AVD_HOME=str(home), ANDROID_SDK_ROOT=str(SDK))
    image = "google_apis_ps16k" if page16k else "google_apis"
    subprocess.run(["avdmanager", "create", "avd", "-n", avd, "-p", home / avd,
                    "-k", f"system-images;android-{api};{image};x86_64"],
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
        # 同一后端禁用 Vulkan 仍可能退出，重试时换用另一套软件渲染后端。
        gpu = graphics_backend(api, fallback)
        print(avd, "软件渲染", gpu, flush=True)
        # 自有应用专项需要保留后台主进程。普通回归沿用原有设备参数。
        memory = ["-memory", "4096"] if page16k else []
        proc = subprocess.Popen([SDK / "emulator/emulator", "-avd", avd, "-port", str(PORT),
                                 "-read-only", "-no-snapshot", "-no-window", "-no-boot-anim",
                                 "-no-audio", "-camera-back", "none", "-gpu", gpu, *memory],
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
            offline(api)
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


def window_nodes():
    for attempt in range(3):
        raw = adb("exec-out", "uiautomator", "dump", "/dev/tty")
        # 列表仍在滚动时系统可能尚未空闲。只重新取树，不再发送翻页或点击。
        if "</hierarchy>" in raw or not any(message in raw.lower() for message in
                                             ("null root node returned", "could not get idle state")):
            break
        if attempt < 2:
            print("界面树尚未就绪，重新读取", attempt+1, flush=True)
            time.sleep(1)
    if "<?xml" not in raw or "</hierarchy>" not in raw:
        raise Observation("界面树不可读")
    xml = raw[raw.index("<?xml"):raw.index("</hierarchy>")+12]
    return [n.attrib for n in ET.fromstring(xml).iter("node")]


def tree(pkg):
    return [n for n in window_nodes() if n.get("package") == pkg]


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


def check_list(pkg, nodes, result):
    # 仅在离线模拟器中对标准列表发翻页键，不点击未知按钮，不保留界面文本。
    if not any(n.get("scrollable") == "true" and n.get("enabled") == "true"
               and n.get("class", "").endswith(("ListView", "RecyclerView", "ScrollView"))
               for n in nodes):
        return
    def layout(items):
        return [(n.get("class"), n.get("bounds"), n.get("text")) for n in items]
    result["step"] = "列表翻页"
    foreground(pkg)
    shell("input", "keyevent", "KEYCODE_PAGE_DOWN")
    time.sleep(0.4)
    foreground(pkg)
    after = tree(pkg)
    if not after:
        raise Observation("界面树缺少可验证内容")
    result["list_changed"] = int(layout(nodes) != layout(after))


def explore(pkg, nodes, result):
    # 只有已审查的离线流程可以点击。源码回归还可检查标准列表翻页。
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
    elif os.getenv("TAG", "").startswith("source-") or (
            os.getenv("SHARD") == "35-source" and os.getenv("LAB_PACKAGES")):
        check_list(pkg, nodes, result)


class Observation(ValueError):
    """只携带允许在报告中公开的分类。"""


def focus():
    for args in [("windows",), ()]:
        for line in shell("dumpsys", "window", *args).splitlines():
            if "mCurrentFocus=" in line:
                return line.strip()
    return ""


def dialog_action(current):
    if " u0 DeprecatedTargetSdkVersionDialog}" in current:
        return "android", "button1", "旧版应用警告"
    for owner in ("com.android.permissioncontroller", "com.google.android.permissioncontroller",
                  "com.android.packageinstaller", "com.google.android.packageinstaller"):
        if f" u0 {owner}/" in current and "GrantPermissionsActivity" in current:
            return owner, "permission_deny_button", "系统权限请求"
    return None


def dismiss(current):
    # 只在指定系统窗口点击对应的确认或拒绝按钮。不按坐标猜测，不向样本授予权限。
    owner, button, reason = dialog_action(current)
    buttons = [button]
    if button == "permission_deny_button":
        buttons.append("permission_deny_and_dont_ask_again_button")
    resources = {package + ":id/" + name for name in buttons
                 for package in (owner, owner.replace("com.google.", "com."))}
    candidates = [node for node in window_nodes() if node.get("package") == owner
                  and node.get("resource-id") in resources
                  and node.get("enabled") == "true" and node.get("clickable") == "true"]
    if len(candidates) != 1 or focus() != current:
        raise Observation(reason)
    bounds = re.fullmatch(r"\[(\d+),(\d+)\]\[(\d+),(\d+)\]", candidates[0].get("bounds", ""))
    if not bounds:
        raise Observation(reason)
    x, y, right, bottom = map(int, bounds.groups())
    if right <= x or bottom <= y:
        raise Observation(reason)
    shell("input", "tap", str((x+right)//2), str((y+bottom)//2))
    time.sleep(0.6)


def foreground(pkg, handle_dialogs=False):
    for attempt in range(6):
        current = focus()
        if f" u0 {pkg}/" in current:
            try:
                if shell("pidof", pkg):
                    return
            except RuntimeError:
                pass
            raise Observation("主进程不可见")
        action = dialog_action(current)
        if action:
            if not handle_dialogs or attempt >= 4:
                raise Observation(action[2])
            dismiss(current)
        elif attempt < 5:
            time.sleep(0.6)
    if "com.android.settings/" in current:
        raise Observation("系统设置")
    if "documentsui/" in current:
        raise Observation("文件选择器")
    raise Observation("目标窗口未获焦点")


def crash_reason(pkg):
    # 只检查本轮本包的崩溃缓冲区，绝不写入原始日志或堆栈。
    log = adb("logcat", "-b", "crash", "-d", "-v", "brief", timeout=8)
    for trace in reversed(log.split("FATAL EXCEPTION:")[1:]):
        if not re.search(r"Process: " + re.escape(pkg) + r"(?::[\w.]+)?, PID: \d+", trace):
            continue
        if os.getenv("SHARD") == "35-source":
            # 仅输出固定归因标签，不传出异常正文、路径、类名或堆栈。
            markers = {
                "Unable to instantiate application": "创建应用", "Unable to get provider": "创建提供器",
                "Unable to start activity": "启动活动", "Unable to create application": "初始化应用",
                "Unable to resume activity": "返回活动", "Thread-": "子线程", "SQLite": "数据库",
                "Resources$NotFoundException": "资源缺失", "FileNotFoundException": "文件缺失",
                "IllegalStateException": "状态异常", "SecurityException": "权限异常",
                "ClassCastException": "类型转换", "ConcurrentModificationException": "并发修改",
                "IllegalArgumentException": "参数异常", "IndexOutOfBoundsException": "索引越界",
                "NullPointerException": "空引用", "NoSuchMethod": "方法缺失", "IOException": "读写异常",
                "VerifyError": "字节码校验", "ZipException": "归档异常", "StackOverflowError": "栈溢出",
                "OutOfMemoryError": "内存不足", "CalledFromWrongThreadException": "界面线程错误",
                "ExceptionInInitializerError": "静态初始化", "ArithmeticException": "算术异常",
                "java.lang.RuntimeException: init": "运行时初始化", "FileLock": "文件锁",
                "android.app.ContextImpl": "系统上下文", "android.app.Application": "应用上下文",
                "android.widget.": "系统控件", "android.view.": "视图", "android.text.": "文本",
                "java.util.TimSort": "排序", "java.util.ArrayList": "数组列表",
                pkg + ".MainActivity": "主活动",
                "android.app.ActivityThread.handleBindApplication": "绑定应用",
                "androidx.startup.": "组件初始化", "android.os.Handler": "消息处理",
                "Unable to create service": "服务初始化", "java.lang.String cannot be cast": "字符串转换",
            }
            print("崩溃特征", pkg, [value for key, value in markers.items() if key in trace], flush=True)
        if "androidx.startup.InitializationProvider" in trace and "ClassCastException" in trace:
            return "AndroidX 初始化类型错误"
        if "GeneratedComponent" in trace or "dagger.hilt." in trace:
            return "依赖注入初始化失败"
        if "SQLiteException" in trace and "no such table" in trace:
            return "数据库表缺失"
        if "UnsatisfiedLinkError" in trace:
            return "原生库加载失败"
        if "ClassNotFoundException" in trace or "NoClassDefFoundError" in trace:
            return "类加载失败"
        return "Java 崩溃"
    if f">>> {pkg} <<<" in log:
        return "Native 崩溃"


def stop_for_cold_start(pkg):
    # 先回到桌面，让前台窗口完成切换。强停命令返回不代表旧进程已退出。
    shell("input", "keyevent", "KEYCODE_HOME")
    time.sleep(1)
    shell("am", "force-stop", pkg)
    for _ in range(10):
        processes = shell("ps", "-A", "-o", "NAME").splitlines()
        current = focus()
        if (processes and processes[0].strip() == "NAME"
                and not any(name.strip().split(":")[0] == pkg for name in processes)
                and " u0 " in current and f" u0 {pkg}/" not in current and not dialog_action(current)):
            return
        time.sleep(0.5)
    raise Observation("旧进程或窗口未退出")


def memory_pss_kb(memory):
    # Android 9 的摘要用 TOTAL，旧表格则用 TOTAL 行第一列。不能把 RSS 或 Swap 当作 PSS。
    for pattern in (r"^\s*TOTAL PSS:[ \t]*(\d{1,9})\b",
                    r"^\s*TOTAL:[ \t]*(\d{1,9})\b",
                    r"^\s*TOTAL[ \t]+(\d{1,9})[ \t]+\d+[ \t]+\d+\b"):
        match = re.search(pattern, memory, re.M)
        if match:
            return int(match[1])
    return None


def launch_activity(component):
    # 非零退出也可能在标准错误中说明原因。只传出固定分类，不记录原始诊断。
    cmd = adb_command("shell", "am", "start", "-W", "-n", "'" + component + "'")
    proc = subprocess.run(cmd, capture_output=True, text=True, errors="replace", timeout=40)
    launch = proc.stdout.strip()
    if not proc.returncode and re.search(r"^Status: ok$", launch, re.M):
        return launch
    launch += "\n" + proc.stderr
    if re.search(r"^Status: timeout$", launch, re.M):
        raise Observation("启动等待超时")
    if "Permission Denial" in launch or "SecurityException" in launch:
        raise Observation("启动权限被拒绝")
    if "Error type 3" in launch or "unable to resolve Intent" in launch:
        raise Observation("启动入口不存在")
    raise Observation("启动命令未成功")


def startup_ms(launch, expected):
    # 旧系统不返回 LaunchState，只有已强停或首次安装时可以推断冷启。
    state = re.search(r"^LaunchState:[ \t]*(.*)$", launch, re.M)
    if (state and state[1].strip() != expected) or (not state and expected != "COLD"):
        return None
    elapsed = re.search(r"^TotalTime:[ \t]*(\d{1,7})$", launch, re.M)
    return (int(elapsed[1]) or None) if elapsed else None


def cold_readings(pkg, launch, result):
    ms = startup_ms(launch, "COLD")
    if ms is None:
        return
    result["cold_ms"] = ms
    try:
        pid = shell("pidof", pkg)
        if not pid.isdigit():
            return
        pss = memory_pss_kb(adb("shell", "dumpsys", "meminfo", pid, timeout=8))
        if pss and shell("pidof", pkg) == pid:
            result["pss_kb"] = pss
    except (RuntimeError, OSError, subprocess.SubprocessError):
        pass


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
            raise Observation("未解析桌面入口")
        component = pkg + "/" + activity
    result["component"] = component
    for step in ("首启", "回前台", "二次冷启"):
        result["step"] = step
        if step == "回前台":
            shell("input", "keyevent", "KEYCODE_HOME")
            time.sleep(1)
        elif step == "二次冷启":
            stop_for_cold_start(pkg)
        launch = launch_activity(component)
        time.sleep(2)
        foreground(pkg, handle_dialogs=True)
        result[step] = launch
        if step == "二次冷启":
            cold_readings(pkg, launch, result)
        else:
            ms = startup_ms(launch, "COLD" if step == "首启" else "HOT")
            if ms is not None:
                result["first_ms" if step == "首启" else "hot_ms"] = ms
        if step == "首启":
            result["step"] = "界面检查"
            for _ in range(2):
                nodes = tree(pkg)
                if any(n.get("text") or n.get("content-desc") or n.get("clickable") == "true" for n in nodes):
                    break
                foreground(pkg, handle_dialogs=True)
                time.sleep(1)
            else:
                raise Observation("界面树缺少可验证内容")
            result["nodes"] = len(nodes)
            explore(pkg,nodes,result)
    result["step"] = "通过"


def clean(pkg):
    shell("am", "force-stop", pkg)
    shell("input", "keyevent", "KEYCODE_HOME")
    time.sleep(0.5)
    current = focus()
    if not current or " u0 " not in current or dialog_action(current) or f" u0 {pkg}/" in current:
        raise RuntimeError("模拟器窗口未恢复")


def check_device(api, meta):
    if int(shell("getprop", "ro.build.version.sdk")) != api:
        raise RuntimeError("系统版本与指定模拟器不一致")
    try:
        page = shell("getconf", "PAGE_SIZE")
    except RuntimeError:
        page = "unknown"
    spec = dict(suite="offline-v3", api=api, abi=shell("getprop", "ro.product.cpu.abi"),
                fingerprint=shell("getprop", "ro.build.fingerprint"), page=page)
    if meta.exists() and json.loads(meta.read_text()) != spec:
        raise RuntimeError("模拟器配置在测试期间发生改变")
    save(meta, spec)
    return spec


def test_case(row, variant):
    pkg = row["app"]["package"]
    sha = row["app"]["file"]["sha256"] if variant == "original" else row[variant]
    if not PACKAGE.fullmatch(pkg) or not re.fullmatch("[0-9a-f]{64}", sha):
        raise ValueError("无效的样本标识")
    path = DATA / "apk" / (sha + ".apk") if variant == "original" else DATA / pkg / (variant + ".apk")
    result = {"sha256": sha, "step": "校验"}
    try:
        test_one(path, sha, pkg, row["activity"], result)
    except (RuntimeError, OSError, ValueError, KeyError, ET.ParseError, subprocess.SubprocessError) as exc:
        reason = str(exc) if isinstance(exc, Observation) else "检查异常"
        if isinstance(exc, subprocess.TimeoutExpired):
            reason = "命令超时"
        elif isinstance(exc, RuntimeError):
            reason = "命令失败"
        result["reason"] = reason
        if result.get("component"):
            try:
                result["reason"] = crash_reason(pkg) or reason
            except (RuntimeError, subprocess.TimeoutExpired):
                pass
    return pkg, result


def smoke(rows, api):
    if api not in (28, 35):
        raise ValueError("仅支持专用 API 28 / 35 模拟器")
    target = DATA / f"ShellsmithLab{api}"
    target.mkdir()
    usable = [r for r in rows if r.get("protected")]
    for variant in VARIANTS:
        cursor = 0
        restarts = 0
        retry = None
        generation = 0
        while cursor < len(usable):
            log = target / (variant + ".log")
            avd = f"ShellsmithLab{api}_{generation}_{variant}"
            generation += 1
            try:
                options = {"fallback": True} if retry == cursor else {}
                with tempfile.TemporaryDirectory(dir=target) as tmp, emulator(log, Path(tmp), avd, api, variant, **options) as proc:
                    check_device(api, target / "device.json")
                    while cursor < len(usable):
                        if proc.poll() is not None or adb("emu", "avd", "name").partition("\n")[0] != avd:
                            raise RuntimeError("模拟器身份已改变")
                        pkg, result = test_case(usable[cursor], variant)
                        if proc.poll() is not None:
                            print(variant, pkg, "模拟器意外退出", proc.returncode, "重试模式", retry == cursor, flush=True)
                            if retry == cursor:
                                # 同一用例期间两次进程退出，保留缺测，不能把整片后续样本都丢掉。
                                yield pkg, variant, {"step": "未完成", "reason": "模拟器退出"}
                                cursor += 1
                                retry = None
                            else:
                                retry = cursor
                            raise RuntimeError("模拟器意外退出")
                        if options:
                            result["graphics_retry"] = 1
                        retry = None
                        # 消费者先落盘，再清理本应用。重建后从下一条未记录的样本继续。
                        yield pkg, variant, result
                        cursor += 1
                        print(variant, pkg, result["step"], result.get("reason", ""), flush=True)
                        if "list_changed" in result:
                            print("列表翻页", variant, pkg, "已变化" if result["list_changed"] else "未变化", flush=True)
                        if options:
                            # 回退图形环境只用于当前应用，其余样本恢复默认配置。
                            break
                        if result.get("installed"):
                            clean(pkg)
            except (RuntimeError, OSError, subprocess.SubprocessError) as exc:
                if restarts >= 3:
                    raise RuntimeError(f"{variant} 重建次数已用尽") from exc
                restarts += 1
                print(variant, "设备环境异常", type(exc).__name__, "已记录", cursor, "重建", restarts, flush=True)
