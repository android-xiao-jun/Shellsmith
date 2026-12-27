import hashlib
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import regression as lab


class ReleaseRegression(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.info = dict(tag="v1.2.3-rc.1", commit="a" * 40, archive_sha256="b" * 64, count=1)
        self.apps = lab.samples(1)
        self.pkg = self.apps[0]["package"]
        self.record = dict(sha256=self.apps[0]["file"]["sha256"], build=lab.PASS,
                           **dict.fromkeys(lab.VARIANTS, lab.PASS))
        for shard in lab.shards(self.apps):
            self.write(shard)

    def write(self, shard, **changes):
        part = dict(info=self.info, shard=shard, records={self.pkg: self.record})
        part.update(changes)
        (self.root / f"{shard}.json").write_text(json.dumps(part))

    def report(self, healthy=True):
        return lab.summarize(self.info, self.apps, self.root, healthy)

    def test_镜像回退仅缓存长度和摘要都匹配的原包(self):
        with patch.dict(os.environ, LAB_DATA=str(self.root)):
            import catalog

        spec = dict(name="/sample.apk", size=3, sha256=hashlib.sha256(b"apk").hexdigest())
        fallback = "https://mirrors.tuna.tsinghua.edu.cn/fdroid/repo"
        seen = []

        def download(url, path, limit):
            self.assertEqual(limit, spec["size"])
            seen.append(url)
            if len(seen) == 1:
                raise TimeoutError()
            path.write_bytes({2: b"bad", 3: b"ap"}.get(len(seen), b"apk"))

        with patch.object(catalog, "DATA", self.root), patch.object(catalog, "get", download):
            dest = catalog.fetch({"file": spec})
            self.assertEqual(dest.read_bytes(), b"apk")
            self.assertEqual(seen, [m + spec["name"] for m in catalog.MIRRORS[:4]])
            self.assertEqual(seen[1], fallback + spec["name"])
            self.assertEqual(catalog.fetch({"file": spec}), dest)
            self.assertEqual(len(seen), 4)

    def test_分支源码必须绑定完整提交(self):
        commit = "a" * 40
        self.assertTrue(lab.valid_tag("source-" + commit, commit))
        self.assertFalse(lab.valid_tag("source-" + commit, "b" * 40))
        self.assertFalse(lab.valid_tag("source-", ""))
        self.assertTrue(lab.valid_tag("v1.12.2", commit))

    def test_分类与成对统计(self):
        self.record["performance"] = dict(baseline_cold_ms=200, protected_cold_ms=250)
        self.write("35-0")
        report = self.report()
        perf = report["performance_summary"]["35"]
        self.assertEqual(perf["cold_ms"]["median_percent"], 25)
        self.assertEqual(perf["pss_kb"], {"pairs": 0, "missing": 1})
        self.write("35-0", records={self.pkg: dict(self.record, protected="安装")})
        self.assertEqual(self.report()["categories"], {"加固后独有失败": 1})
        self.assertEqual(self.report()["performance_summary"]["35"]["cold_ms"]["pairs"], 0)

    def test_性能数据只允许白名单数字且缺失不改变结果(self):
        self.record["performance"] = {"protect_ms": 300, "protected_cold_ms": 200}
        self.write("35-0")
        report = self.report()
        self.assertTrue(report["all_passed"])
        self.assertEqual(report["results"][0]["performance"]["35"]["protected_cold_ms"], 200)
        for bad in [{"log": 1}, {"protect_ms": True}, {"original_pss_kb": "secret"}, {"protect_ms": -1}]:
            self.record["performance"] = bad
            self.write("35-0")
            self.assertFalse(self.report()["all_passed"])

    def test_重试伴随失败原因仍能导出且保留诊断(self):
        self.record.update(protected="首启", reasons={"protected": "模拟器退出"},
                           performance=dict(protected_graphics_retry=1, sign_verify_ms=91))
        self.write("35-0")
        with patch.dict(os.environ, GITHUB_STEP_SUMMARY=str(self.root / "summary")):
            lab.render(self.report(), self.root)
        page = next(self.root.glob("*.html")).read_text()
        self.assertIn("加固包 模拟器退出、图形环境重试", page)
        self.assertIn("91 ms", page)
        self.assertFalse(self.report()["all_passed"])

    def test_原包与重签基线分别计算(self):
        self.record["performance"] = dict(original_cold_ms=100, baseline_cold_ms=120,
                                          protected_cold_ms=135, protect_ms=310)
        self.write("35-0")
        stats = self.report()["performance_summary"]["35"]
        self.assertEqual(stats["vs_original_cold_ms"]["median_percent"], 35)
        self.assertEqual(stats["cold_ms"]["median_percent"], 12.5)
        self.assertEqual(stats["protect_ms"], dict(count=1, median=310, p95=310))

    def test_冷启只统计同一主进程且兼容旧系统(self):
        with patch.dict(os.environ, LAB_DATA=str(self.root), LAB_BUNDLE=str(self.root)):
            import device
        with patch.object(device, "shell", side_effect=["81", "81", "81", "93"]), \
                patch.object(device, "adb", return_value="TOTAL PSS: 123") as memory:
            result = {}
            device.cold_readings("test.app", "LaunchState: UNKNOWN (0)\nTotalTime: 44", result)
            self.assertEqual(result, {})
            device.cold_readings("test.app", "LaunchState: COLD\nTotalTime: 202", result)
            memory.assert_called_once_with("shell", "dumpsys", "meminfo", "81", timeout=8)
            self.assertEqual(result, dict(cold_ms=202, pss_kb=123))
            result = {}
            device.cold_readings("test.app", "TotalTime: 189", result)
            self.assertEqual(result, dict(cold_ms=189))
            self.assertEqual(device.startup_ms("LaunchState: HOT\nTotalTime: 19", "HOT"), 19)
            for state in ("LaunchState: WARM", "LaunchState: COLD", ""):
                self.assertIsNone(device.startup_ms(state + "\nTotalTime: 99", "HOT"))

    def test_分片覆盖完整且唯一(self):
        apps = lab.samples(1000)
        groups = lab.shards(apps)
        self.assertEqual(groups.pop("28-0"), apps[:5])
        self.assertEqual(len(groups), 40)
        self.assertCountEqual([r["package"] for g in groups.values() for r in g],
                              [r["package"] for r in apps])
        self.assertTrue(set(lab.SCENARIOS) <= {r["package"] for r in apps[:5]})

    def test_两个系统按一个应用统计(self):
        report = self.report()
        self.assertTrue(report["all_passed"])
        self.assertEqual(report["totals"][lab.PASS], 1)
        self.assertFalse(self.report(False)["all_passed"])
        with patch.dict(os.environ, GITHUB_STEP_SUMMARY=str(self.root / "summary")):
            lab.render(report, self.root)
        self.assertIn(self.pkg, next(self.root.glob("*.html")).read_text())
        self.assertEqual(report, json.loads(next(self.root.glob("Shellsmith*.json")).read_text()))

    def test_缺少分片或对照组不能通过(self):
        self.record.pop("original")
        self.write("28-0")
        self.assertEqual(self.report()["totals"][lab.MISSING], 1)
        (self.root / "28-0.json").unlink()
        self.assertFalse(self.report()["all_passed"])

    def test_版本错配或额外字段不能进入报告(self):
        self.write("35-0", info=dict(self.info, tag="v1.2.4"))
        self.assertFalse(self.report()["all_passed"])
        self.record["error"] = "不公开原始日志"
        self.write("35-0")
        report = self.report()
        self.assertFalse(report["all_passed"])
        self.assertNotIn("不公开原始日志", str(report))

    def test_各阶段失败必须标红(self):
        for key, value in [("build", "加固"), ("baseline", "安装"), ("protected", "首启")]:
            with self.subTest(key=key):
                self.write("35-0", records={self.pkg: {**self.record, key: value}})
                report = self.report()
                self.assertFalse(report["all_passed"])
                self.assertEqual(report["totals"]["失败"], 1)

    def test_新旧系统内存格式不混用其他指标(self):
        with patch.dict(os.environ, LAB_DATA=str(self.root), LAB_BUNDLE=str(self.root)):
            import device

        self.assertEqual(device.memory_pss_kb("  TOTAL PSS: 16534  TOTAL RSS: 80000"), 16534)
        self.assertEqual(device.memory_pss_kb("  TOTAL: 21890    TOTAL SWAP PSS: 266"), 21890)
        self.assertEqual(device.memory_pss_kb(" Pss  Private  Private\n  TOTAL  12456  8976   20"), 12456)
        self.assertIsNone(device.memory_pss_kb(" TOTAL RSS: 50000  TOTAL SWAP PSS: 20"))
        self.assertIsNone(device.memory_pss_kb("TOTAL: invalid\n TOTAL 1234567890 34 29"))

    def test_三组模拟器独立创建与回收(self):
        with patch.dict(os.environ, LAB_DATA=str(self.root), LAB_BUNDLE=str(self.root)):
            import device

        names = []
        homes = []

        def create(log, home, avd, api, variant):
            from contextlib import nullcontext
            from unittest.mock import Mock
            self.assertTrue(home.is_dir())
            self.assertEqual(api, 35)
            self.assertTrue(avd.endswith(variant))
            names.append(avd)
            homes.append(home)
            return nullcontext(Mock(**{"poll.return_value": None}))

        row = dict(app=self.apps[0], activity=None, baseline="a" * 64, protected="b" * 64)
        with patch.object(device, "DATA", self.root), patch.object(device, "emulator", create), \
                patch.object(device, "shell", return_value="35"), \
                patch.object(device, "adb", side_effect=lambda *args: names[-1]), \
                patch.object(device, "test_one") as check:
            cases = list(device.smoke([row], 35))
        self.assertEqual([case[1] for case in cases], list(lab.VARIANTS))
        self.assertEqual(check.call_count, 3)
        self.assertEqual(len(set(names)), 3)
        self.assertEqual(len(set(homes)), 3)
        self.assertFalse(any(home.exists() for home in homes))

    def test_仅保留受控诊断且有效对照排除原包失败(self):
        self.record.update(protected="首启", reasons={"protected": "系统权限请求"})
        self.write("35-0")
        report = self.report()
        self.assertEqual(report["api35"], dict(built=1, compared=1, passed=0))
        self.assertEqual(report["results"][0]["diagnostics"]["35"]["protected"], "系统权限请求")
        self.record.update(original="首启")
        self.write("35-0")
        self.assertEqual(self.report()["api35"]["compared"], 0)
        self.record["reasons"]["protected"] = "界面隐私数据"
        self.write("35-0")
        self.assertNotIn("界面隐私数据", str(self.report()))
        self.assertEqual(self.report()["totals"]["未完成"], 1)

    def test_只操作经过复核的系统拒绝按钮(self):
        with patch.dict(os.environ, LAB_DATA=str(self.root), LAB_BUNDLE=str(self.root)):
            import device
        owner = "com.google.android.permissioncontroller"
        window = f"mCurrentFocus=Window{{a u0 {owner}/.GrantPermissionsActivity}}"
        node = {"package": owner, "clickable": "true", "enabled": "true", "bounds": "[0,0][60,20]",
                "resource-id": "com.android.permissioncontroller:id/permission_deny_button"}
        self.assertIsNone(device.dialog_action(" u0 other.pkg/.GrantPermissionsActivity}"))
        with patch.object(device, "window_nodes", return_value=[node]), patch.object(device, "shell") as shell, \
                patch.object(device, "focus", return_value=window) as focus, patch("time.sleep"):
            device.dismiss(window)
            shell.assert_called_once_with("input", "tap", "30", "10")
            focus.return_value = "已切换"
            with self.assertRaises(device.Observation):
                device.dismiss(window)
            focus.return_value = window
            node["resource-id"] = owner + ":id/permission_allow_button"
            with self.assertRaises(device.Observation):
                device.dismiss(window)
            self.assertEqual(shell.call_count, 1)
            node["resource-id"] = owner + ":id/permission_deny_and_dont_ask_again_button"
            device.dismiss(window)
            self.assertEqual(shell.call_count, 2)

    def test_清理失败时保留进度并隔离后续应用(self):
        from contextlib import nullcontext
        from unittest.mock import Mock
        with patch.dict(os.environ, LAB_DATA=str(self.root), LAB_BUNDLE=str(self.root)):
            import device
        names = []

        def create(log, home, avd, api, variant):
            names.append(avd)
            return nullcontext(Mock(**{"poll.return_value": None}))

        def case(row, variant):
            return row["pkg"], {"installed": True, "step": "通过"}

        rows = [dict(pkg=k, protected=True) for k in ["a", "b"]]
        with patch.object(device, "DATA", self.root), patch.object(device, "emulator", create), \
                patch.object(device, "check_device"), patch.object(device, "test_case", case), \
                patch.object(device, "adb", side_effect=lambda *args: names[-1]), \
                patch.object(device, "clean", side_effect=[RuntimeError(), None, None, None, None, None]):
            cases = device.smoke(rows, 35)
            self.assertEqual(next(cases)[0], "a")
            self.assertEqual([case[0] for case in cases], ["b", "a", "b", "a", "b"])
            self.assertEqual(len(set(names)), 4)

    def test_冷启动对照拒绝内容变化和相同压缩策略(self):
        from performance import verify_pair
        import zipfile

        def apk(name, compression, asset=b"same"):
            path = self.root / name
            with zipfile.ZipFile(path, "w") as z:
                z.writestr("classes.dex", b"demo", compress_type=compression)
                z.writestr("assets/item", asset)
            return path

        direct = apk("a.apk", zipfile.ZIP_STORED)
        verify_pair(direct, apk("b.apk", zipfile.ZIP_DEFLATED))
        with self.assertRaises(ValueError):
            verify_pair(direct, direct)
        with self.assertRaises(ValueError):
            verify_pair(direct, apk("c.apk", zipfile.ZIP_DEFLATED, b"other"))

    def test_仅定向回归可指定图形后端且重试切换实现(self):
        with patch.dict(os.environ, LAB_DATA=str(self.root), LAB_BUNDLE=str(self.root), SHARD="35-source", LAB_RENDERER="lavapipe"):
            import device
            self.assertEqual(device.graphics_backend(35), "lavapipe")
            self.assertEqual(device.graphics_backend(35, True), "swangle")
            self.assertEqual(device.graphics_backend(28), "software")
            os.environ["LAB_RENDERER"] = "invalid"
            with self.assertRaises(ValueError):
                device.graphics_backend(35)
            os.environ["SHARD"] = "35-0"
            self.assertEqual(device.graphics_backend(35), "swiftshader")
            self.assertEqual(device.graphics_backend(35, True), "lavapipe")

    def test_用例中模拟器退出只重试当前样本并保留缺测(self):
        from contextlib import nullcontext
        from unittest.mock import Mock
        with patch.dict(os.environ, LAB_DATA=str(self.root), LAB_BUNDLE=str(self.root)):
            import device
        modes = []
        names = []

        def create(log, home, avd, api, variant, *, fallback=False):
            names.append(avd)
            modes.append(fallback)
            proc = Mock(returncode=1)
            proc.poll.side_effect = [None, 1] if len(names) <= 2 else [None] * 4
            return nullcontext(proc)

        rows = [dict(pkg=k, protected=True) for k in ["a", "b"]]
        with patch.object(device, "DATA", self.root), patch.object(device, "emulator", create), \
                patch.object(device, "check_device"), patch.object(device, "adb", side_effect=lambda *args: names[-1]), \
                patch.object(device, "test_case", side_effect=lambda row, v: (row["pkg"], {"step": lab.PASS})):
            result = list(device.smoke(rows, 35))
        self.assertEqual(modes, [False, True, False, False, False])
        self.assertEqual([c[0] for c in result], ["a", "b"] * 3)
        self.assertEqual(result[0][2], {"step": lab.MISSING, "reason": "模拟器退出"})
        self.assertTrue(all(c[2]["step"] == lab.PASS for c in result[1:]))
        self.record["performance"] = {"original_graphics_retry": 1, "baseline_cold_ms": 11, "protected_cold_ms": 22}
        self.write("35-0")
        summary = self.report()["performance_summary"]["35"]
        self.assertEqual(summary["graphics_excluded"], 1)
        self.assertEqual(summary["cold_ms"]["pairs"], 0)
        self.record.update(original=lab.MISSING, reasons={"original": "模拟器退出"})
        self.write("35-0")
        report = self.report()
        self.assertFalse(report["infrastructure_ok"])
        self.assertFalse(report["all_passed"])
        self.assertEqual(report["results"][0]["diagnostics"]["35"]["original"], "模拟器退出")

    def test_离线失败不能继续(self):
        with patch.dict(os.environ, LAB_DATA=str(self.root), LAB_BUNDLE=str(self.root)):
            import device
        with patch.object(device, "shell", return_value="1"), patch("time.sleep"):
            with self.assertRaises(RuntimeError):
                device.offline(28)

    def test_新系统离线必须核对飞行模式及实际网络(self):
        with patch.dict(os.environ, LAB_DATA=str(self.root), LAB_BUNDLE=str(self.root)):
            import device
        state = {
            ("svc", "wifi", "disable"): "",
            ("cmd", "connectivity", "airplane-mode", "enable"): "",
            ("settings", "get", "global", "wifi_on"): "0",
            ("cmd", "connectivity", "airplane-mode"): "enabled",
            ("dumpsys", "connectivity"): "  Active default network: none\n",
        }
        with patch.object(device, "shell", side_effect=lambda *args: state[args]), patch("time.sleep"):
            device.offline(35)
            device.offline(36)
            for command, value in [
                (("dumpsys", "connectivity"), "Active default network: 101"),
                (("dumpsys", "connectivity"), ""),
                (("cmd", "connectivity", "airplane-mode"), "disabled"),
                (("settings", "get", "global", "wifi_on"), "1"),
            ]:
                with patch.dict(state, {command: value}), self.assertRaises(RuntimeError):
                    device.offline(35)

    def test_列表等待空闲只重读界面并保留最终失败(self):
        with patch.dict(os.environ, LAB_DATA=str(self.root), LAB_BUNDLE=str(self.root)):
            import device
        busy = "ERROR: could not get idle state."
        tree = '<?xml version="1.0"?><hierarchy><node package="example.apk" /></hierarchy>'
        with patch.object(device, "adb", side_effect=[busy, tree]) as adb, patch("time.sleep"):
            self.assertEqual(device.tree("example.apk"), [{"package": "example.apk"}])
            self.assertEqual(adb.call_count, 2)
        for raw, count in ((busy, 3), ("unexpected error", 1)):
            with patch.object(device, "adb", return_value=raw) as adb, patch("time.sleep"):
                with self.assertRaisesRegex(device.Observation, "界面树不可读"):
                    device.window_nodes()
                self.assertEqual(adb.call_count, count)

    def test_回前台等待有效窗口且进程必须保持(self):
        with patch.dict(os.environ, LAB_DATA=str(self.root), LAB_BUNDLE=str(self.root)):
            import page_size as pages
        for new_pid in ("123", "456"):
            with patch.object(pages.device, "shell", side_effect=["123", "", new_pid, "pid=123 reason=3"]), \
                    patch.object(pages.device, "focus", side_effect=["", "Window{a u0 launcher/.Home}"]), \
                    patch.object(pages.device, "launch_activity"), patch.object(pages.device, "foreground"), \
                    patch("time.sleep"):
                if new_pid == "123":
                    pages.resume()
                else:
                    with self.assertRaisesRegex(RuntimeError, "系统退出原因 3"):
                        pages.resume()

    def test_短命服务必须由本轮独立进程完成(self):
        with patch.dict(os.environ, LAB_DATA=str(self.root), LAB_BUNDLE=str(self.root)):
            import page_size as pages

        def line(pid, tag):
            return f"12-17 00:00:00.000  {pid}  {pid} I MocikaSmoke: MOCIKA_SMOKE_{tag}_OK\n"

        old = line(11, "ACTIVITY") + line(22, "REMOTE_SERVICE")
        logs = old + line(33, "APPLICATION") + line(33, "ACTIVITY") + line(33, "REMOTE_SERVICE")
        main, remote = pages.markers(logs, "33")
        self.assertIn("APPLICATION", main)
        self.assertFalse(remote)
        logs += line(44, "REMOTE_SERVICE")
        self.assertEqual(pages.markers(logs, "33")[1], {"REMOTE_SERVICE"})
        self.assertFalse(pages.markers(logs + line(33, "ACTIVITY"), "33")[1])

    def test_专项拒绝错误页大小和丢失的升级数据(self):
        with patch.dict(os.environ, LAB_DATA=str(self.root), LAB_BUNDLE=str(self.root)):
            import page_size as pages
        pages.verify_device(dict(page="16384", abi="x86_64"))
        for page in ("4096", "unknown"):
            with self.assertRaises(RuntimeError):
                pages.verify_device(dict(page=page, abi="x86_64"))
        main = pages.MARKERS | {"PAGE_16384_1_2"}
        remote = {"REMOTE_SERVICE"}
        pages.verify_markers(main, remote, 1, 2)
        for observed in (main - {"NATIVE"}, main - {"SECONDARY"}, main | {"PAGE_4096_1_2"},
                         pages.MARKERS | {"PAGE_16384_0_2"}, pages.MARKERS | {"PAGE_4096_1_2"}):
            with self.assertRaises(RuntimeError):
                pages.verify_markers(observed, remote, 1, 2)
        with self.assertRaises(RuntimeError):
            pages.verify_markers(main, set(), 1, 2)

    def test_专项拒绝压缩原生库或仅有一种对齐(self):
        with patch.dict(os.environ, LAB_DATA=str(self.root), LAB_BUNDLE=str(self.root)):
            import page_size as pages
        libs = [dict(name=f"lib/{abi}/{name}.so", abi=abi, elf_16k=True, zip_16k=True, abi_mismatch=False)
                for abi in ("arm64-v8a", "x86_64") for name in ("libmocikasmoke", "libruntime")]
        pages.verify_libraries(libs, True)
        for changed in (dict(zip_16k=None), dict(zip_16k=False), dict(elf_16k=False), dict(abi_mismatch=True)):
            with self.assertRaises(ValueError):
                pages.verify_libraries([*libs[:-1], {**libs[-1], **changed}], True)
        with self.assertRaises(ValueError):
            pages.verify_libraries(libs[:-1], True)

    def test_专项拒绝已有包且只清理本轮安装(self):
        with patch.dict(os.environ, LAB_DATA=str(self.root), LAB_BUNDLE=str(self.root)):
            import page_size as pages
        report = dict(cleaned=[], checks=[])
        with patch.object(pages.device, "shell", return_value="package:" + pages.PACKAGE), \
                patch.object(pages.device, "adb") as adb, self.assertRaises(RuntimeError):
            pages.exercise("原包", ["a.apk"], report)
        adb.assert_not_called()
        with patch.object(pages.device, "shell", return_value=""), \
                patch.object(pages.device, "adb", return_value="Success") as adb, \
                patch.object(pages, "launch", side_effect=ValueError), self.assertRaises(ValueError):
            pages.exercise("原包", ["a.apk"], report)
        self.assertEqual(adb.call_args_list[0].args[:2], ("install", "-R"))
        adb.assert_called_with("uninstall", pages.PACKAGE)
        self.assertEqual(report["cleaned"], ["原包"])

    def test_崩溃只归属同一包(self):
        with patch.dict(os.environ, LAB_DATA=str(self.root), LAB_BUNDLE=str(self.root)):
            import device
        log = ("FATAL EXCEPTION: main\nProcess: test.other, PID: 1\n"
               "androidx.startup.InitializationProvider ClassCastException\n"
               "FATAL EXCEPTION: main\nProcess: test.app, PID: 2\n")
        with patch.object(device, "adb", return_value=log):
            self.assertEqual(device.crash_reason("test.app"), "Java 崩溃")
            self.assertEqual(device.crash_reason("test.other"), "AndroidX 初始化类型错误")
            self.assertIsNone(device.crash_reason("test"))

    def test_指定复测只接受清单内的不同包名并检查全部选项(self):
        apps = lab.samples(1000)
        self.assertEqual([a["package"] for a in lab.source_samples("")], list(lab.COMPAT))
        selection = "com.kin.athena, " + self.pkg
        for bad in (" ", ",", self.pkg + ",", selection + "," + self.pkg, "unknown.invalid",
                    self.pkg + "; exit", ",".join(a["package"] for a in apps[:17])):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                lab.source_samples(bad)
        summary = self.root / "chosen.md"
        with patch.dict(os.environ, GITHUB_STEP_SUMMARY=str(summary), GITHUB_SHA="b" * 40,
                        LAB_DATA=str(self.root), LAB_BUNDLE=str(self.root), LAB_PACKAGES=selection), \
                patch.object(lab, "run_shard", return_value={self.pkg: self.record}) as run:
            with self.assertRaises(SystemExit):
                lab.source_compat()
            self.assertEqual([a["package"] for a in run.call_args.args[2]], ["com.kin.athena", self.pkg])
            self.assertIn("指定包名复测 2 款", summary.read_text())
            self.assertIn(lab.MISSING, summary.read_text())

    def test_指定包名复测与源码全量执行同一列表检查(self):
        with patch.dict(os.environ, LAB_DATA=str(self.root), LAB_BUNDLE=str(self.root)):
            import device
        pkg = "dev.tn3w.shelf"
        nodes = [{"class": "android.widget.ListView", "enabled": "true", "scrollable": "true"}]
        for tag, shard, selection, expected in [
            ("source-" + "b" * 40, "35-1", "", True),
            ("", "35-source", pkg, True),
            ("", "35-source", "", False),
            ("v1.12.2", "35-1", pkg, False),
        ]:
            with self.subTest(tag=tag, shard=shard, selection=selection), \
                    patch.dict(os.environ, TAG=tag, SHARD=shard, LAB_PACKAGES=selection), \
                    patch.object(device, "check_list") as check:
                result = {}
                device.explore(pkg, nodes, result)
                if expected:
                    check.assert_called_once_with(pkg, nodes, result)
                else:
                    check.assert_not_called()

    def test_启动失败仅记录固定分类(self):
        with patch.dict(os.environ, LAB_DATA=str(self.root), LAB_BUNDLE=str(self.root)):
            import device
        with patch.object(device, "PORT", 5560), patch.object(device.subprocess, "run") as run:
            proc = run.return_value
            proc.returncode, proc.stdout, proc.stderr = 0, "Status: ok\nTotalTime: 200", ""
            self.assertEqual(device.launch_activity("app.demo/.Main"), proc.stdout)
            self.assertIn("emulator-5560", run.call_args.args[0])
            for code, stdout, stderr, reason in [
                (0, "Status: timeout", "", "启动等待超时"), (1, "", "Error type 3", "启动入口不存在"),
                (1, "", "Permission Denial", "启动权限被拒绝"), (0, "Status: okay", "", "启动命令未成功"),
                (1, "Status: ok", "", "启动命令未成功"),
            ]:
                proc.returncode, proc.stdout, proc.stderr = code, stdout, stderr + "\n/private/path"
                with self.assertRaises(device.Observation) as caught:
                    device.launch_activity("app.demo/.Main")
                self.assertEqual(str(caught.exception), reason)
                self.assertIn(reason, lab.REASONS)

    def test_源码回归拒绝缺项且不允许本地执行(self):
        with patch.dict(os.environ, GITHUB_ACTIONS="false"):
            with self.assertRaisesRegex(RuntimeError, "GitHub"):
                lab.source_compat()
        rows = {pkg: dict.fromkeys(("build", *lab.VARIANTS), lab.PASS) for pkg in lab.COMPAT}
        summary = self.root / "summary.md"
        with patch.dict(os.environ, GITHUB_STEP_SUMMARY=str(summary), GITHUB_SHA="a" * 40, LAB_DATA=str(self.root), LAB_BUNDLE=str(self.root)), \
                patch.object(lab, "run_shard", return_value=rows):
            rows[lab.COMPAT[0]]["performance"] = dict(protected_graphics_retry=1)
            lab.source_compat()
            self.assertIn("图形环境重试", summary.read_text())
            del rows[lab.COMPAT[-1]]["protected"]
            with self.assertRaises(SystemExit):
                lab.source_compat()
            self.assertIn(lab.MISSING, summary.read_text())

    def test_构建工具与模型索引诊断不输出路径(self):
        with patch.dict(os.environ, LAB_DATA=str(self.root), LAB_BUNDLE=str(self.root)):
            import build
        for message, label in [("缺少界面保护工具，请安装完整发布包", "构建工具缺失"),
                               ("生成 Sugar ORM 模型索引失败：/private/path", "数据库模型索引")]:
            self.assertEqual(build.build_reason(message), label)
            self.assertIn(label, lab.REASONS)

    def test_崩溃分类只返回公开的诊断(self):
        with patch.dict(os.environ, LAB_DATA=str(self.root), LAB_BUNDLE=str(self.root)):
            import device
        for marker, reason in [("GeneratedComponent", "依赖注入初始化失败"),
                               ("SQLiteException: no such table: private", "数据库表缺失"),
                               ("NoClassDefFoundError", "类加载失败"),
                               ("UnsatisfiedLinkError", "原生库加载失败")]:
            log = "FATAL EXCEPTION: main\nProcess: test.app, PID: 2\n" + marker
            with patch.object(device, "adb", return_value=log):
                self.assertEqual(device.crash_reason("test.app"), reason)
                self.assertIn(reason, lab.REASONS)

    def test_已知对照失败必须同阶段同原因且构建成功(self):
        for pkg, (stage, reason) in lab.CONTROL_FAILURES.items():
            row = dict.fromkeys(lab.VARIANTS, stage)
            row.update(build=lab.PASS, reasons=dict.fromkeys(lab.VARIANTS, reason))
            self.assertEqual(lab.source_verdict(pkg, row), "与原包一致（运行失败）")
            self.assertEqual(lab.source_verdict(self.pkg, row), "失败")
            for changed in [dict(build="加固"), dict(protected="二次冷启"),
                            dict(reasons={}), dict(reasons=dict(row["reasons"], baseline="类加载失败"))]:
                self.assertEqual(lab.source_verdict(pkg, {**row, **changed}), "失败")
            self.record = row
            for shard in lab.shards(self.apps):
                self.write(shard)
            self.assertFalse(self.report()["all_passed"])

    def test_二次冷启等待主进程子进程和窗口退出(self):
        with patch.dict(os.environ, LAB_DATA=str(self.root), LAB_BUNDLE=str(self.root)):
            import device
        home = "Window{123 u0 launcher/.Home}"
        ps = "NAME\ninit\n"
        with patch.object(device, "shell", side_effect=["", "", ps + "test.app", ps + "test.app:worker", ps, ps]), \
                patch.object(device, "focus", side_effect=[home, home, "Window{123 u0 test.app/.Main}", home]), \
                patch("time.sleep"):
            device.stop_for_cold_start("test.app")
        for state in ("", ps + "test.app"):
            with patch.object(device, "shell", return_value=state), patch.object(device, "focus", return_value=home), \
                    patch("time.sleep"), self.assertRaises(device.Observation):
                device.stop_for_cold_start("test.app")
