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
            for command, value in [
                (("dumpsys", "connectivity"), "Active default network: 101"),
                (("dumpsys", "connectivity"), ""),
                (("cmd", "connectivity", "airplane-mode"), "disabled"),
                (("settings", "get", "global", "wifi_on"), "1"),
            ]:
                with patch.dict(state, {command: value}), self.assertRaises(RuntimeError):
                    device.offline(35)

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
