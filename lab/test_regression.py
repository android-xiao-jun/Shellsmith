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
