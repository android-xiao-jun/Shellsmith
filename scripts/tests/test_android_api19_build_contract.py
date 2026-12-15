import json
import os
import pathlib
import re
import subprocess
import sys
import tempfile
import unittest
import zipfile


ROOT = pathlib.Path(__file__).resolve().parents[2]


class AndroidApi19BuildContractTests(unittest.TestCase):
    def test_android_setup_explicitly_selects_available_packages(self) -> None:
        for workflow in (ROOT / ".github/workflows").glob("*.yml"):
            content = workflow.read_text(encoding="utf-8")
            steps = re.split(r"(?m)^      - ", content)
            for step in steps:
                if "uses: android-actions/setup-android@" not in step:
                    continue
                with self.subTest(workflow=workflow.name, step=step.splitlines()[0]):
                    self.assertRegex(
                        step,
                        r"(?m)^        with:\n          packages: platform-tools$",
                        "必须显式指定可用包，避免默认安装已不可用的 tools",
                    )

    def test_ci_and_release_install_both_ndk_versions(self) -> None:
        for relative_path in (".github/workflows/ci.yml", ".github/workflows/release.yml"):
            content = (ROOT / relative_path).read_text(encoding="utf-8")
            self.assertIn("ANDROID_NDK_VERSION: 29.0.14206865", content)
            self.assertIn("ANDROID_NDK_API19_VERSION: 25.2.9519653", content)
            self.assertIn('"ndk;${ANDROID_NDK_API19_VERSION}"', content)

        release = (ROOT / ".github/workflows/release.yml").read_text(encoding="utf-8")
        self.assertIn('"ndk;$env:ANDROID_NDK_API19_VERSION"', release)

        ci = (ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
        self.assertIn("windows-api19-resources:", ci)
        self.assertIn('& bash "scripts/build-android-api19-resources.sh"', ci)
        self.assertIn("name: 变更范围检查", ci)
        self.assertIn("docs/*|*.md|LICENSE|LICENSE.*", ci)
        self.assertIn("run_checks: ${{ steps.scope.outputs.run_checks }}", ci)
        self.assertIn("if: needs.changes.outputs.run_checks == 'true'", ci)
        self.assertIn("name: 基础快速检查", ci)
        self.assertIn("name: 完整代码质量检查", ci)
        quality = ci.split("\n  full-quality:\n", 1)[1].split("\n  dependency-audit:\n", 1)[0]
        self.assertNotRegex(quality, r"(?m)^    if:", "完整质量检查必须覆盖 PR，不能等合并后才检查")
        self.assertGreaterEqual(
            ci.count("github.event_name == 'workflow_dispatch'"), 4
        )
        self.assertIn("name: CI 通过", ci)
        self.assertIn("\n      - next\n", ci)
        self.assertNotIn("run_android_stub", ci)
        self.assertNotIn("run_linux_gui", ci)
        self.assertNotIn("run_windows_api19", ci)

    def test_build_script_only_validates_dependencies(self) -> None:
        content = (ROOT / "scripts/build-android-api19-resources.sh").read_text(
            encoding="utf-8"
        )
        standard_content = (ROOT / "scripts/build-stub.sh").read_text(encoding="utf-8")
        commands = [line.strip() for line in content.splitlines()]
        self.assertNotIn('sdkmanager "ndk;25.2.9519653"', commands)
        self.assertFalse(any(line.startswith("rustup toolchain install") for line in commands))
        self.assertIn("-x '*.DS_Store' '__MACOSX/*'", standard_content)
        self.assertIn("package_api19.py", content)
        self.assertIn("未安装 Android 4.4 兼容构建所需的 NDK", content)

    def test_package_without_external_tools(self):
        with tempfile.TemporaryDirectory() as directory:
            base = pathlib.Path(directory)
            source = base / "标准 资源.zip"
            native = base / "native.so"
            native.write_bytes(b"legacy")
            target = base / "兼容 资源.zip"
            meta = {"min_android_api": 21, "supported_architectures": ["armeabi-v7a", "x86"],
                    "xop_pvm2": True, "xop_pvm2_format": 9, "native_so_format": 4}
            lib = "lib/armeabi-v7a/libmocikashield.so"
            entries = {"metadata.json": json.dumps(meta).encode(), "stub-classes.dex": b"classes",
                       lib: b"standard", lib.replace("armeabi-v7a", "x86"): b"x86"}

            def package(files, corrupt=False):
                with zipfile.ZipFile(source, "w") as archive:
                    for name, data in files.items():
                        archive.writestr(name, data)
                if corrupt:
                    source.write_bytes(source.read_bytes().replace(b"classesPK", b"broken!PK"))
                original = source.read_bytes()
                result = subprocess.run([sys.executable, ROOT / "scripts/package_api19.py",
                                         source, native, target], capture_output=True,
                                        env={**os.environ, "PATH": ""})
                self.assertEqual(original, source.read_bytes())
                return result

            result = package(entries)
            self.assertEqual(result.returncode, 0, result.stderr)
            with zipfile.ZipFile(target) as archive:
                self.assertEqual(set(archive.namelist()), {"metadata.json", "stub-classes.dex", lib})
                self.assertEqual(archive.read(lib), b"legacy")
                data = json.loads(archive.read("metadata.json"))
                self.assertEqual(data["min_android_api"], 19)
                self.assertEqual(data["supported_architectures"], ["armeabi-v7a"])
                for key in ("xop_pvm2", "native_so_text", "native_so_functions",
                            "offline_key_provider", "native_archive_refs"):
                    self.assertIs(data[key], False)
                self.assertNotIn("xop_pvm2_format", data)
                self.assertNotIn("native_so_format", data)
            # Windows PowerShell 可生成反斜线条目和带 BOM 的元数据。
            windows = {name.replace("/", "\\"): data for name, data in entries.items()}
            windows["metadata.json"] = b"\xef\xbb\xbf" + entries["metadata.json"]
            result = package(windows)
            self.assertEqual(result.returncode, 0, result.stderr)
            with zipfile.ZipFile(target) as archive:
                self.assertEqual(archive.read(lib), b"legacy")
                self.assertEqual(archive.read("stub-classes.dex"), entries["stub-classes.dex"])
            previous = target.read_bytes()
            self.assertNotEqual(package({**windows, lib: b"duplicate"}).returncode, 0)
            self.assertNotEqual(package({**entries, lib: b""}).returncode, 0)
            for extra in ("../bad", "C:/bad", "/bad", "lib/other/libmocikashield.so",
                          "STUB-CLASSES.DEX"):
                self.assertNotEqual(package({**entries, extra: b"x"}).returncode, 0)
            self.assertNotEqual(package(entries, True).returncode, 0)
            self.assertNotEqual(package({**entries, "metadata.json": b"{}"}).returncode, 0)
            del entries[lib]
            self.assertNotEqual(package(entries).returncode, 0)
            self.assertEqual(previous, target.read_bytes())


if __name__ == "__main__":
    unittest.main()
