import pathlib
import re
import unittest
import subprocess
import sys
import tempfile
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

    def test_windows_zip_validation(self) -> None:
        script = (ROOT / "scripts/build-android-api19-resources.sh").read_text(encoding="utf-8")
        validation = script[script.rindex('if [[ "${OS:-}" == "Windows_NT" ]]'):]
        with tempfile.TemporaryDirectory() as tmp:
            path = pathlib.Path(tmp) / "api19 test.zip"
            with zipfile.ZipFile(path, "w") as archive:
                for name in ("stub-classes.dex", "lib/armeabi-v7a/libmocikashield.so", "metadata.json"):
                    archive.writestr(name, b"test-payload")

            def verify():
                return subprocess.run(
                    ["bash", "-euc", 'OS=Windows_NT; PYTHON=$1; WINDOWS_RESOURCES=$2; LEGACY_RESOURCES=$2\n' + validation,
                     "verify", sys.executable, str(path)], capture_output=True,
                ).returncode

            self.assertEqual(verify(), 0)
            valid = path.read_bytes()
            path.write_bytes(valid.replace(b"test-payload", b"bad!-payload", 1))
            self.assertNotEqual(verify(), 0)
            path.write_bytes(valid)
            with zipfile.ZipFile(path, "a") as archive:
                archive.writestr("lib/x86/extra.so", b"extra")
            self.assertNotEqual(verify(), 0)

    def test_build_script_only_validates_dependencies(self) -> None:
        content = (ROOT / "scripts/build-android-api19-resources.sh").read_text(
            encoding="utf-8"
        )
        standard_content = (ROOT / "scripts/build-stub.sh").read_text(encoding="utf-8")
        commands = [line.strip() for line in content.splitlines()]
        self.assertNotIn('sdkmanager "ndk;25.2.9519653"', commands)
        self.assertFalse(any(line.startswith("rustup toolchain install") for line in commands))
        self.assertIn('if [[ "${OS:-}" == "Windows_NT" ]]', content)
        self.assertIn("Compress-Archive -Path $files", content)
        self.assertIn('$ErrorActionPreference = "Stop"', content)
        self.assertIn('zip -qr "$LEGACY_RESOURCES"', content)
        self.assertIn("-x '*.DS_Store' '__MACOSX/*'", standard_content)
        self.assertIn("find \"$WORK_DIR\" -type f -name '.DS_Store' -delete", content)
        self.assertIn('rm -rf "$WORK_DIR/__MACOSX"', content)
        self.assertNotIn("jar --create", content)
        self.assertIn('unzip -tq "$LEGACY_RESOURCES"', content)
        self.assertIn('"min_android_api": 19', content)
        self.assertIn('"xop_pvm2": false', content)
        self.assertIn('s/"xop_pvm2": true/"xop_pvm2": false/', content)
        self.assertIn('"native_so_text": false', content)
        self.assertIn('"native_so_functions": false', content)
        self.assertIn(
            's/"native_so_text": true/"native_so_text": false/', content
        )
        self.assertIn(
            's/"native_so_functions": true/"native_so_functions": false/', content
        )
        self.assertIn('"supported_architectures": [\\n    "armeabi-v7a"\\n  ]', content)
        self.assertIn("元数据只能声明 armeabi-v7a", content)
        self.assertIn("未安装 Android 4.4 兼容构建所需的 NDK", content)


if __name__ == "__main__":
    unittest.main()
