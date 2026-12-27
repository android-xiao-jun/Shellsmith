import os
from pathlib import Path
import subprocess
import tempfile
import unittest


class GradleRetryTests(unittest.TestCase):
    def test_只在托管构建中有限重试临时网络错误(self):
        wrapper = Path(__file__).resolve().parents[1] / "ci-gradle.sh"
        with tempfile.TemporaryDirectory() as folder:
            sleep = Path(folder) / "sleep"
            sleep.write_text("#!/bin/sh\nexit 0\n")
            sleep.chmod(0o700)
            env = {**os.environ, "PATH": folder + os.pathsep + os.environ["PATH"]}
            for ci, error, succeed_after, count, ok in [
                ("true", "Received status code 429", 2, 2, True),
                ("true", "Received status code 503", 4, 3, False),
                ("true", "Compilation error", 2, 1, False),
                ("false", "Received status code 429", 2, 1, False),
            ]:
                with self.subTest(ci=ci, error=error):
                    result = subprocess.run(
                        ["bash", str(wrapper), "bash", "-c",
                         'echo attempt; echo "$1" >&2; echo x >> "$3"; test "$(wc -l < "$3")" -ge "$2"',
                         "gradle", error, str(succeed_after), str(Path(folder) / (ci + error))],
                        env=dict(env, GITHUB_ACTIONS=ci), capture_output=True, text=True, timeout=10,
                    )
                    self.assertEqual(result.returncode == 0, ok)
                    self.assertEqual(result.stdout.count("attempt"), count)
