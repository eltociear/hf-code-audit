"""The bundled skill must match the scanner. Offline: python3 -m unittest tests.test_skill"""
import os
import re
import subprocess
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SKILL = os.path.join(ROOT, "skills", "hf-code-audit")


def read(*parts):
    with open(os.path.join(*parts), encoding="utf-8") as fh:
        return fh.read()


class SkillTest(unittest.TestCase):
    def test_documented_commands_are_preapproved(self):
        text = read(SKILL, "SKILL.md")
        allowed = re.search(r'Bash\((python3 .*) \*\)', text).group(1)
        commands = [x for x in text.splitlines() if x.startswith("python3 ")]
        self.assertTrue(commands)
        for c in commands:
            self.assertTrue(c.startswith(allowed + " "), c)

    def test_scanner_copy_is_current(self):
        self.assertEqual(read(ROOT, "hf_code_audit.py"), read(SKILL, "scripts", "hf_code_audit.py"),
                         "run: cp hf_code_audit.py skills/hf-code-audit/scripts/")

    def test_options_exist(self):
        source = read(ROOT, "hf_code_audit.py")
        for line in read(SKILL, "SKILL.md").splitlines():
            if line.startswith("python3 "):
                for flag in re.findall(r"(?<!\S)--[a-z][a-z-]+", line.split("  #")[0]):
                    self.assertRegex(source, r"[\"']%s[\"'=]" % flag, line)

    def test_scanner_starts(self):
        p = subprocess.run([sys.executable, "-I", os.path.join(SKILL, "scripts", "hf_code_audit.py"), "--version"],
                           capture_output=True, text=True)
        self.assertEqual(p.returncode, 0, p.stderr)

    def test_report_survives_a_windows_pipe(self):
        """Python on Windows writes cp1252 to a pipe. The report must still arrive, icons and all."""
        target = [os.path.join(ROOT, *"tests/fixtures/mal-pip-git".split("/"))]
        p = subprocess.run([sys.executable, os.path.join(ROOT, "hf_code_audit.py")] + target, capture_output=True,
                           env=dict(os.environ, PYTHONIOENCODING="cp1252", PYTHONUTF8="0"))
        self.assertEqual(p.returncode, 2, p.stderr.decode("utf-8", "replace"))
        self.assertTrue(p.stdout.decode("utf-8").strip())


if __name__ == "__main__":
    unittest.main()
