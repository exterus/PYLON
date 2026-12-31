import contextlib
import io
from pathlib import Path
import runpy
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
plan = runpy.run_path(str(ROOT / "scripts/install_plan.py"))


class Planner(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        (self.root / "etc").mkdir()
        (self.root / "etc/os-release").write_text("ID=kali\n")

    def probe(self, preview=True, lookup=lambda name: True):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = plan["check"](ROOT, self.root, preview, lookup)
        return code, out.getvalue()

    def test_clean(self):
        before = list(self.root.rglob("*"))
        code, output = self.probe()
        self.assertEqual(code, 0)
        self.assertEqual(output.count("COPY "), 4)
        self.assertNotIn("COPY ", self.probe(False)[1])
        self.assertEqual(before, list(self.root.rglob("*")))

    def test_existing_runtime(self):
        (self.root / "opt/pylon").mkdir(parents=True)
        self.assertEqual(self.probe()[0], 1)

    def test_existing_wrapper(self):
        target = self.root / "usr/local/bin/pylon"
        target.parent.mkdir(parents=True)
        target.write_text("preserve")
        code, report = self.probe()
        self.assertEqual(code, 2)
        self.assertNotIn("COPY ", report)
        self.assertEqual(target.read_text(), "preserve")

    def test_link_parent(self):
        (self.root / "opt").symlink_to("missing")
        self.assertEqual(self.probe()[0], 2)

    def test_dependency(self):
        self.assertEqual(self.probe(lookup=lambda name: name != "iw")[0], 1)

    def test_no_apply(self):
        p = subprocess.run([str(ROOT / "install.sh"), "--install"], cwd="/",
                           capture_output=True, timeout=5)
        self.assertEqual(p.returncode, 2)


if __name__ == "__main__":
    unittest.main(verbosity=2)
