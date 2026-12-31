import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class Launcher(unittest.TestCase):
    def invoke(self, *args, root=ROOT):
        return subprocess.run([str(root / 'pylon.sh'), *args], cwd='/',
                              capture_output=True, text=True, timeout=10)

    def test_version(self):
        p = self.invoke('--version')
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(p.stdout, 'PYLON ' + (ROOT / 'VERSION').read_text())

    def test_help(self):
        self.assertIn('doctor', self.invoke('help').stdout)
        self.assertIn('status', self.invoke().stdout)

    def test_extra_arguments(self):
        for cmd in ('doctor', 'status', '--version'):
            self.assertEqual(self.invoke(cmd, 'extra').returncode, 2)

    def test_status(self):
        with tempfile.TemporaryDirectory() as d:
            fake = Path(d) / 'systemctl'
            fake.write_text("""#!/bin/sh
case "$*" in
  *Version*) exit 0 ;;
  *suricata.service*) echo "$TEST_STATE" ;;
  *) echo active ;;
esac
""")
            fake.chmod(0o700)
            env = dict(os.environ, PATH=d + ':' + os.environ['PATH'])
            for state, code in [('active', 0), ('inactive', 1), ('', 1)]:
                env['TEST_STATE'] = state
                result = subprocess.run([str(ROOT / 'pylon.sh'), 'status'],
                                        env=env, capture_output=True, text=True, timeout=5)
                self.assertEqual(result.returncode, code, result.stderr)
                self.assertIn(state or 'unavailable', result.stdout)
            fake.write_text('#!/bin/sh\nexit 1\n')
            self.assertEqual(subprocess.run([str(ROOT / 'pylon.sh'), 'status'],
                                           env=env, capture_output=True).returncode, 2)

    def test_version_errors(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            shutil.copy(ROOT / 'pylon.sh', root)
            self.assertEqual(self.invoke('version', root=root).returncode, 2)
            (root / 'VERSION').write_text('1.2.3\\nextra\\n')
            self.assertEqual(self.invoke('version', root=root).returncode, 2)


if __name__ == '__main__':
    unittest.main(verbosity=2)
