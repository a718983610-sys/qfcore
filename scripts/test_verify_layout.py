"""Exercise layout failures using disposable copies, including python -O."""
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]

class LayoutTests(unittest.TestCase):
    def run_fixture(self, remove=None, extra=None, optimize=False):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / 'qfcore'
            shutil.copytree(ROOT, root, ignore=shutil.ignore_patterns('.git', 'target', '__pycache__'))
            if remove:
                (root / remove).unlink()
            if extra:
                (root / extra[0]).write_bytes(extra[1])
            return subprocess.run([sys.executable, *(['-O'] if optimize else []), str(root/'scripts/verify_layout.py')], capture_output=True, text=True)
    def test_valid_in_both_modes(self):
        for optimized in [False, True]:
            self.assertEqual(self.run_fixture(optimize=optimized).returncode, 0)
    def test_missing_in_both_modes(self):
        for name in ['docs/QUALITY-GATES.md', 'apps/qfcore-sim/Cargo.toml', 'crates/qfcore-protocol/Cargo.toml', 'apps/qfcore-sim/src/main.rs', 'Cargo.lock']:
            for optimized in [False, True]:
                with self.subTest(name=name, optimized=optimized):
                    result=self.run_fixture(remove=name, optimize=optimized)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertNotIn('PASS:', result.stdout)
    def test_binary_fixture_and_invalid_text(self):
        self.assertEqual(self.run_fixture(extra=('apps/fixture.png', b'\xff\x00')).returncode, 0)
        bad=self.run_fixture(extra=('apps/fixture.rs', b'\xff\x00'))
        self.assertNotEqual(bad.returncode, 0)
        self.assertIn(str(Path('apps') / 'fixture.rs'), bad.stderr)
    def test_forbidden_reference(self):
        bad=self.run_fixture(extra=('apps/fixture.rs', b'// app.qfremote.top'))
        self.assertNotEqual(bad.returncode, 0)

if __name__ == '__main__': unittest.main()
