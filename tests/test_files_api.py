"""IDE file listing helper: confined, measured, read-only."""
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from harnessd.api import list_files  # noqa: E402


class TestListFiles(unittest.TestCase):
    def test_lists_dirs_first_with_sizes(self):
        tmp = Path(tempfile.mkdtemp())
        (tmp / "zfile.txt").write_text("abc")
        (tmp / "adir").mkdir()
        (tmp / "adir" / "inner.py").write_text("x=1\n")
        out = list_files(tmp)
        self.assertEqual(out["path"], ".")
        self.assertEqual([(e["name"], e["type"]) for e in out["entries"]],
                         [("adir", "dir"), ("zfile.txt", "file")])
        self.assertEqual(out["entries"][1]["size"], 3)
        sub = list_files(tmp, "adir")
        self.assertEqual(sub["path"], "adir")
        self.assertEqual(sub["entries"][0]["name"], "inner.py")

    def test_escape_rejected(self):
        tmp = Path(tempfile.mkdtemp())
        with self.assertRaises(ValueError):
            list_files(tmp, "../outside")

    def test_non_directory_rejected(self):
        tmp = Path(tempfile.mkdtemp())
        (tmp / "f.txt").write_text("x")
        with self.assertRaises(ValueError):
            list_files(tmp, "f.txt")
        with self.assertRaises(ValueError):
            list_files(tmp, "missing")


if __name__ == "__main__":
    unittest.main()
