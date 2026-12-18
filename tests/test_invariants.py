"""Machine gate for docs/invariants.md (HV register).

Asserts: exact ID set, every Enforced-by anchor file exists under
harnessd/, key anchor substrings are present in the named files, and
the Chromium-absence scan over harnessd/*.py (HV-INV-11).
"""
import re
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

ROOT = Path(__file__).resolve().parent.parent
REGISTER = ROOT / "docs" / "invariants.md"
HARNESSD = ROOT / "harnessd"

EXPECTED_INV = {f"HV-INV-{i:02d}" for i in range(1, 13)}
EXPECTED_REQ = {f"HV-REQ-{i:02d}" for i in range(1, 9)}


def _rows():
    rows = {}
    for line in REGISTER.read_text(encoding="utf-8").splitlines():
        m = re.match(r"\|\s*(HV-(?:INV|REQ)-\d+)\s*\|([^|]*)\|([^|]*)\|([^|]*)\|([^|]*)\|", line)
        if m:
            rows[m.group(1)] = {
                "statement": m.group(2).strip(),
                "enforced_by": m.group(3).strip(),
                "anchor": m.group(4).strip(),
                "status": m.group(5).strip(),
            }
    return rows


class TestInvariantRegister(unittest.TestCase):
    def test_exact_id_set(self):
        rows = _rows()
        inv = {k for k in rows if "-INV-" in k}
        req = {k for k in rows if "-REQ-" in k}
        self.assertEqual(inv, EXPECTED_INV)
        self.assertEqual(req, EXPECTED_REQ)

    def test_anchor_files_exist(self):
        for rid, row in _rows().items():
            for fname in re.findall(r"([\w/]+\.py)", row["enforced_by"]):
                if fname.startswith("tests/"):
                    target = ROOT / fname
                else:
                    target = HARNESSD / Path(fname).name
                self.assertTrue(target.is_file(),
                                f"{rid} anchor file missing: {fname} (looked in {target})")

    def test_key_anchor_substrings(self):
        def src(name):
            return (HARNESSD / name).read_text(encoding="utf-8")

        self.assertIn('ledger.append("tool.call"', src("kernel.py"))   # INV-02
        self.assertIn("LOOP_DETECTED", src("kernel.py"))                # INV-05
        self.assertIn("def _validate", src("prompt.py"))                # INV-09
        self.assertIn("def clean_final_text", src("prompt.py"))         # INV-12
        self.assertIn("class Cas", src("cas.py"))                       # INV-10
        self.assertIn("GatewayError", src("pilots.py"))                 # REQ-02

    def test_no_chromium_in_harnessd(self):
        hits = []
        for p in sorted(HARNESSD.glob("*.py")):
            for i, line in enumerate(p.read_text(encoding="utf-8").splitlines(), 1):
                if re.search(r"chromium", line, re.IGNORECASE):
                    hits.append(f"{p.name}:{i}")
        self.assertEqual(hits, [], f"Chromium references in harnessd/: {hits}")


if __name__ == "__main__":
    unittest.main()
