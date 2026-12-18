"""Offline synthetic PR reports. No Rust, plotting packages or CI services."""
from pathlib import Path
from subprocess import run
from tempfile import TemporaryDirectory
import unittest


class BenchmarkReport(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        scripts = self.root / "bench_scripts"
        scripts.mkdir()
        # Only plot generation needs matplotlib. Exercise the real comparison scripts.
        for script in Path(__file__).resolve().parent.glob("*.py"):
            if script.name != "parse_opcodes.py":
                (scripts / script.name).symlink_to(script)
        (scripts / "parse_opcodes.py").write_text(
            "import sys\nfrom pathlib import Path\nPath(sys.argv[1]).read_bytes()\n"
        )
        self.renderer = scripts / "render_pr_comment.sh"
        self.renderer.write_bytes(Path(__file__).with_name(self.renderer.name).read_bytes())
        self.report = self.root / "bench_results/report.md"
        for side, value in (("base", 50), ("head", 60)):
            self.write_cycles(side + "_precompiles", value, "precompile")

    def write_cycles(self, name, value, marker="process_block"):
        (self.root / f"{name}.bench").write_text(
            f"=== Cycle markers:\n{marker}: net cycles: {value}, net delegations: {{}}\n"
        )

    def block(self, number, head, base=None, blobs=None, base_blobs=None):
        (self.root / f"tests/instances/eth_runner/blocks/{number}").mkdir(parents=True)
        for side, value, blob in (("base", base, base_blobs), ("head", head, blobs)):
            prefix = f"{side}_block_{number}"
            if value is not None:
                self.write_cycles(prefix, value)
                (self.root / f"{prefix}.out").write_text("Opcode ADD: used 1 times\n")
            if blob is not None:
                self.write_cycles(prefix + "_blobs", blob)

    def render(self, failure=None):
        result = run(["bash", self.renderer, self.report], cwd=self.root, capture_output=True, text=True)
        if failure:
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(failure, result.stderr)
        else:
            self.assertEqual(result.returncode, 0, result.stderr)
        return self.report.read_text()

    def test_only_real_pairs_count(self):
        self.block(1, 120, 100, 220, 200)
        self.block(2, 9000, blobs=8000)
        for directory in ("opcode_samples", "opcode_cycles"):
            (self.root / directory / "head_2").mkdir(parents=True)
        report = self.render()
        self.assertIn("Keccak DA matched 1/2", report)
        self.assertIn("Blobs DA matched 1/2", report)
        self.assertIn("100 | 120 (+20.00%)", report)
        self.assertIn("200 | 220 (+10.00%)", report)
        self.assertIn("| block_2 | keccak | 9,000 | unavailable |", report)
        self.assertIn("| block_2 | blobs | 8,000 | unavailable |", report)
        self.assertFalse(list(self.root.glob("base_block_2*")))
        self.assertFalse(list(self.root.glob("opcode_*/base_2")))

    def test_legacy_base_without_blobs(self):
        self.block(1, 80, 100, 250)
        report = self.render()
        self.assertIn("100 | 80 (-20.00%)", report)
        self.assertIn("Blobs DA matched 0/1", report)
        self.assertIn("| block_1 | blobs | 250 | unavailable |", report)
        self.assertNotIn("matched blocks (blobs DA)", report)
        self.assertIn("50 | 60 (+20.00%)", report)

    def test_disjoint_fixtures_do_not_pass(self):
        self.block(2, 100)
        self.write_cycles("base_block_1", 50)
        report = self.render("No comparable")
        self.assertIn("Keccak DA matched 0/1", report)
        self.assertNotIn("matched blocks (keccak DA)", report)
        self.assertNotIn("## Per-opcode", report)
        self.assertIn("50 | 60 (+20.00%)", report)

    def test_real_unchanged_pair_and_changed_pubdata(self):
        self.block(1, 100, 100, 220, 200)
        for side, value in (("base", 10), ("head", 20)):
            with (self.root / f"{side}_block_1.bench").open("a") as f:
                marker = "verify_and_apply_batch" if side == "base" else "state_commitment_update"
                f.write(f"{marker}: net cycles: {value}, net delegations: {{}}\npubdata_bytes: {value}\n")
            (self.root / f"{side}_block_1.out").write_text(
                f"=== EVM Opcode Stats:\nheader\nADD 1 3 3 3 3 10 {value} 10 10\n=====\n"
            )
            self.write_cycles(side + "_fri_precompile", value, "fri")
        report = self.render()
        self.assertIn("100 | 100 (+0.00%)", report)
        self.assertIn("`state_commitment_update` | 10 | 20 (+100.00%)", report)
        self.assertIn("## Per-opcode", report)
        self.assertIn("## Pubdata bytes", report)
        self.assertIn("`fri_precompile`", report)

    def test_missing_required_artifacts(self):
        self.block(1, 100, 100, 220, 200)
        self.block(2, 100, 100, 220)
        self.render("base_block_2_blobs.bench")
        self.write_cycles("base_block_2_blobs", 200)
        (self.root / "head_precompiles.bench").unlink()
        self.render("head_precompiles.bench")
        (self.root / "head_block_1.out").unlink()
        self.render("head_block_1.out")

    def test_incomplete_run(self):
        self.block(1, 120, 100, 220, 200)
        self.block(2, 140, 120)
        self.render("head_block_2_blobs.bench")
        self.write_cycles("head_block_2_blobs", 170)
        self.write_cycles("base_block_1", 0, "wrong_marker")
        self.render("Missing process_block")


if __name__ == "__main__":
    unittest.main()
