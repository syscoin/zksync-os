from pathlib import Path
import subprocess
import tempfile
import unittest

from guest_source import guest_source


class GuestSourceTest(unittest.TestCase):
    def test_staged_inputs_are_immutable_and_untracked_files_are_excluded(self):
        with tempfile.TemporaryDirectory() as temp:
            repo = Path(temp)
            subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
            tracked = repo / "program.rs"
            tracked.write_text("indexed", encoding="utf-8")
            subprocess.run(["git", "add", "program.rs"], cwd=repo, check=True)
            (repo / "scratch").write_text("untracked", encoding="utf-8")
            with guest_source(repo) as (tree, snapshot):
                tracked.write_text("edited", encoding="utf-8")
                subprocess.run(["git", "add", "program.rs"], cwd=repo, check=True)
                self.assertNotEqual(tree, subprocess.check_output(["git", "write-tree"], cwd=repo, text=True).strip())
                self.assertEqual((snapshot / "program.rs").read_text(), "indexed")
                self.assertFalse((snapshot / "scratch").exists())
            tracked.write_text("unstaged", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "tracked changes"):
                with guest_source(repo):
                    self.fail("unstaged input accepted")


if __name__ == "__main__":
    unittest.main()
