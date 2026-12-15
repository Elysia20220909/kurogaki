"""Unit tests for scripts/ci/check-paths-changed.py."""
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts" / "ci" / "check-paths-changed.py"
SPEC = spec_from_file_location("check_paths_changed", SCRIPT)
MOD = module_from_spec(SPEC)
assert SPEC.loader is not None
SPEC.loader.exec_module(MOD)


class CheckPathsChangedTests(unittest.TestCase):
    def test_ci_go_include_and_negation_rules(self):
        text = (ROOT / ".github" / "workflows" / "ci-go.yml").read_text(encoding="utf-8")
        patterns = MOD.parse_workflow_paths(text, "push")
        self.assertTrue(MOD.matches_any(["internal/core/server/game.go"], patterns))
        self.assertFalse(MOD.matches_any(["README.md", "docs/guides/release.md"], patterns))
        self.assertFalse(MOD.matches_any(["web/src/app/(main)/game/page.tsx"], patterns))
        # Explicit re-include overrides `!web/**`.
        self.assertTrue(MOD.matches_any(["web/src/app/(main)/system/skills/page.tsx"], patterns))
        self.assertTrue(MOD.matches_any([".github/workflows/ci-go.yml"], patterns))
        self.assertFalse(MOD.matches_any([".github/workflows/ci-web.yml"], patterns))

    def test_detections_paths_parsing(self):
        text = (ROOT / ".github" / "workflows" / "detections.yml").read_text(encoding="utf-8")
        patterns = MOD.parse_workflow_paths(text, "push")
        self.assertTrue(MOD.matches_any(["detections/sigma/foo.yml"], patterns))
        self.assertTrue(MOD.matches_any(["cmd/liminwall/main.go"], patterns))
        self.assertFalse(MOD.matches_any(["internal/defense/game/engine.go"], patterns))


if __name__ == "__main__":
    unittest.main()
