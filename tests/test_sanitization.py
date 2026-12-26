"""Repository-wide sanitization guard: ensures zero private brand/provider/secret leaks."""

from __future__ import annotations

from pathlib import Path
import re
import unittest

REPO_ROOT = Path(__file__).resolve().parents[1]

# Build forbidden patterns dynamically so this test file itself does not contain raw brand strings
FORBIDDEN_PATTERNS: tuple[re.Pattern[str], ...] = tuple(
    re.compile(pat, re.IGNORECASE)
    for pat in (
        r"\bmir" + r"acles\b",
        r"beg" + r"et",
        r"eg" + r"ypt",
        r"mat" + r"host",
        r"ji" + r"no",
        r"ghp_[A-Za-z0-9]{20,}",
        r"github_pat_[A-Za-z0-9_]{20,}",
    )
)


class TestRepositorySanitization(unittest.TestCase):
    def test_no_forbidden_brand_provider_or_secret_strings(self) -> None:
        violations: list[str] = []
        for path in sorted(REPO_ROOT.rglob("*")):
            if not path.is_file():
                continue
            if any(part in {".git", "__pycache__", ".pytest_cache"} for part in path.parts):
                continue
            if path.name == "test_sanitization.py":
                continue
            try:
                text = path.read_text(encoding="utf-8")
            except UnicodeDecodeError:
                continue
            rel = path.relative_to(REPO_ROOT).as_posix()
            for pat in FORBIDDEN_PATTERNS:
                match = pat.search(text)
                if match:
                    violations.append(f"{rel}: matched {match.group(0)!r}")
        self.assertEqual(violations, [], "Sanitization violations found:\n" + "\n".join(violations))


if __name__ == "__main__":
    unittest.main()
