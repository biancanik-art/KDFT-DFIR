"""Dependency-free static guardrails for validation-only client CI.

These are targeted contract checks, not a general YAML parser or a substitute
for running the native platform matrix in GitHub Actions.
"""

from pathlib import Path
import re
import shlex
import unittest


ROOT = Path(__file__).resolve().parents[2]
WORKFLOW = ROOT / ".github/workflows/clients-validation.yml"
PACKAGES = {
    "bitlocker-decrypt", "kdft-case", "kdft-desktop-core",
    "kdft-ai-broker", "kdft-cli", "kdft-ui",
}
PLATFORMS = {
    ("Windows x64", "windows-2022", "x86_64-pc-windows-msvc", ".exe"),
    ("Linux x64", "ubuntu-24.04", "x86_64-unknown-linux-gnu", ""),
    ("macOS Apple Silicon", "macos-15", "aarch64-apple-darwin", ""),
    ("macOS Intel", "macos-15-intel", "x86_64-apple-darwin", ""),
}


class ClientsValidationWorkflowTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.text = WORKFLOW.read_text(encoding="utf-8")
        cls.executable_text = "\n".join(
            line for line in cls.text.splitlines() if not line.lstrip().startswith("#")
        )

    def test_native_architecture_matrix_is_explicit_and_complete(self):
        platforms = re.findall(
            r"- platform: ([^\n]+)\n\s+os: ([^\n]+)\n"
            r"\s+target: ([^\n]+)\n\s+exe_suffix: \"([^\"]*)\"",
            self.text,
        )
        self.assertEqual(len(platforms), 4)
        self.assertEqual(set(platforms), PLATFORMS)
        self.assertIn('test "$host" = "$RUST_TARGET"', self.text)
        self.assertIn('rustup target add "$RUST_TARGET"', self.text)
        self.assertIn("fail-fast: false", self.text)

    def test_client_package_scope_never_compiles_desktop(self):
        match = re.search(r'CLIENT_PACKAGES: "([^\"]+)"', self.text)
        self.assertIsNotNone(match)
        args = shlex.split(match.group(1))
        self.assertTrue(all(arg == "-p" for arg in args[::2]))
        self.assertEqual(set(args[1::2]), PACKAGES)
        commands = re.findall(r"\bcargo (?:check|clippy|test|build) [^\n]+", self.text)
        self.assertEqual(len(commands), 5)
        for command in commands:
            with self.subTest(command=command):
                self.assertIn("--locked", command)
                self.assertIn('--target "$RUST_TARGET"', command)
                self.assertNotIn("--workspace", command)
                self.assertIsNone(re.search(r"-p\s+kdft-desktop(?:\s|$)", command))
                if command.startswith("cargo build"):
                    self.assertIn("--release", command)
                    self.assertIn("-p kdft-cli -p kdft-ui", command)
                    self.assertNotIn("$CLIENT_PACKAGES", command)
                else:
                    self.assertIn("$CLIENT_PACKAGES", command)

    def test_quality_tests_and_headless_client_smokes_are_required(self):
        self.assertIn("cargo fmt --all -- --check", self.text)
        self.assertIn("cargo check --locked --all-targets", self.text)
        self.assertIn("cargo clippy --locked --all-targets", self.text)
        self.assertIn("cargo test --locked --all-targets", self.text)
        self.assertNotIn("--ignored", self.executable_text)
        self.assertIn("node --test crates/kdft-ui/tests/*.test.cjs", self.text)
        for executable in ("kdft", "kdft-ui"):
            for option in ("--help", "--version"):
                self.assertIn(
                    f'"./target/$RUST_TARGET/release/{executable}$EXE_SUFFIX" {option}',
                    self.text,
                )
        for lint in ("panic", "todo", "unimplemented", "unreachable", "unwrap_used", "expect_used"):
            self.assertIn(f"-D clippy::{lint}", self.text)

    def test_native_matrix_keeps_compile_and_test_memory_bounded(self):
        for setting, value in (
            ("CARGO_BUILD_JOBS", "2"),
            ("RUST_TEST_THREADS", "2"),
            ("CARGO_INCREMENTAL", "0"),
            ("CARGO_PROFILE_DEV_DEBUG", "0"),
            ("CARGO_PROFILE_TEST_DEBUG", "0"),
        ):
            with self.subTest(setting=setting):
                self.assertIn(f'{setting}: "{value}"', self.text)
        self.assertIn("timeout-minutes: 90", self.text)
        self.assertNotRegex(self.executable_text, r"--(?:jobs|test-threads)(?:[=\s])")

    def test_workflow_is_read_only_without_release_or_tag_operations(self):
        self.assertIn("permissions:\n  contents: read", self.text)
        forbidden = (
            r"contents:\s*write", r"id-token:\s*write", r"pull_request_target:",
            r"\bgh\s+release\b", r"\bgit\s+(?:push|tag|update-ref)\b",
            r"actions/(?:upload|download)-artifact", r"\bcodesign\b",
            r"refs/tags/", r"\btags:", r"desktop-release\.json",
        )
        for pattern in forbidden:
            with self.subTest(pattern=pattern):
                self.assertIsNone(re.search(pattern, self.executable_text))
        self.assertIn('branches: ["**"]', self.text)
        self.assertIn("pull_request:", self.text)
        self.assertIn("workflow_dispatch:", self.text)
        self.assertEqual(self.text.count("persist-credentials: false"), 2)

    def test_only_existing_pinned_checkout_action_is_used(self):
        actions = re.findall(r"uses:\s*([^\s]+)", self.text)
        self.assertEqual(len(actions), 2)
        self.assertEqual(set(actions), {
            "actions/checkout@11d5960a326750d5838078e36cf38b85af677262",
        })


if __name__ == "__main__":
    unittest.main()
