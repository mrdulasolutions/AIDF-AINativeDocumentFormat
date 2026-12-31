"""The help subcommand uses the same parsers as --help and never runs a command."""

import io
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest.mock import patch

from aidf.cli import main


class TerminalHelpTests(unittest.TestCase):
    def invoke(self, *args, status=0):
        stdout, stderr = io.StringIO(), io.StringIO()
        with redirect_stdout(stdout), redirect_stderr(stderr):
            try:
                result = main(list(args))
            except SystemExit as exc:
                result = exc.code
        self.assertEqual(result, status, stderr.getvalue())
        if status:
            self.assertEqual(stdout.getvalue(), "")
            return stderr.getvalue()
        self.assertEqual(stderr.getvalue(), "")
        return stdout.getvalue()

    def test_overview_and_no_arguments(self):
        overview = self.invoke("--help")
        self.assertIn("help COMMAND", overview)
        self.assertIn("convert", overview)
        self.assertEqual(self.invoke(), overview)
        self.assertEqual(self.invoke("help"), overview)
        self.assertEqual(self.invoke("-h"), overview)

    def test_help_uses_the_command_parser(self):
        with patch("aidf.cli._cmd_convert") as convert:
            for command in ("convert", "verify", "keygen", "serve", "update", "help"):
                with self.subTest(command=command):
                    self.assertEqual(self.invoke("help", command), self.invoke(command, "--help"))
            self.assertIn("--pdf-backend", self.invoke("help", "convert"))
            convert.assert_not_called()

    def test_bad_topic_and_extra_arguments_are_usage_errors(self):
        self.assertIn("unknown-topic", self.invoke("help", "unknown-topic", status=2))
        self.assertIn("extra.pdf", self.invoke("help", "convert", "extra.pdf", status=2))

    def test_preview_help_names_the_invoked_program(self):
        with patch("sys.argv", ["/local/bin/aidf-preview", "help", "verify"]):
            stdout = io.StringIO()
            with redirect_stdout(stdout):
                self.assertEqual(main(), 0)
            self.assertIn("aidf-preview verify", stdout.getvalue())
