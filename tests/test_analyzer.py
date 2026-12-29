import contextlib
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch
from ssh_config_check import __version__, analyzer
from ssh_config_check.analyzer import VALUES, analyze, compare, read_input, read_stream
from ssh_config_check.cli import DEMO, main, terminal_safe


def finding(result, name):
    return next(x for x in result["findings"] if x["check"] == name and x["value"] is not None)


def final_finding(result, name):
    return next(x for x in result["findings"][-len(VALUES):] if x["check"] == name)


def restrictive_demo():
    return DEMO.replace("PermitRootLogin yes", "PermitRootLogin no").replace("PasswordAuthentication yes", "PasswordAuthentication no")


class AnalyzerTests(unittest.TestCase):
    def test_demo_flags_review_items_and_keeps_mfa_context(self):
        result = analyze(DEMO)
        self.assertEqual(finding(result, "permitrootlogin")["status"], "WARN")
        self.assertEqual(finding(result, "passwordauthentication")["status"], "WARN")
        self.assertEqual(finding(result, "kbdinteractiveauthentication")["status"], "INFO")
        self.assertIn("MFA", finding(result, "passwordauthentication")["explanation"])

    def test_explicit_restrictive_values_are_info_not_pass(self):
        result = analyze(restrictive_demo())
        self.assertEqual(result["summary"], {"INFO": len(VALUES)})
        self.assertEqual(result["coverage"], "partial")

    def test_limitations_use_dynamic_option_count(self):
        result = analyze(DEMO)
        self.assertTrue(any(f"Only {len(VALUES)} explicit scalar options" in note for note in result["limitations"]))
        diff = compare(DEMO, restrictive_demo())
        self.assertTrue(any(f"Only {len(VALUES)} explicit scalar options" in note for note in diff["limitations"]))

    def test_first_value_wins_case_insensitive_keyword_and_line_number(self):
        result = analyze('# reason\npErMiTrOoTlOgIn "yes"\nPermitRootLogin no')
        item = finding(result, "permitrootlogin")
        self.assertEqual((item["value"], item["line"]), ("yes", 2))
        dup = finding(result, "duplicate")
        self.assertEqual(dup["status"], "INFO")
        self.assertIn("first global declaration", dup["explanation"])

    def test_inline_hash_is_not_treated_as_comment(self):
        for text in (
            'PermitRootLogin "yes" # reason\nPermitRootLogin no',
            "PermitRootLogin yes#reason",
            "MaxAuthTries 4 # note",
        ):
            with self.subTest(text=text):
                result = analyze(text)
                key = text.split()[0].lower()
                self.assertEqual(final_finding(result, key)["status"], "UNKNOWN")
                self.assertIsNone(final_finding(result, key)["value"])
                self.assertFalse(any(x["check"] == key and x["status"] in {"INFO", "WARN"} for x in result["findings"]))

    def test_hash_inside_quotes_remains_literal(self):
        inc = analyze('Include "/etc/ssh/a#b.conf"')
        self.assertEqual(finding(inc, "include")["value"], "/etc/ssh/a#b.conf")
        match = analyze('Match User "a#b"')
        self.assertEqual(finding(match, "match")["value"], "User a#b")
        lvl = analyze('LogLevel "INFO#1"')
        self.assertEqual(finding(lvl, "loglevel")["status"], "UNKNOWN")
        self.assertEqual(finding(lvl, "loglevel")["value"], "INFO#1")

    def test_missing_values_do_not_assume_defaults(self):
        result = analyze("# empty fixture\n")
        self.assertEqual(result["summary"], {"UNKNOWN": len(VALUES)})
        eff = analyze("# empty fixture\n", effective=True)
        self.assertEqual(eff["summary"], {"UNKNOWN": len(VALUES)})
        self.assertIn("effective output", final_finding(eff, "permitrootlogin")["explanation"])

    def test_include_does_not_read_any_additional_file(self):
        with patch("pathlib.Path.open", side_effect=AssertionError("Unexpected file access")):
            result = analyze("Include /tmp/*.conf\nPermitRootLogin no")
        self.assertEqual(finding(result, "include")["status"], "UNKNOWN")
        self.assertEqual(finding(result, "permitrootlogin")["value"], "no")

    def test_match_and_match_all_are_not_global(self):
        result = analyze("PermitRootLogin no\nMatch User demo\nPermitRootLogin yes\nMatch all\nPasswordAuthentication yes")
        self.assertEqual(finding(result, "permitrootlogin")["value"], "no")
        self.assertEqual(sum(x["check"] == "match" for x in result["findings"]), 2)
        self.assertFalse(any(x["check"] == "passwordauthentication" and x["value"] for x in result["findings"]))

    def test_invalid_first_value_not_hidden_by_later_valid_value(self):
        result = analyze("PermitRootLogin typo\nPermitRootLogin no")
        self.assertTrue(any(x["check"] == "permitrootlogin" and x["status"] == "UNKNOWN" for x in result["findings"]))
        self.assertFalse(any(x["check"] == "permitrootlogin" and x["status"] == "INFO" for x in result["findings"]))

    def test_invalid_syntax_and_controls_are_incomplete(self):
        for text in ('PermitRootLogin "yes', "PermitRootLogin yes no", "PermitRootLogin yes\x1b[31m", "PermitRootLogin yes\x00"):
            with self.subTest(text=text):
                self.assertGreater(analyze(text)["summary"].get("UNKNOWN", 0), 0)

    def test_case_normalization_and_unassessed_directives(self):
        result = analyze("PermitRootLogin YES\nAllowUsers alice bob")
        self.assertIn("allowusers", result["unassessed_directives"])
        self.assertEqual(finding(result, "permitrootlogin")["value"], "yes")
        self.assertGreater(result["summary"]["UNKNOWN"], 0)

    def test_root_restriction_variants(self):
        for value in ("prohibit-password", "without-password", "forced-commands-only", "no"):
            with self.subTest(value=value):
                self.assertEqual(finding(analyze("PermitRootLogin " + value), "permitrootlogin")["status"], "INFO")

    def test_backslashes_and_control_line_breaks_are_not_normalized(self):
        for text in ("PermitRootLogin n\\o", "PermitRootLogin no\vPasswordAuthentication no"):
            with self.subTest(text=text):
                result = analyze(text)
                self.assertFalse(any(x["check"] == "permitrootlogin" and x["status"] == "INFO" for x in result["findings"]))
        self.assertEqual(finding(analyze('PermitRootLogin "no"\r\n'), "permitrootlogin")["value"], "no")

    def test_openssh_equals_quotes_and_case_variants(self):
        for text in ("PermitRootLogin=no", "PermitRootLogin= no", "PermitRootLogin = no", "PermitRootLogin 'NO'"):
            with self.subTest(text=text):
                self.assertEqual(finding(analyze(text), "permitrootlogin")["value"], "no")
        self.assertEqual(finding(analyze("LogLevel=verbose"), "loglevel")["value"], "VERBOSE")

    def test_equals_match_never_leaks_into_globals(self):
        result = analyze("PermitRootLogin no\nMatch=User demo\nPasswordAuthentication yes")
        self.assertFalse(any(x["check"] == "passwordauthentication" and x["value"] for x in result["findings"]))

    def test_parse_errors_do_not_promote_later_options_to_global(self):
        for broken in ('Match User "broken', 'PermitRootLogin "broken', 'Match User demo\x00', '=unsupported'):
            with self.subTest(broken=broken):
                result = analyze("PermitRootLogin no\n" + broken + "\nPasswordAuthentication yes")
                self.assertFalse(any(x["check"] == "passwordauthentication" and x["value"] for x in result["findings"]))
                self.assertEqual(finding(result, "permitrootlogin")["value"], "no")

    def test_all_review_rules(self):
        for directive, value in (
            ("PermitEmptyPasswords", "yes"),
            ("PubkeyAuthentication", "no"),
            ("StrictModes", "no"),
            ("LogLevel", "QUIET"),
            ("LogLevel", "DEBUG3"),
            ("X11Forwarding", "yes"),
            ("PermitUserEnvironment", "yes"),
            ("AllowAgentForwarding", "yes"),
            ("AllowTcpForwarding", "yes"),
            ("AllowTcpForwarding", "all"),
            ("PermitTunnel", "yes"),
            ("PermitTunnel", "point-to-point"),
            ("PermitTunnel", "ethernet"),
            ("MaxAuthTries", "7"),
        ):
            with self.subTest(directive=directive, value=value):
                self.assertEqual(finding(analyze(directive + " " + value), directive.lower())["status"], "WARN")

    def test_new_scalar_info_and_invalid_values(self):
        for directive, value, expected in (
            ("X11Forwarding", "NO", "no"),
            ("PermitUserEnvironment", "No", "no"),
            ("AllowAgentForwarding", "no", "no"),
            ("AllowTcpForwarding", "no", "no"),
            ("AllowTcpForwarding", "LOCAL", "local"),
            ("AllowTcpForwarding", "remote", "remote"),
            ("PermitTunnel", "no", "no"),
            ("MaxAuthTries", "1", "1"),
            ("MaxAuthTries", "6", "6"),
            ("MaxAuthTries", "06", "6"),
        ):
            with self.subTest(directive=directive, value=value):
                item = finding(analyze(directive + " " + value), directive.lower())
                self.assertEqual((item["status"], item["value"]), ("INFO", expected))
        for directive, value in (
            ("PermitUserEnvironment", "FOO,BAR"),
            ("AllowTcpForwarding", "both"),
            ("PermitTunnel", "tap"),
            ("MaxAuthTries", "0"),
            ("MaxAuthTries", "-1"),
            ("MaxAuthTries", "1.5"),
            ("MaxAuthTries", "abc"),
            ("MaxAuthTries", "\u00b2"),
            ("MaxAuthTries", "2147483648"),
            ("MaxAuthTries", "9" * 5000),
        ):
            with self.subTest(directive=directive, value=value[:12]):
                item = final_finding(analyze(directive + " " + value), directive.lower())
                self.assertEqual(item["status"], "UNKNOWN")
                self.assertIsNone(item["value"])

    def test_effective_output_duplicate_marks_option_unknown(self):
        result = analyze(DEMO + "\nPermitRootLogin no", effective=True)
        self.assertEqual(result["mode"], "effective-output")
        dup = finding(result, "duplicate")
        self.assertEqual(dup["status"], "UNKNOWN")
        self.assertIn("effective output", dup["explanation"])
        self.assertNotIn("first global declaration", dup["explanation"])
        root = final_finding(result, "permitrootlogin")
        self.assertEqual(root["status"], "UNKNOWN")
        self.assertIsNone(root["value"])
        self.assertFalse(any(x["check"] == "permitrootlogin" and x["status"] in {"INFO", "WARN"} for x in result["findings"]))
        self.assertEqual(result["summary"]["UNKNOWN"], 2)

    def test_compare_reports_value_and_status_changes(self):
        before = restrictive_demo()
        after = (
            before
            .replace("PermitRootLogin no", "PermitRootLogin yes")
            .replace("AllowTcpForwarding no", "AllowTcpForwarding local")
            .replace("MaxAuthTries 4\n", "")
        )
        # Shift line numbers on unchanged directives with a leading comment.
        diff = compare(before, "# shifted\n" + after, effective=True, before_source="a.txt", after_source="b.txt")
        self.assertEqual(diff["mode"], "effective-output")
        self.assertEqual(diff["summary"]["CHANGED"], 3)
        self.assertEqual(diff["summary"]["UNCHANGED"], len(VALUES) - 3)
        self.assertEqual(diff["summary"]["BEFORE_UNKNOWN"], 0)
        self.assertEqual(diff["summary"]["AFTER_UNKNOWN"], 1)
        self.assertEqual(diff["summary"]["AFTER_WARN"], 1)
        by_check = {item["check"]: item for item in diff["changes"]}
        self.assertEqual((by_check["permitrootlogin"]["before"]["status"], by_check["permitrootlogin"]["after"]["status"]), ("INFO", "WARN"))
        self.assertEqual((by_check["allowtcpforwarding"]["before"]["value"], by_check["allowtcpforwarding"]["after"]["value"]), ("no", "local"))
        self.assertEqual((by_check["maxauthtries"]["before"]["status"], by_check["maxauthtries"]["after"]["status"]), ("INFO", "UNKNOWN"))
        self.assertIsNone(by_check["maxauthtries"]["after"]["value"])

    def test_compare_tracks_extra_findings_and_effective_duplicates(self):
        before = restrictive_demo() + "\nPermitRootLogin yes"
        after = restrictive_demo()
        diff = compare(before, after, effective=True)
        by_check = {item["check"]: item for item in diff["changes"]}
        self.assertEqual((by_check["permitrootlogin"]["before"]["status"], by_check["permitrootlogin"]["after"]["status"]), ("UNKNOWN", "INFO"))
        self.assertTrue(any(x["check"] == "duplicate" for x in diff["before"]["extra_findings"]))
        static_diff = compare("Include /etc/ssh/a.conf\n" + restrictive_demo(), restrictive_demo(), effective=False)
        self.assertEqual(static_diff["mode"], "static-global")
        self.assertEqual(static_diff["summary"]["CHANGED"], 0)
        self.assertEqual(static_diff["summary"]["BEFORE_UNKNOWN"], 1)
        self.assertTrue(any(x["check"] == "include" for x in static_diff["before"]["extra_findings"]))

    def test_size_encoding_bom_and_missing_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "config"
            path.write_bytes(b"\xef\xbb\xbfPermitRootLogin no\n")
            self.assertEqual(read_input(path), "PermitRootLogin no\n")
            self.assertEqual(finding(analyze(read_input(path)), "permitrootlogin")["value"], "no")
            self.assertEqual(read_stream(io.BytesIO(b"\xef\xbb\xbfPermitRootLogin yes\n")), "PermitRootLogin yes\n")
            path.write_bytes(b"\xff")
            with self.assertRaises(UnicodeError):
                read_input(path)
            path.write_bytes(b"x" * (analyzer.MAX_BYTES + 1))
            with self.assertRaises(ValueError):
                read_input(path)
            with self.assertRaises(ValueError):
                read_stream(io.BytesIO(b"x" * (analyzer.MAX_BYTES + 1)))
            with self.assertRaises(ValueError):
                analyze("x" * (analyzer.MAX_BYTES + 1))
            with self.assertRaises(OSError):
                read_input(Path(tmp) / "missing")

    def test_empty_password_and_disabled_keys_never_become_pass(self):
        result = analyze("PermitEmptyPasswords yes\nPubkeyAuthentication no")
        self.assertEqual(finding(result, "permitemptypasswords")["status"], "WARN")
        self.assertNotIn("PASS", result["summary"])


class CliTests(unittest.TestCase):
    def test_demo_json_is_single_document_and_never_reads_host(self):
        with patch("ssh_config_check.cli.read_input", side_effect=AssertionError("Host read")), contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(main(["--demo", "--format", "json"]), 0)
        payload = json.loads(out.getvalue())
        self.assertTrue(payload["demo"])
        self.assertEqual(payload["tool_version"], __version__)

    def test_text_output_omits_literal_none(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "partial.conf"
            path.write_text("=broken\n", encoding="utf-8")
            with contextlib.redirect_stdout(io.StringIO()) as out:
                self.assertEqual(main(["--config", str(path)]), 0)
        self.assertNotIn(": None", out.getvalue())
        self.assertIn("[UNKNOWN] syntax (line 1)\n", out.getvalue())
        self.assertIn("[UNKNOWN] permitrootlogin\n", out.getvalue())

    def test_strict_exit_codes(self):
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(main(["--demo", "--strict"]), 1)
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "config"
            for text, code in (("", 2), (restrictive_demo(), 0)):
                path.write_text(text, encoding="utf-8")
                with contextlib.redirect_stdout(io.StringIO()):
                    self.assertEqual(main(["--config", str(path), "--strict"]), code)

    def test_effective_file_json_source_and_mode(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "effective.txt"
            path.write_text(DEMO, encoding="utf-8")
            with contextlib.redirect_stdout(io.StringIO()) as out:
                self.assertEqual(main(["--effective", str(path), "--format", "json"]), 0)
        result = json.loads(out.getvalue())
        self.assertEqual(result["source"], str(path))
        self.assertEqual(result["mode"], "effective-output")

    def test_stdin_effective_and_config_with_bom_and_limit(self):
        fake_stdin = io.TextIOWrapper(io.BytesIO(b"\xef\xbb\xbf" + restrictive_demo().encode("utf-8")), encoding="utf-8")
        with patch.object(sys, "stdin", fake_stdin), contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(main(["--effective", "-", "--strict", "--format", "json"]), 0)
        result = json.loads(out.getvalue())
        self.assertEqual(result["source"], "stdin")
        self.assertEqual(result["mode"], "effective-output")
        self.assertEqual(result["summary"], {"INFO": len(VALUES)})

        config_stdin = io.TextIOWrapper(io.BytesIO(DEMO.encode("utf-8")), encoding="utf-8")
        with patch.object(sys, "stdin", config_stdin), contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(main(["--config", "-", "--strict"]), 1)
        self.assertIn("static-global", out.getvalue())

        big_stdin = io.TextIOWrapper(io.BytesIO(b"x" * (analyzer.MAX_BYTES + 1)), encoding="utf-8")
        with patch.object(sys, "stdin", big_stdin), contextlib.redirect_stderr(io.StringIO()) as err:
            self.assertEqual(main(["--effective", "-"]), 2)
        self.assertIn("Cannot analyze input", err.getvalue())

    def test_compare_cli_text_json_stdin_mode_and_strict(self):
        with tempfile.TemporaryDirectory() as tmp:
            before = Path(tmp) / "before.txt"
            after = Path(tmp) / "after.txt"
            before.write_text(restrictive_demo(), encoding="utf-8")
            after.write_text(restrictive_demo().replace("AllowTcpForwarding no", "AllowTcpForwarding local"), encoding="utf-8")

            with contextlib.redirect_stdout(io.StringIO()) as out:
                self.assertEqual(main(["--compare", str(before), str(after), "--strict", "--format", "json"]), 0)
            payload = json.loads(out.getvalue())
            self.assertTrue(payload["comparison"])
            self.assertEqual(payload["mode"], "effective-output")
            self.assertEqual(payload["summary"]["CHANGED"], 1)
            self.assertEqual(payload["changes"][0]["check"], "allowtcpforwarding")

            with contextlib.redirect_stdout(io.StringIO()) as out:
                self.assertEqual(main(["--compare", str(before), str(after)]), 0)
            self.assertIn("[INFO -> INFO] allowtcpforwarding:", out.getvalue())
            self.assertNotIn(": None", out.getvalue())

            with contextlib.redirect_stdout(io.StringIO()) as out:
                self.assertEqual(main(["--compare", str(before), str(before)]), 0)
            self.assertIn(f"No changes among the {len(VALUES)} supported scalar options.", out.getvalue())

            # Compare supports one stdin side and --mode config.
            stdin_stream = io.TextIOWrapper(io.BytesIO(DEMO.encode("utf-8")), encoding="utf-8")
            with patch.object(sys, "stdin", stdin_stream), contextlib.redirect_stdout(io.StringIO()) as out:
                self.assertEqual(main(["--compare", str(before), "-", "--mode", "config", "--strict", "--format", "json"]), 1)
            cfg_payload = json.loads(out.getvalue())
            self.assertEqual(cfg_payload["mode"], "static-global")
            self.assertEqual(cfg_payload["after"]["source"], "stdin")

            # Missing option triggers strict exit 2 in compare.
            after.write_text("PermitRootLogin no\n", encoding="utf-8")
            with contextlib.redirect_stdout(io.StringIO()) as out:
                self.assertEqual(main(["--compare", str(before), str(after), "--strict"]), 2)
            self.assertIn("missing", out.getvalue())

        # Both sides cannot use stdin.
        with contextlib.redirect_stderr(io.StringIO()) as err:
            self.assertEqual(main(["--compare", "-", "-"]), 2)
        self.assertIn("only be used once", err.getvalue())

    def test_missing_file_no_traceback(self):
        with contextlib.redirect_stderr(io.StringIO()) as err:
            self.assertEqual(main(["--config", "/missing/config"]), 2)
        self.assertIn("Cannot analyze input", err.getvalue())
        self.assertNotIn("Traceback", err.getvalue())

    def test_sources_are_required_and_mutually_exclusive(self):
        for args in (
            [],
            ["--demo", "--config", "x"],
            ["--effective", "a", "--config", "b"],
            ["--compare", "a", "b", "--demo"],
            ["--compare", "a", "b", "--effective", "c"],
            ["--demo", "--mode", "config"],
            ["--config", "a", "--mode", "effective"],
        ):
            with self.subTest(args=args), contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                main(args)

    def test_terminal_control_escape(self):
        self.assertEqual(terminal_safe("x\x1b\ny"), "x\\x1b\\x0ay")
        with patch("ssh_config_check.cli.read_input", return_value="PermitRootLogin yes"), contextlib.redirect_stdout(io.StringIO()) as out:
            main(["--config", "bad\x1bname"])
        self.assertNotIn("\x1b", out.getvalue())
        with patch("ssh_config_check.cli.read_input", side_effect=[restrictive_demo(), DEMO]), contextlib.redirect_stdout(io.StringIO()) as out:
            main(["--compare", "left\x1bname", "right\x1bname"])
        self.assertNotIn("\x1b", out.getvalue())


if __name__ == "__main__":
    unittest.main()
