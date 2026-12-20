import contextlib
import io
import unittest
from pathlib import Path

from log_analyzer import clean, detect, main, parse

SAMPLE = str(Path(__file__).parent / "samples" / "auth.log")


def failed(second, user="root", ip="203.0.113.5", day="Dec 18", minute=0):
    return (f"{day} 09:{minute:02}:{second:02} host sshd[1]: "
            f"Failed password for {user} from {ip} port 4000 ssh2")


def kinds(lines, **options):
    return [a.kind for a in detect(parse(lines, 2026), **options)]


class ParseTests(unittest.TestCase):
    def test_user_name_cannot_fake_the_address(self):
        line = failed(1, user="invalid user x from 10.0.0.1 port 1 ssh2")
        self.assertEqual(parse([line], 2026)[0].ip, "203.0.113.5")

    def test_text_from_another_program_is_ignored(self):
        line = "Dec 18 09:00:00 host app[2]: sshd[1]: " + failed(1).split(": ", 1)[1]
        self.assertEqual(parse([line], 2026), [])

    def test_iso_timestamps_and_new_process_name(self):
        line = ("2026-12-18T09:00:00.123+05:30 host sshd-session[9]: "
                "Accepted publickey for a from 192.0.2.1 port 22 ssh2: ED25519 x")
        self.assertTrue(parse([line], 2000)[0].success)

    def test_repeated_messages_are_counted(self):
        line = ("Dec 18 09:00:00 host sshd[1]: message repeated 5 times: "
                "[ Failed password for root from 192.0.2.1 port 22 ssh2]")
        self.assertEqual(len(parse([line], 2026)), 5)

    def test_year_rolls_over(self):
        lines = [failed(1, day="Dec 31"), failed(2, day="Jan  1")]
        self.assertEqual([e.time.year for e in parse(lines, 2026)], [2026, 2027])


class DetectTests(unittest.TestCase):
    def test_brute_force_needs_the_threshold(self):
        self.assertEqual(kinds([failed(s) for s in range(4)]), [])
        self.assertEqual(kinds([failed(s) for s in range(5)]), ["brute-force"])

    def test_slow_failures_are_not_flagged(self):
        self.assertEqual(kinds([failed(0, minute=m) for m in range(0, 55, 11)]), [])

    def test_password_spray(self):
        lines = [failed(i, user=name) for i, name in enumerate("abcd")]
        self.assertEqual(kinds(lines), ["password-spray"])

    def test_success_from_another_address_is_not_critical(self):
        ok = ("Dec 18 09:00:30 host sshd[1]: "
              "Accepted password for root from 192.0.2.1 port 22 ssh2")
        self.assertEqual(kinds([failed(s) for s in range(5)] + [ok]), ["brute-force"])


class OutputTests(unittest.TestCase):
    def run_main(self, *args):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            code = main(list(args))
        return code, out.getvalue()

    def test_sample_log(self):
        code, text = self.run_main(SAMPLE, "--year", "2026")
        self.assertEqual(code, 1)
        for expected in ("login-after-brute-force", "brute-force", "password-spray"):
            self.assertIn(expected, text)

    def test_missing_file(self):
        self.assertEqual(self.run_main("no-such-file.log")[0], 2)

    def test_control_characters_are_removed(self):
        self.assertEqual(clean("a\x1b[2Jb"), "a?[2Jb")


if __name__ == "__main__":
    unittest.main()
