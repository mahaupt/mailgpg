"""Offline checks for the Mail probe. No Mail, GPG or server required."""
import unittest
from unittest.mock import Mock, call, patch

from probe_imap import wait_for_message


class ProbeIMAPTests(unittest.TestCase):
    def setUp(self):
        self.client = Mock()
        self.client.select.return_value = ("OK", [b"1"])
        self.subject = "ProbeOutbound123"
        self.raw = b"Subject: ProbeOutbound123\r\n\r\nTest"
        self.elapsed = 0
        # Keep simulated timing data out of the real Mail probe log.
        log = patch("probe_imap.print")
        log.start()
        self.addCleanup(log.stop)
        clock = patch("probe_imap.time")
        self.addCleanup(clock.stop)
        timer = clock.start()
        timer.monotonic.side_effect = lambda: self.elapsed
        timer.sleep.side_effect = self.advance

    def advance(self, seconds):
        self.elapsed += seconds

    def test_exact_subject_even_when_newer_message_is_a_partial_match(self):
        self.client.uid.side_effect = [
            ("OK", [b"2 3"]),
            ("OK", [(b"3", b"Subject: Re: ProbeOutbound123\r\n\r\nOther")]),
            ("OK", [(b"2", self.raw)]),
        ]
        self.assertEqual(wait_for_message(self.client, "INBOX", self.subject), self.raw)
        self.assertEqual(self.elapsed, 0)
        self.client.select.assert_called_once_with("INBOX", readonly=True)
        self.assertEqual(self.client.uid.call_args_list, [
            call("SEARCH", None, "UNDELETED", "SUBJECT", self.subject),
            call("FETCH", b"3", "(BODY.PEEK[])"),
            call("FETCH", b"2", "(BODY.PEEK[])"),
        ])

    def test_draft_folder_appears_late_and_revision_is_replaced(self):
        self.client.select.side_effect = [("NO", [b"absent"])] + [("OK", [b"0"])] * 18 + [
            ("OK", [b"1"]), ("OK", [b"1"])
        ]
        self.client.uid.side_effect = [
            ("OK", [b"1"]), ("OK", [None]),
            ("OK", [b"2"]), ("OK", [(b"2", self.raw)]),
        ]
        self.assertEqual(wait_for_message(self.client, "Drafts", self.subject), self.raw)
        self.assertEqual(self.elapsed, 20)

    def test_unrelated_messages_still_time_out(self):
        self.client.uid.return_value = ("OK", [b""])
        with self.assertRaisesRegex(TimeoutError, r"Drafts after 45\.0s .*status=OK, count=1"):
            wait_for_message(self.client, "Drafts", self.subject)
        self.assertEqual(self.client.select.call_count, 45)

    def test_search_failure_is_not_a_timeout(self):
        self.client.uid.return_value = ("NO", [b"failed"])
        with self.assertRaisesRegex(RuntimeError, "SEARCH failed"):
            wait_for_message(self.client, "INBOX", self.subject)
        self.assertEqual(self.elapsed, 0)


if __name__ == "__main__":
    unittest.main()
