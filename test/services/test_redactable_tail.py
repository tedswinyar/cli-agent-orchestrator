"""Tests for ``secret_gate.redactable_tail``: where a text that is redacted later may be cut."""

import re

import pytest

from cli_agent_orchestrator.services.secret_gate import redact_secrets, redactable_tail


class TestRedactableTail:
    VALUE = "Zx9" + "aB3dE5gH7jK1mN2pQ4rS6tU8vW0yC5fG9hL3k"  # 40 mixed-case characters
    AFTER = "step ok\nnext line\n"
    # Every way to write the keyword part of the patterns that can cross a line end.
    KEYWORDS = (
        *("bearer", "Bearer", "api_key", "api-key", "APIKEY", "token", "TOKEN"),
        *("password", "passwd", "secret", "pwd", "secret_access_key", "SecretAccessKey"),
        *('secret_accesskey"', "secretaccess_key'", "aws secret", "AWS_ACCESS", "aws x secret y"),
        "aws" + "." * 20 + "access" + "." * 19,
    )

    def test_redactable_tail_knows_every_pattern_that_can_cross_a_line_end(self):
        """If this fails, a pattern changed what ``redactable_tail`` relies on.

        It relies on three facts: no value holds a line end, only blanks, ``:`` and ``=``
        can stand between a keyword and its value on another line, and no keyword part is
        longer than ``_KEYWORD_MAX_CHARS``. Check them for the new pattern, add its keyword
        to ``_KEYWORDS`` in ``secret_gate`` and to ``KEYWORDS`` here, then update this list.
        """
        from cli_agent_orchestrator.services import secret_gate

        can_match_a_line_end = {
            name: pattern.pattern
            for name, pattern in secret_gate._SECRET_PATTERNS
            if re.search(r"\\[sSDWnrvfxu]|\[\^|\n|\r", pattern.pattern) or pattern.flags & re.DOTALL
        }
        assert can_match_a_line_end == {
            "aws_secret_access_key": (
                r"(?i)(?:aws.{0,20}(?:secret|access).{0,20}['\"=:\s]"
                r"|secret_?access_?key['\"]?\s*[:=]\s*['\"]?)"
                r"(?-i:(?=[A-Za-z0-9/+]{0,39}[a-z])(?=[A-Za-z0-9/+]{0,39}[A-Z])"
                r"[A-Za-z0-9/+]{40}(?![A-Za-z0-9/+]))"
            ),
            "bearer_token": r"(?i)(?:bearer|api[_-]?key|token)[\s:=]+\S{16,}",
            "secret_assignment": r"(?i)(?:password|passwd|secret|pwd)\s*[:=]\s*\S{6,}",
        }
        longest = max(len(keyword) for keyword in self.KEYWORDS)
        assert longest < secret_gate._KEYWORD_MAX_CHARS

    @pytest.mark.parametrize("keyword", KEYWORDS)
    @pytest.mark.parametrize("gap", ["\n", ":\n", " = \r\n", "=\r", ":\n\n \n", "\u200b=\u00a0\n"])
    def test_a_value_is_dropped_wherever_the_missing_text_ends(self, keyword, gap):
        # The long value also fits the AWS pattern, which allows any text after its keyword.
        for value in (self.VALUE, self.VALUE[:20]):
            whole = f"{keyword}{gap}{value}\n"
            if value in redact_secrets(whole + self.AFTER)[0]:
                continue
            for missing in range(len(keyword + gap)):
                data = (whole[missing:] + self.AFTER).encode()
                tail = redactable_tail(data, dropped=True)
                assert value not in redact_secrets(tail)[0], missing
                assert tail.endswith("next line\n"), missing

    def test_the_gap_can_be_longer_than_the_context(self):
        data = ("\n" * 5_000 + self.VALUE + "\n" + self.AFTER * 500).encode()
        for start in (0, 1, 4_000, 5_000):
            tail = redactable_tail(data, start, dropped=True)
            assert self.VALUE not in tail and tail.endswith(self.AFTER * 100)

    @pytest.mark.parametrize("blank", ["\u00a0", "\u3000", "\u200b", "\U000e0020"], ids=ascii)
    def test_the_missing_text_can_end_inside_a_multi_byte_separator(self, blank):
        # The short value fits only the patterns that allow no other text after the keyword.
        for value in (self.VALUE, self.VALUE[:20]):
            data = (blank + "\n" + value + "\n" + self.AFTER).encode()
            for missing in range(len(blank.encode()) + 1):
                assert redactable_tail(data[missing:], dropped=True) == self.AFTER

    def test_a_cut_moves_past_a_value_that_the_context_gives_away(self):
        data = f"plain\ntoken:\n{self.VALUE}\n{self.AFTER}".encode()
        for dropped in (True, False):
            start = data.index(self.VALUE.encode())
            assert redactable_tail(data, start, dropped=dropped) == self.AFTER

    def test_ordinary_text_loses_only_the_cut_line(self):
        data = b"rest of a line\nsecond\nthird\n"
        assert redactable_tail(data, dropped=True) == "second\nthird\n"
        assert redactable_tail(data, 15, dropped=True) == "second\nthird\n"
        assert redactable_tail(data, 16, dropped=True) == "third\n"

    @pytest.mark.parametrize("data", [b"", b"one line", b"one line\n"])
    def test_nothing_is_left_of_a_single_line(self, data):
        assert redactable_tail(data, dropped=True) == ""
