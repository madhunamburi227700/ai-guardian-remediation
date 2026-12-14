"""Tests for the image history scrubbing of ai_guardian_remediation.telemetry.scrub"""
import time

import pytest

from ai_guardian_remediation.telemetry.scrub import MAX_IMAGE_TEXT_LENGTH, scrub_image_env, scrub_image_text


class TestScrubImageText:
    @pytest.mark.parametrize(
        "line, secret",
        [
            ("RUN export DB_PASSWORD=hunter2", "hunter2"),
            ("RUN mysql --password hunter2 -e x", "hunter2"),
            ("RUN curl -H 'Authorization: Bearer abc123def456ghi789' https://x", "abc123def456ghi789"),
            ("RUN git clone https://user:s3cret@github.com/a/b", "s3cret"),
            ("ENV TOKEN=" + "ghp_" + "a" * 30, "a" * 30),
            ("RUN aws configure set key AKIAABCDEFGHIJKLMNOP", "AKIAABCDEFGHIJKLMNOP"),
        ],
    )
    def test_secret_is_removed(self, line, secret):
        assert secret not in scrub_image_text(line)

    def test_normal_lines_are_unchanged(self):
        line = "/bin/sh -c apt-get install -y postgresql-13=13.21-1.pgdg120+1"
        assert scrub_image_text(line) == line

    def test_long_lines_are_kept_whole(self):
        line = "RUN apt-get install -y " + " ".join(f"pkg{i}" for i in range(2000))
        assert scrub_image_text(line) == line


    def test_a_hostile_long_line_is_cut_and_scrubbed_in_a_short_time(self):
        line = "a." * 200_000
        start = time.monotonic()
        result = scrub_image_text(line)
        assert time.monotonic() - start < 5
        assert len(result) <= MAX_IMAGE_TEXT_LENGTH

    @pytest.mark.parametrize(
        "line",
        [
            "MY_VERY_LONG_APPLICATION_SPECIFIC_DATABASE_ADMIN_PASSWORD=hunter2",
            "A" * 70 + "PASSWORD=hunter2",
            "PASSWORD" + "B" * 70 + "=hunter2",
            "--" + "x" * 70 + "password hunter2",
            "--password" + "y" * 70 + " hunter2",
            "A" * 200 + "_TOKEN=hunter2",
        ],
    )
    def test_a_secret_with_a_long_name_is_still_hidden(self, line):
        assert "hunter2" not in scrub_image_text(line)


def test_secret_env_values_are_hidden():
    env = ["PG_VERSION=13.21", "DB_PASSWORD=hunter2", "PATH=/usr/bin"]
    assert scrub_image_env(env) == ["PG_VERSION=13.21", "DB_PASSWORD=***", "PATH=/usr/bin"]
