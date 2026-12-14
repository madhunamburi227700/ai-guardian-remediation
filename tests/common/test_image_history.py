"""Tests for ai_guardian_remediation.common.image_registry.image_history"""
import urllib.error

import pytest

from ai_guardian_remediation.common.image_registry import image_history
from ai_guardian_remediation.common.image_registry.image_history import (
    ImageReadError,
    RegistryAuthRequired,
    check_open_source,
    read_image_history,
)


class TestCheckOpenSource:
    def test_official_image_is_official_open_source(self):
        result = check_open_source("docker.io/library/nginx")
        assert result["result"] == "official_open_source"
        assert result["account"] == "library"

    def test_official_image_without_registry_or_account(self):
        assert check_open_source("nginx:1.25")["result"] == "official_open_source"

    def test_library_name_missing_from_the_list_is_still_official(self):
        result = check_open_source("docker.io/library/brand-new-official-image")
        assert result["in_open_source_list"] is False
        assert result["result"] == "official_open_source"

    def test_name_in_the_list_under_a_user_account_is_not_official_open_source(self):
        result = check_open_source("docker.io/opsmx11/postgres")
        assert result["in_open_source_list"] is True
        assert result["account"] == "opsmx11"
        assert result["result"] == "not_official_open_source"

    def test_custom_name_is_not_official_open_source(self):
        assert check_open_source("docker.io/opsmx11/ssd-db")["result"] == "not_official_open_source"

    def test_digest_and_case_do_not_matter(self):
        assert check_open_source("docker.io/library/NGINX@sha256:" + "a" * 64)["result"] == "official_open_source"

    def test_registry_without_a_list(self):
        result = check_open_source("quay.io/org/app")
        assert result["result"] == "unknown_registry"
        assert result["list_available"] is False


MANIFEST = {"mediaType": "application/vnd.oci.image.manifest.v1+json", "config": {"digest": "sha256:cfg"}}
CONFIG = {
    "os": "linux",
    "architecture": "amd64",
    "history": [
        {"created_by": "/bin/sh -c #(nop) ADD file:abc in /"},
        {"created_by": "ENV PG_VERSION=13.21", "empty_layer": True},
        {"created_by": "RUN export API_TOKEN=abcdef123456"},
    ],
    "config": {
        "Env": ["PG_VERSION=13.21", "POSTGRES_PASSWORD=hunter2", "PATH=/usr/bin"],
        "Entrypoint": ["docker-entrypoint.sh"],
        "Cmd": ["postgres"],
        "Labels": {"maintainer": "x"},
    },
}


class FakeRegistry:
    calls = []

    def __init__(self, registry, repo, username=None, password=None, insecure=False):
        FakeRegistry.calls.append((registry, repo, username, password))

    def get(self, kind, ref, accept="*/*"):
        data = MANIFEST if kind == "manifests" else CONFIG
        return data, {"Docker-Content-Digest": "sha256:" + "d" * 64}


@pytest.fixture
def fake_registry(monkeypatch):
    FakeRegistry.calls = []
    monkeypatch.setattr(image_history.dih, "Registry", FakeRegistry)
    return FakeRegistry


class TestReadImageInfo:
    def test_reads_history_env_entrypoint_and_cmd(self, fake_registry):
        info = read_image_history("docker.io/opsmx11/ssd-db", "2025-04-00")
        assert info["image"] == "docker.io/opsmx11/ssd-db:2025-04-00"
        assert [h["creates_layer"] for h in info["history"]] == [True, False, True]
        assert info["entrypoint"] == ["docker-entrypoint.sh"]
        assert info["cmd"] == ["postgres"]
        assert info["platform"]["architecture"] == "amd64"

    def test_secrets_are_removed_from_history_and_env(self, fake_registry):
        info = read_image_history("docker.io/opsmx11/ssd-db", "1")
        assert "abcdef123456" not in str(info)
        assert "hunter2" not in str(info)
        assert "PG_VERSION=13.21" in info["env"]

    def test_only_the_given_credentials_are_used(self, fake_registry):
        read_image_history("docker.io/opsmx11/ssd-db", "1", username="u", password="p")
        assert fake_registry.calls[-1][2:] == ("u", "p")
        read_image_history("docker.io/opsmx11/ssd-db", "1")
        assert fake_registry.calls[-1][2:] == (None, None)

    def test_digest_is_used_when_there_is_no_tag(self, fake_registry):
        info = read_image_history("docker.io/opsmx11/ssd-db", sha="sha256:" + "a" * 64)
        assert info["image"].endswith("@sha256:" + "a" * 64)

    @pytest.mark.parametrize(
        "code, error, message",
        [
            (401, RegistryAuthRequired, "The registry requires credentials."),
            (403, RegistryAuthRequired, "The registry requires credentials."),
            (404, ImageReadError, "The image was not found in the registry."),
            (500, ImageReadError, "The registry returned an error (500)."),
        ],
    )
    def test_registry_errors_become_readable_messages(self, monkeypatch, code, error, message):
        class Failing(FakeRegistry):
            def get(self, kind, ref, accept="*/*"):
                raise urllib.error.HTTPError("u", code, "x", {}, None)

        monkeypatch.setattr(image_history.dih, "Registry", Failing)
        with pytest.raises(error) as raised:
            read_image_history("docker.io/opsmx11/ssd-db", "1")
        assert str(raised.value) == message

    @pytest.mark.parametrize("code", [401, 403])
    def test_rejected_credentials_are_not_reported_as_missing(self, monkeypatch, code):
        class Failing(FakeRegistry):
            def get(self, kind, ref, accept="*/*"):
                raise urllib.error.HTTPError("u", code, "x", {}, None)

        monkeypatch.setattr(image_history.dih, "Registry", Failing)
        with pytest.raises(RegistryAuthRequired) as raised:
            read_image_history("docker.io/opsmx11/ssd-db", "1", username="u", password="s3cretpw")
        assert "rejected the saved credentials" in str(raised.value)
        assert "s3cretpw" not in str(raised.value)  # the password is never in the message

    def test_unreachable_registry(self, monkeypatch):
        def refuse(*args, **kwargs):
            raise urllib.error.URLError("down")

        monkeypatch.setattr(image_history.dih, "Registry", refuse)
        with pytest.raises(ImageReadError, match="Cannot reach the registry"):
            read_image_history("docker.io/opsmx11/ssd-db", "1")

    def test_a_tool_exit_does_not_stop_the_service(self, monkeypatch):
        def exits(*args, **kwargs):
            raise SystemExit("Platform linux/amd64 not found")

        monkeypatch.setattr(image_history.dih, "Registry", exits)
        with pytest.raises(ImageReadError, match="Platform linux/amd64 not found"):
            read_image_history("docker.io/opsmx11/ssd-db", "1")


class TestInternalRegistriesAreRefused:
    @pytest.mark.parametrize(
        "address",
        ["10.0.0.5", "127.0.0.1", "169.254.169.254", "192.168.1.1", "::1", "100.64.0.1", "100.127.255.254", "::ffff:10.0.0.5", "0.0.0.0"],
    )
    def test_private_addresses(self, monkeypatch, fake_registry, address):
        monkeypatch.setattr(image_history.socket, "getaddrinfo", lambda *a, **k: [(0, 0, 0, "", (address, 0))])
        with pytest.raises(ImageReadError, match="not allowed"):
            read_image_history("registry.internal.example/app", "1")
        assert fake_registry.calls == []

    def test_public_address_is_allowed(self, monkeypatch, fake_registry):
        monkeypatch.setattr(image_history.socket, "getaddrinfo", lambda *a, **k: [(0, 0, 0, "", ("8.8.8.8", 0))])
        read_image_history("registry.example.com/app", "1")
        assert fake_registry.calls

    def test_registry_with_a_port(self, monkeypatch, fake_registry):
        seen = []
        monkeypatch.setattr(image_history.socket, "getaddrinfo", lambda host, *a, **k: seen.append(host) or [(0, 0, 0, "", ("8.8.8.8", 0))])
        read_image_history("registry.example.com:5000/app", "1")
        assert seen == ["registry.example.com"]

    def test_unresolvable_host(self, monkeypatch, fake_registry):
        def fail(*args, **kwargs):
            raise OSError("no such host")

        monkeypatch.setattr(image_history.socket, "getaddrinfo", fail)
        with pytest.raises(ImageReadError, match="Cannot reach the registry"):
            read_image_history("nope.example.com/app", "1")


class TestEveryRequestIsChecked:
    def test_a_name_that_resolves_to_an_internal_address_is_not_connected_to(self, monkeypatch):
        """A redirect, the token endpoint or a later DNS answer pointing inside is refused when the
        connection is made, not only for the first host."""
        monkeypatch.setattr(image_history.socket, "getaddrinfo", lambda *a, **k: [(0, 0, 0, "", ("169.254.169.254", 80))])
        with pytest.raises(ImageReadError, match="not allowed"):
            image_history.dih.http_get("http://token.registry.example/token")

    def test_the_client_uses_the_checked_opener(self):
        handlers = {type(h) for h in image_history.dih._OPENER.handlers}
        assert image_history._PublicHTTPHandler in handlers and image_history._PublicHTTPSHandler in handlers

    def test_a_response_over_the_limit_is_refused(self):
        class Big:
            def read(self, n):
                return b"x" * n

        with pytest.raises(SystemExit, match="too large"):
            image_history.dih.read_limited(Big())

    def test_a_response_within_the_limit_is_read(self):
        class Small:
            def read(self, n):
                return b"{}"

        assert image_history.dih.read_limited(Small()) == b"{}"
