"""Reads what a registry knows about an image, without Docker and without downloading layers: its
history, environment, entrypoint and cmd. Also the official open-source check: is this an official open-source image?

The registry client is docker_image_history.py, copied from the image-history-layers tool with a size limit on
responses. Its requests are made through the opener set below, which refuses internal addresses.
Credentials are only the ones passed in; nothing is read from ~/.docker/config.json.
"""
import http.client
import ipaddress
import re
import socket
import urllib.error
import urllib.request
from functools import lru_cache
from pathlib import Path

from ai_guardian_remediation.telemetry.scrub import scrub_image_env, scrub_image_text

from . import docker_image_history as dih

DATA_DIR = Path(__file__).parent / "data"

DEFAULT_PLATFORM = "linux/amd64"


class ImageReadError(Exception):
    """The image could not be read. The message is safe to show to the user."""


class RegistryAuthRequired(ImageReadError):
    pass


# ---------------------------------------------------------------------------
# Reading the image
# ---------------------------------------------------------------------------


def _public_addresses(host: str, port: int | None = None) -> list:
    """Resolve the host and refuse it when any of its addresses is internal."""
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except OSError:
        raise ImageReadError("Cannot reach the registry.") from None
    for info in infos:
        ip = ipaddress.ip_address(info[4][0].split("%")[0])
        ip = getattr(ip, "ipv4_mapped", None) or ip  # ::ffff:10.0.0.1 is the address 10.0.0.1
        if not ip.is_global or ip.is_multicast:  # private, loopback, link-local, shared (100.64/10), reserved
            raise ImageReadError("The registry address is not allowed.")
    return infos


def _require_public_host(registry: str) -> None:
    """The image name decides which host is contacted, so refuse internal addresses."""
    if registry == dih.HUB:
        return
    _public_addresses(registry.rsplit(":", 1)[0] if re.search(r":\d+$", registry) else registry)


def _connect_public(host, port, timeout, source_address):
    """Connect to an address that was checked just now, so the name cannot resolve to another one
    between the check and the connection (DNS rebinding)."""
    error = None
    for _, _, _, _, address in _public_addresses(host, port):
        try:
            return socket.create_connection(address[:2], timeout, source_address)
        except OSError as e:
            error = e
    raise error or OSError("no address")


class _PublicHTTPConnection(http.client.HTTPConnection):
    def connect(self):
        self.sock = _connect_public(self.host, self.port, self.timeout, self.source_address)


class _PublicHTTPSConnection(http.client.HTTPSConnection):
    def connect(self):
        sock = _connect_public(self.host, self.port, self.timeout, self.source_address)
        self.sock = self._context.wrap_socket(sock, server_hostname=self.host)


class _PublicHTTPHandler(urllib.request.HTTPHandler):
    def http_open(self, req):
        return self.do_open(_PublicHTTPConnection, req)


class _PublicHTTPSHandler(urllib.request.HTTPSHandler):
    def https_open(self, req):
        return self.do_open(_PublicHTTPSConnection, req, context=self._context)


# Every request of the registry client, including the redirects it follows and the token endpoint a
# registry names, goes through the check above, not only the first host.
dih._OPENER = urllib.request.build_opener(dih._StripAuthRedirect, _PublicHTTPHandler, _PublicHTTPSHandler)


def _reference(name: str, tag: str | None, sha: str | None) -> str:
    return f"{name}@{sha}" if sha else f"{name}:{tag or 'latest'}"


def read_image_history(
    name: str,
    tag: str | None = None,
    sha: str | None = None,
    username: str | None = None,
    password: str | None = None,
    platform: str = DEFAULT_PLATFORM,
) -> dict:
    """Return the history (oldest first), environment, entrypoint, cmd and labels of an image.

    Blocking: call it from a thread. Raises ImageReadError (RegistryAuthRequired when the registry
    wants a login) with a message that can be shown to the user.
    """
    registry, repo, reference = dih.parse_image(_reference(name, tag, sha))
    _require_public_host(registry)
    # The login is sent to the registry the image name points to, whichever it is. Supplychain only sends
    # a login whose registry account matches that host (GetBirRegistryAuth). This service does not check
    # the host itself.
    try:
        reg = dih.Registry(registry, repo, username or None, password or None)
        manifest, headers = reg.get("manifests", reference, dih.MANIFEST_ACCEPT)
        if manifest.get("mediaType") in dih.INDEX_TYPES or "manifests" in manifest:
            entry = dih.pick_platform(manifest, platform)
            manifest, headers = reg.get("manifests", entry["digest"], dih.MANIFEST_ACCEPT)
        config, _ = reg.get("blobs", manifest["config"]["digest"])
    except urllib.error.HTTPError as e:
        if e.code in (401, 403):
            if username or password:
                raise RegistryAuthRequired(
                    "The registry rejected the saved credentials. They may be expired, wrong, "
                    "or without read access to this image."
                ) from None
            raise RegistryAuthRequired("The registry requires credentials.") from None
        if e.code == 404:
            raise ImageReadError("The image was not found in the registry.") from None
        raise ImageReadError(f"The registry returned an error ({e.code}).") from None
    except urllib.error.URLError:
        raise ImageReadError("Cannot reach the registry.") from None
    except SystemExit as e:  # the tool exits instead of raising
        raise ImageReadError(str(e.code) if e.code else "The image could not be read.") from None
    except (KeyError, ValueError):
        raise ImageReadError("The registry returned an image that could not be read.") from None

    container = config.get("config") or {}
    history = [
        {
            "created_by": scrub_image_text(entry.get("created_by", "")),
            "creates_layer": not entry.get("empty_layer", False),
        }
        for entry in config.get("history", [])
    ]
    return {
        "image": f"{registry}/{repo}{'@' if reference.startswith('sha256:') else ':'}{reference}",
        "manifest_digest": headers.get("Docker-Content-Digest"),
        "platform": {k: config.get(k) for k in ("os", "architecture", "variant")},
        "history": history,
        "env": scrub_image_env(container.get("Env")),
        "entrypoint": [scrub_image_text(str(v)) for v in container.get("Entrypoint") or []],
        "cmd": [scrub_image_text(str(v)) for v in container.get("Cmd") or []],
        "labels": {k: scrub_image_text(str(v)) for k, v in (container.get("Labels") or {}).items()},
        "working_dir": container.get("WorkingDir") or "",
        "user": container.get("User") or "",
    }


# ---------------------------------------------------------------------------
# Official open-source check: the only decision made by code
# ---------------------------------------------------------------------------


@lru_cache(maxsize=None)
def _open_source_names(registry: str) -> frozenset | None:
    """The names of the open-source list of a registry (data/<registry>.txt), or None if there is none."""
    path = DATA_DIR / f"{registry}.txt"
    if not path.is_file():
        return None
    return frozenset(
        line.strip().lower()
        for line in path.read_text().splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    )


def check_open_source(name: str) -> dict:
    """Is the image an official open-source image? Docker Hub only lets Docker publish under the "library" account,
    so that account is enough. The list of names is a second signal: when a "library" name is not in it, the list
    may be out of date, and the agent confirms the image on Docker Hub.

    docker.io/library/nginx -> official_open_source; docker.io/opsmx11/nginx -> not_official_open_source
    (a user's own image);
    a registry without a list -> unknown_registry.
    """
    registry, repo, _ = dih.parse_image(name)
    account, _, image_name = repo.rpartition("/")
    account = account or ("library" if registry == dih.HUB else "")
    names = _open_source_names(registry)
    in_list = bool(names) and image_name.lower() in names
    if names is None:
        result = "unknown_registry"
    else:
        result = "official_open_source" if account == "library" else "not_official_open_source"
    return {
        "registry": registry,
        "account": account,
        "name": image_name,
        "in_open_source_list": in_list,
        "list_available": names is not None,
        "result": result,
    }
