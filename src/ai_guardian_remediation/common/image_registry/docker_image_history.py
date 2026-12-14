#!/usr/bin/env python3
"""Show the history and layers of an image from Docker Hub or any OCI-compliant
registry, using only the registry HTTP API (no docker client, standard library
only).

Usage:
    python docker_image_history.py [image[:tag]] [--platform os/arch[/variant]]
                                   [--layer N] [--output FILE] [--extract-dir DIR]
                                   [--rootfs DIR]
                                   [-u USER [--password-stdin]] [--no-docker-config]
                                   [--insecure] [--json]

Authentication (optional; needed for private repos). Precedence:
  -u/env vars  >  ~/.docker/config.json (docker login)  >  anonymous
    export DOCKERHUB_USERNAME=me DOCKERHUB_TOKEN=dckr_pat_...      # Docker Hub only
    export REGISTRY_USERNAME=me REGISTRY_TOKEN=...                 # any registry
    echo "$TOKEN" | python docker_image_history.py ghcr.io/me/app:tag -u me --password-stdin

Other registries: just put the host in the image name.
    python docker_image_history.py ghcr.io/astral-sh/uv:latest
    python docker_image_history.py localhost:5000/app:1.0

Example:
    python docker_image_history.py python:3.13-slim
    python docker_image_history.py python:3.13-slim --platform linux/arm64
"""
import argparse
import base64
import getpass
import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import urllib.error
import urllib.parse
import urllib.request

HUB = "docker.io"                           # canonical name for Docker Hub
HUB_API = "https://registry-1.docker.io"    # where Docker Hub's registry API lives

MANIFEST_ACCEPT = ", ".join([
    "application/vnd.oci.image.index.v1+json",
    "application/vnd.docker.distribution.manifest.list.v2+json",
    "application/vnd.oci.image.manifest.v1+json",
    "application/vnd.docker.distribution.manifest.v2+json",
])
INDEX_TYPES = {
    "application/vnd.oci.image.index.v1+json",
    "application/vnd.docker.distribution.manifest.list.v2+json",
}


HUB_HOSTS = {"index.docker.io", "docker.io", "registry-1.docker.io",
             "registry.hub.docker.com"}
HUB_HELPER_URL = "https://index.docker.io/v1/"  # server name docker passes to helpers


def parse_image(ref):
    """Split an image reference into (registry, repository, reference).

    Follows Docker's rules: the first path component is a registry host only
    if it contains '.' or ':' or is 'localhost'; otherwise the image lives on
    Docker Hub, where single-name repos get the 'library/' prefix.

        'python:3.13-slim'            -> ('docker.io', 'library/python', '3.13-slim')
        'ghcr.io/org/app:1.0'         -> ('ghcr.io', 'org/app', '1.0')
        'localhost:5000/app'          -> ('localhost:5000', 'app', 'latest')
        'quay.io/a/b@sha256:...'      -> ('quay.io', 'a/b', 'sha256:...')
    """
    name, _, digest = ref.partition("@")
    tag = None
    if ":" in name.rsplit("/", 1)[-1]:        # a ':' after the last '/' is a tag, not a port
        name, tag = name.rsplit(":", 1)
    reference = digest or tag or "latest"

    first, sep, rest = name.partition("/")
    if sep and ("." in first or ":" in first or first == "localhost"):
        registry, repo = first.lower(), rest
    else:
        registry, repo = HUB, name
    if registry in HUB_HOSTS:
        registry = HUB
        if "/" not in repo:
            repo = "library/" + repo
    return registry, repo, reference


def _is_loopback(host):
    name = urllib.parse.urlsplit("//" + host).hostname or ""
    return name == "localhost" or name == "::1" or name.startswith("127.")


def _config_key_matches(key, registry):
    """Does a config.json registry key (URL or host[:port], maybe with a path)
    refer to `registry`? Exact host match only, never a suffix match."""
    host = key.split("://", 1)[-1].split("/", 1)[0].lower()
    return host in HUB_HOSTS if registry == HUB else host == registry


def docker_config_credentials(registry=HUB):
    """Look up credentials for `registry` the way `docker login` stores them.

    Reads $DOCKER_CONFIG/config.json (default ~/.docker/config.json):
      * credHelpers / credsStore -> runs `docker-credential-<name> get`
      * auths[<registry key>].auth -> base64 "user:password"
    Returns (username, password, description) or None. Never prints secrets.
    """
    cfg_dir = os.environ.get("DOCKER_CONFIG") or os.path.expanduser("~/.docker")
    path = os.path.join(cfg_dir, "config.json")
    try:
        with open(path) as f:
            cfg = json.load(f)
    except FileNotFoundError:
        return None
    except (OSError, ValueError) as e:
        print(f"warning: cannot read {path}: {e}", file=sys.stderr)
        return None

    # 1. Credential helper (per-registry first, then the global store).
    helper = next((v for k, v in (cfg.get("credHelpers") or {}).items()
                   if _config_key_matches(k, registry)), None) or cfg.get("credsStore")
    if helper:
        try:
            # docker's helper protocol: the server address goes in on stdin
            res = subprocess.run([f"docker-credential-{helper}", "get"],
                                 input=HUB_HELPER_URL if registry == HUB else registry,
                                 capture_output=True, text=True, timeout=30)
            if res.returncode == 0:
                data = json.loads(res.stdout)
                user, secret = data.get("Username"), data.get("Secret")
                if user == "<token>":  # OAuth identity token, not usable with Basic auth
                    print("warning: Docker Hub login in the credential store is an "
                          "identity token (browser/SSO login); use an access token "
                          "via -u/--password-stdin instead.", file=sys.stderr)
                elif user and secret:
                    return user, secret, f"{path} via docker-credential-{helper}"
            # non-zero exit = "credentials not found": fall through to `auths`
        except FileNotFoundError:
            print(f"warning: credential helper docker-credential-{helper} "
                  f"not found in PATH", file=sys.stderr)
        except (subprocess.SubprocessError, ValueError, OSError) as e:
            print(f"warning: credential helper docker-credential-{helper} "
                  f"failed: {e}", file=sys.stderr)

    # 2. Inline base64 credentials written by `docker login` without a helper.
    for key, entry in (cfg.get("auths") or {}).items():
        if not _config_key_matches(key, registry) or not isinstance(entry, dict):
            continue
        if entry.get("auth"):
            try:
                user, _, pw = base64.b64decode(entry["auth"]).decode().partition(":")
            except (ValueError, UnicodeDecodeError):
                continue
            if user and pw:
                return user, pw, f"{path} (auths)"
        elif entry.get("username") and entry.get("password"):
            return entry["username"], entry["password"], f"{path} (auths)"
    return None


class _StripAuthRedirect(urllib.request.HTTPRedirectHandler):
    """Drop the Authorization header when a redirect leaves the original host
    (e.g. blob downloads redirected to a CDN), so tokens aren't leaked."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        new = super().redirect_request(req, fp, code, msg, headers, newurl)
        if new is not None and \
                urllib.parse.urlsplit(newurl).netloc != urllib.parse.urlsplit(req.full_url).netloc:
            new.remove_header("Authorization")
        return new


_OPENER = urllib.request.build_opener(_StripAuthRedirect)


MAX_RESPONSE_BYTES = 16 << 20   # a manifest or image config is far smaller than this


def read_limited(resp):
    """Read a response body, refusing one larger than MAX_RESPONSE_BYTES."""
    body = resp.read(MAX_RESPONSE_BYTES + 1)
    if len(body) > MAX_RESPONSE_BYTES:
        raise SystemExit("The registry response is too large.")
    return body


def http_get(url, headers=None):
    req = urllib.request.Request(url, headers=headers or {})
    with _OPENER.open(req, timeout=30) as resp:
        return read_limited(resp), resp.headers


def parse_challenge(header):
    """Parse a WWW-Authenticate header into (scheme_lowercase, {param: value}).

        Bearer realm="https://auth.example/token",service="registry"
    """
    scheme, _, rest = (header or "").strip().partition(" ")
    params = {m.group(1).lower(): m.group(2) if m.group(2) is not None else m.group(3)
              for m in re.finditer(r'(\w+)=(?:"([^"]*)"|([^\s,]+))', rest)}
    return scheme.lower(), params


class Registry:
    """Minimal client for any OCI distribution-spec registry.

    Auth follows the standard challenge flow: ping /v2/, and if the registry
    answers 401 read WWW-Authenticate:
      * Bearer -> fetch a token from the advertised realm (credentials, if
                  any, go only to that realm), send it as a Bearer header
      * Basic  -> send the credentials directly to the registry
    No challenge means the registry is open and nothing is sent.
    """

    def __init__(self, registry, repo, username=None, password=None, insecure=False):
        self.registry, self.repo = registry, repo
        self.username, self.password = username, password
        self.token = self.basic = None
        self.base, self._challenge = self._discover(insecure)
        self._authenticate()

    # ---- connection / auth -------------------------------------------------
    def _discover(self, insecure):
        """Find the API base URL and the auth challenge (if any)."""
        if self.registry == HUB:
            bases = [HUB_API]
        elif insecure:
            bases = [f"http://{self.registry}"]
        else:
            bases = [f"https://{self.registry}"]
            if _is_loopback(self.registry):   # local test registries are often plain HTTP
                bases.append(f"http://{self.registry}")
        last = None
        for base in bases:
            try:
                with _OPENER.open(urllib.request.Request(f"{base}/v2/"), timeout=30):
                    return base, None                       # open registry
            except urllib.error.HTTPError as e:
                if e.code == 401:
                    return base, e.headers.get("WWW-Authenticate", "")
                raise
            except urllib.error.URLError as e:              # unreachable / TLS failure
                last = e
        raise last

    def _authenticate(self):
        self.token = self.basic = None
        if not self._challenge:
            return
        scheme, params = parse_challenge(self._challenge)
        if scheme == "basic":
            if self.username:
                self.basic = base64.b64encode(
                    f"{self.username}:{self.password}".encode()).decode()
        elif scheme == "bearer" and "realm" in params:
            realm = params["realm"]
            if self.username and not (realm.startswith("https://") or
                                      (realm.startswith("http://") and self.base.startswith("http://"))):
                raise SystemExit(f"Refusing to send credentials to insecure token "
                                 f"endpoint {realm!r} advertised by {self.registry}")
            query = {"scope": f"repository:{self.repo}:pull"}
            if params.get("service"):
                query["service"] = params["service"]
            url = realm + ("&" if "?" in realm else "?") + urllib.parse.urlencode(query)
            headers = {}
            if self.username:
                basic = base64.b64encode(f"{self.username}:{self.password}".encode()).decode()
                headers["Authorization"] = f"Basic {basic}"
            body, _ = http_get(url, headers)
            data = json.loads(body)
            self.token = data.get("token") or data.get("access_token")

    def _auth_headers(self):
        if self.token:
            return {"Authorization": f"Bearer {self.token}"}
        if self.basic:
            return {"Authorization": f"Basic {self.basic}"}
        return {}

    def _open(self, url, headers=None):
        """GET `url` with auth. On a 401 carrying a Bearer challenge (expired
        token, or a repo that needs a token after all) re-authenticate once."""
        for attempt in (0, 1):
            req = urllib.request.Request(url, headers={**(headers or {}), **self._auth_headers()})
            try:
                return _OPENER.open(req, timeout=60)
            except urllib.error.HTTPError as e:
                challenge = e.headers.get("WWW-Authenticate", "") if e.headers else ""
                if e.code != 401 or attempt or parse_challenge(challenge)[0] != "bearer":
                    raise
                self._challenge = challenge
                self._authenticate()

    # ---- API ---------------------------------------------------------------
    def open_blob(self, digest):
        """Open a blob as a streaming response (follows the CDN redirect)."""
        return self._open(f"{self.base}/v2/{self.repo}/blobs/{digest}")

    def get(self, kind, ref, accept="*/*"):
        with self._open(f"{self.base}/v2/{self.repo}/{kind}/{ref}", {"Accept": accept}) as resp:
            body, headers = read_limited(resp), resp.headers
        if kind == "manifests" and not headers.get("Docker-Content-Digest"):
            # optional in the spec; the digest of the exact bytes served is the same value
            headers["Docker-Content-Digest"] = "sha256:" + hashlib.sha256(body).hexdigest()
        return json.loads(body), headers


def pick_platform(index, platform):
    parts = platform.split("/")
    want_os, want_arch = parts[0], parts[1]
    want_variant = parts[2] if len(parts) > 2 else None
    for m in index["manifests"]:
        p = m.get("platform", {})
        if p.get("os") == want_os and p.get("architecture") == want_arch \
                and (want_variant is None or p.get("variant") == want_variant):
            return m
    avail = sorted({
        "/".join(filter(None, (m["platform"].get("os"),
                               m["platform"].get("architecture"),
                               m["platform"].get("variant"))))
        for m in index["manifests"] if "platform" in m})
    raise SystemExit(f"Platform {platform} not found. Available: {', '.join(avail)}")


def human(n):
    for unit in ("B", "kB", "MB", "GB"):
        if n < 1000 or unit == "GB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1000


def make_extract_filter(dest):
    """tarfile filter for untrusted layers: the stdlib 'data' filter, except
    that symlinks are created verbatim whatever they point at (absolute links
    and chains of them are normal inside images, e.g. /etc/alternatives/...;
    the stdlib filter would reject them). Only the link's own location must
    stay inside `dest`. Writes *through* such a link are still refused,
    because the 'data' filter checks every later member's resolved path."""
    dest = os.path.realpath(dest)

    def layer_filter(member, path):
        if member.issym():
            parent = os.path.realpath(os.path.dirname(os.path.join(dest, member.name)))
            if os.path.commonpath([dest, parent]) != dest or os.path.isabs(member.name):
                raise tarfile.OutsideDestinationError(member, parent)
            return member.replace(mode=0o777, uid=0, gid=0, uname="", gname="", deep=False)
        return tarfile.data_filter(member, path)

    return layer_filter


ENTRY_TYPES = {tarfile.REGTYPE: "file", tarfile.AREGTYPE: "file",
               tarfile.DIRTYPE: "dir", tarfile.SYMTYPE: "symlink",
               tarfile.LNKTYPE: "hardlink", tarfile.CHRTYPE: "char",
               tarfile.BLKTYPE: "block", tarfile.FIFOTYPE: "fifo"}
KIND_CHARS = {"file": "-", "dir": "d", "symlink": "l", "hardlink": "h",
              "char": "c", "block": "b", "fifo": "p", "other": "?"}


def format_entry(e):
    """One `ls -l`-style text line for a file entry dict."""
    name = e["path"]
    if e["type"] == "symlink":
        name += f" -> {e['link_target']}"
    elif e["type"] == "hardlink":
        name += f" => {e['link_target']}"
    if e["whiteout"]:  # OCI whiteout: file deleted in this layer
        name += "   (whiteout: deletes lower-layer entry)"
    perms = stat.filemode(int(e["mode"], 8))[1:]
    return f"{KIND_CHARS[e['type']]}{perms} {e['size']:>10}  {name}"


def list_layer_files(reg, layer, on_entry=None, extract_dir=None):
    """Stream a layer blob; call `on_entry(entry_dict)` for every member and/or
    extract its files into `extract_dir`.

    An entry is {"type", "mode" (octal str), "size", "path", "link_target",
    "whiteout"}. The tarball is read as a stream (never saved whole or held in
    memory). Returns (file_count, total_uncompressed_bytes, skipped) where
    `skipped` is a list of (path, reason) for members that were refused.
    """
    layer_filter = make_extract_filter(extract_dir) if extract_dir else None
    skipped = []
    if "zstd" in layer["mediaType"]:
        raise SystemExit("zstd-compressed layers are not supported by the "
                         "Python standard library before 3.14.")
    count = total = 0
    with reg.open_blob(layer["digest"]) as resp, \
            tarfile.open(fileobj=resp, mode="r|*") as tar:  # "r|*" = streamed, auto-detect gzip
        for m in tar:
            if on_entry is not None:
                on_entry({
                    "type": ENTRY_TYPES.get(m.type, "other"),
                    "mode": f"{m.mode & 0o7777:04o}",
                    "size": m.size,
                    "path": m.name,
                    "link_target": m.linkname if (m.issym() or m.islnk()) else None,
                    "whiteout": m.name.rsplit("/", 1)[-1].startswith(".wh."),
                })
            count += 1
            total += m.size if m.isreg() else 0
            if extract_dir:
                try:
                    tar.extract(m, extract_dir, filter=layer_filter)
                except (tarfile.FilterError, OSError) as e:
                    # device nodes, FIFOs, paths escaping the directory, ...
                    skipped.append((m.name, type(e).__name__))
    return count, total, skipped


WH_PREFIX = ".wh."
WH_OPAQUE = ".wh..wh..opq"


def _remove(path):
    if os.path.isdir(path) and not os.path.islink(path):
        shutil.rmtree(path)
    elif os.path.lexists(path):
        os.unlink(path)


def resolve_in_root(root, path):
    """Resolve `path` (inside `root`) following symlinks as if `root` were "/",
    so absolute or ../ links can never point outside the rootfs."""
    parts = os.path.relpath(path, root).split(os.sep)
    resolved, links = [], 0
    while parts:
        p = parts.pop(0)
        if p in ("", "."):
            continue
        if p == "..":
            if resolved:
                resolved.pop()
            continue
        cur = os.path.join(root, *resolved, p)
        if os.path.islink(cur):
            links += 1
            if links > 40:
                raise OSError(f"too many symlinks resolving {path}")
            target = os.readlink(cur)
            if target.startswith("/"):
                resolved = []
            parts = target.split("/") + parts
        else:
            resolved.append(p)
    return os.path.join(root, *resolved)


def merge_layer(src, dst, root, stats):
    """Apply the extracted layer tree `src` onto the rootfs directory `dst`
    using OCI/Docker layer semantics:
      * `.wh.NAME`      -> delete NAME from the lower layers
      * `.wh..wh..opq`  -> opaque dir: hide everything lower layers put in it
      * anything else   -> add/replace (dirs merge, other types replace)
    """
    names = os.listdir(src)
    if WH_OPAQUE in names:
        for child in os.listdir(dst):
            _remove(os.path.join(dst, child))
            stats["removed"] += 1
        stats["opaque"] += 1
    for n in names:                      # whiteouts first, then additions
        if n.startswith(WH_PREFIX) and n != WH_OPAQUE:
            target = os.path.join(dst, n[len(WH_PREFIX):])
            if os.path.lexists(target):
                _remove(target)
                stats["removed"] += 1
            stats["whiteouts"] += 1
    for n in names:
        if n.startswith(WH_PREFIX):
            continue
        s, d = os.path.join(src, n), os.path.join(dst, n)
        if os.path.isdir(s) and not os.path.islink(s):
            if os.path.islink(d):        # symlink in lower layer: follow it, rootfs-confined
                real = resolve_in_root(root, d)
                if os.path.isdir(real):
                    d = real
                else:
                    _remove(d)
            elif os.path.lexists(d) and not os.path.isdir(d):
                _remove(d)
            os.makedirs(d, exist_ok=True)
            os.chmod(d, stat.S_IMODE(os.lstat(s).st_mode))
            merge_layer(s, d, root, stats)
        else:
            _remove(d)
            os.rename(s, d)
            stats["added"] += 1


def build_rootfs(reg, layers, rootfs, log=print):
    """Download every layer in order and merge them into `rootfs`.

    Progress goes to `log`. Returns a dict describing what was done.
    """
    rootfs = os.path.abspath(rootfs)
    os.makedirs(rootfs, exist_ok=True)
    staging_parent = os.path.dirname(rootfs)  # same filesystem => cheap os.rename
    applied = []
    for i, layer in enumerate(layers, 1):
        log(f"[{i}/{len(layers)}] {layer['digest'][:19]}… "
            f"({human(layer['size'])}) downloading + applying")
        staging = tempfile.mkdtemp(prefix=".layer-staging-", dir=staging_parent)
        try:
            _, _, skipped = list_layer_files(reg, layer, None, staging)
            stats = dict(added=0, removed=0, whiteouts=0, opaque=0)
            merge_layer(staging, rootfs, rootfs, stats)
        finally:
            shutil.rmtree(staging, ignore_errors=True)
        log(f"      +{stats['added']} entries, {stats['whiteouts']} whiteouts, "
            f"{stats['opaque']} opaque dirs ({stats['removed']} lower entries removed)")
        for name, reason in skipped:
            log(f"      skipped {name}: {reason}")
        applied.append({"index": i, "digest": layer["digest"], **stats,
                        "skipped": [{"path": n, "reason": r} for n, r in skipped]})
    count = sum(len(d) + len(f) for _, d, f in os.walk(rootfs))
    log(f"\nRootfs ready at {rootfs} ({count} entries)")
    return {"path": rootfs, "entries": count, "layers": applied}


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("image", nargs="?", default="python:3.13-slim")
    ap.add_argument("--platform", default="linux/amd64",
                    help="os/arch[/variant] to pick from multi-arch images "
                         "(default: %(default)s)")
    ap.add_argument("--layer", type=int, metavar="N",
                    help="download layer N (1 = base, as numbered above) and list its files")
    ap.add_argument("--output", metavar="FILE",
                    help="write the file listing to FILE instead of stdout")
    ap.add_argument("--extract-dir", metavar="DIR",
                    help="extract the files of --layer N into DIR (must be new or "
                         "empty). Unless --output is given, the listing is not printed.")
    ap.add_argument("--rootfs", metavar="DIR",
                    help="download ALL layers and merge them into DIR (must be new or "
                         "empty), applying whiteouts, to form the image's root filesystem")
    ap.add_argument("-u", "--username", metavar="USER",
                    help="registry username for private repos / higher rate limits "
                         "(or env REGISTRY_USERNAME; DOCKERHUB_USERNAME for Docker Hub only)")
    ap.add_argument("--password-stdin", action="store_true",
                    help="read the password or access token from stdin")
    ap.add_argument("--no-docker-config", action="store_true",
                    help="don't look for credentials in ~/.docker/config.json")
    ap.add_argument("--insecure", action="store_true",
                    help="talk plain HTTP to the registry (local test registries; "
                         "localhost/127.x fall back to HTTP automatically)")
    ap.add_argument("--json", action="store_true",
                    help="print one JSON document to stdout instead of text "
                         "(progress messages go to stderr)")
    args = ap.parse_args()
    registry, repo, reference = parse_image(args.image)

    # DOCKERHUB_* variables are only honoured for Docker Hub, so a Hub token in
    # your environment is never sent to some other registry.
    def from_env(*names):
        return next((os.environ[n] for n in names if os.environ.get(n)), None)

    hub_only = registry == HUB
    args.username = args.username or from_env(
        "REGISTRY_USERNAME", *(["DOCKERHUB_USERNAME"] if hub_only else []))
    password = None
    if args.username:
        # Never accept the secret as an argument: it would show up in `ps` and shell history.
        if args.password_stdin:
            password = sys.stdin.readline().rstrip("\r\n")
        else:
            password = from_env("REGISTRY_TOKEN", "REGISTRY_PASSWORD",
                                *(["DOCKERHUB_TOKEN", "DOCKERHUB_PASSWORD"] if hub_only else []))
        if not password:
            if sys.stdin.isatty():
                password = getpass.getpass(
                    f"Password/token for {args.username} on {registry}: ")
            else:
                ap.error("no password: use --password-stdin or set REGISTRY_TOKEN"
                         + (" (or DOCKERHUB_TOKEN)" if hub_only else ""))
    elif args.password_stdin:
        ap.error("--password-stdin requires --username")
    source = "command line/environment" if args.username else None
    if not args.username and not args.no_docker_config:
        found = docker_config_credentials(registry)
        if found:
            args.username, password, source = found
            print(f"Using {registry} credentials for '{args.username}' from {source}",
                  file=sys.stderr)
    if args.extract_dir and args.layer is None:
        ap.error("--extract-dir requires --layer")
    if args.output and args.layer is None:
        ap.error("--output requires --layer")
    if args.rootfs and (args.layer is not None or args.extract_dir):
        ap.error("--rootfs cannot be combined with --layer/--extract-dir")
    for opt, d in (("--extract-dir", args.extract_dir), ("--rootfs", args.rootfs)):
        if d and os.path.exists(d) and (not os.path.isdir(d) or os.listdir(d)):
            ap.error(f"{opt} {d!r} exists and is not an empty directory")

    try:
        reg = Registry(registry, repo, args.username, password, args.insecure)
        manifest, headers = reg.get("manifests", reference, MANIFEST_ACCEPT)

        # Multi-arch image: resolve the platform-specific manifest.
        if manifest.get("mediaType") in INDEX_TYPES or "manifests" in manifest:
            entry = pick_platform(manifest, args.platform)
            manifest, headers = reg.get("manifests", entry["digest"], MANIFEST_ACCEPT)

        config_digest = manifest["config"]["digest"]
        config, _ = reg.get("blobs", config_digest)
    except urllib.error.HTTPError as e:
        hint = ""
        if e.code == 401:
            hint = (f" - invalid credentials (from {source})" if args.username else
                    " - authentication required; pass --username and a password/token")
        elif e.code in (403, 404):
            hint = " - image not found, or no access" + \
                   ("" if args.username else " (private repos need --username)")
        raise SystemExit(f"Registry error {e.code} for {args.image}: {e.reason}{hint}")
    except urllib.error.URLError as e:
        raise SystemExit(f"Cannot reach registry {registry}: {e.reason}")

    layers = manifest["layers"]            # compressed blobs, base first
    diff_ids = config["rootfs"]["diff_ids"]  # uncompressed digests, same order
    history = config.get("history", [])

    layer_info = [{"index": i, "digest": l["digest"], "size": l["size"],
                   "media_type": l["mediaType"], "diff_id": diff_ids[i - 1]}
                  for i, l in enumerate(layers, 1)]

    # History is in build order (oldest first). Entries with empty_layer=true have
    # no filesystem layer; the rest map one-to-one, in order, onto the manifest layers.
    history_info, n_layers = [], 0
    for h in history:
        empty = bool(h.get("empty_layer"))
        idx = None
        if not empty:
            n_layers += 1
            idx = n_layers
        history_info.append({
            "created": h.get("created"),
            "created_by": h.get("created_by", ""),
            "comment": h.get("comment"),
            "empty_layer": empty,
            "layer_index": idx,
            "layer_digest": layers[idx - 1]["digest"] if idx else None,
            "size": layers[idx - 1]["size"] if idx else 0,
        })

    total_size = sum(l["size"] for l in layers)
    result = {
        "image": args.image,
        "registry": registry,
        "repository": repo,
        "reference": reference,
        "manifest_digest": headers.get("Docker-Content-Digest"),
        "config_digest": config_digest,
        "platform": {"os": config.get("os"),
                     "architecture": config.get("architecture"),
                     "variant": config.get("variant")},
        "created": config.get("created"),
        "compressed_size": total_size,
        "layers": layer_info,                  # base first
        "history": history_info,               # oldest first
    }
    # With --json, stdout carries only the JSON document; progress goes to stderr.
    if args.json:
        def log(msg):
            print(msg, file=sys.stderr, flush=True)
    else:
        def log(msg):
            print(msg, flush=True)

    if not args.json:
        print(f"Image:        {args.image}")
        print(f"Manifest:     {result['manifest_digest'] or '?'}")
        print(f"Config:       {config_digest}")
        print(f"Platform:     {config.get('os')}/{config.get('architecture')}")
        print(f"Created:      {config.get('created')}")
        print(f"Layers:       {len(layers)}  (total compressed {human(total_size)})")

        print("\n=== LAYERS (base -> top) ===")
        for l in layer_info:
            print(f"{l['index']:>2}. {l['digest']}  {human(l['size']):>9}  "
                  f"[{l['media_type'].rsplit('/', 1)[-1]}]")
            print(f"    diff_id: {l['diff_id']}")

        # newest first, like `docker history`
        print("\n=== HISTORY (newest -> oldest) ===")
        for h in reversed(history_info):
            cmd = " ".join(h["created_by"].replace("/bin/sh -c #(nop) ", "").split())
            layer_id = h["layer_digest"][7:19] if h["layer_digest"] else "<empty>"
            print(f"{(h['created'] or '')[:19]}  {layer_id:<12}  {human(h['size']):>9}  "
                  f"{cmd[:110]}{'…' if len(cmd) > 110 else ''}")

    # ---- Optional: merged root filesystem ----
    if args.rootfs:
        if not args.json:
            print("\n=== BUILDING ROOTFS ===", flush=True)
        try:
            result["rootfs"] = build_rootfs(reg, layers, args.rootfs, log)
        except urllib.error.HTTPError as e:
            raise SystemExit(f"Failed to download layer: {e.code} {e.reason}")

    # ---- Optional: file listing of one layer ----
    if args.layer is not None:
        if not 1 <= args.layer <= len(layers):
            raise SystemExit(f"--layer must be between 1 and {len(layers)}")
        layer = layers[args.layer - 1]
        if not args.json:
            print(f"\n=== FILES IN LAYER {args.layer} ({layer['digest'][:19]}…, "
                  f"{human(layer['size'])} compressed) ===", flush=True)
        if args.extract_dir:
            os.makedirs(args.extract_dir, exist_ok=True)

        # Where each entry goes: JSON mode collects them (unless we're only
        # extracting); text mode prints them to the --output file or stdout.
        entries = []
        keep = args.json and bool(args.output or not args.extract_dir)
        file_out = open(args.output, "w") if args.output and not args.json else None
        text_sink = file_out or (None if args.extract_dir else sys.stdout)

        def on_entry(e):
            if keep:
                entries.append(e)
            elif not args.json and text_sink is not None:
                print(format_entry(e), file=text_sink)

        try:
            count, total, skipped = list_layer_files(reg, layer, on_entry, args.extract_dir)
        except urllib.error.HTTPError as e:
            raise SystemExit(f"Failed to download layer: {e.code} {e.reason}")
        finally:
            if file_out:
                file_out.close()

        if args.json:
            info = {"index": args.layer, "digest": layer["digest"], "size": layer["size"],
                    "entries": count, "uncompressed_size": total}
            if args.output:
                with open(args.output, "w") as f:
                    json.dump(entries, f, indent=2)
                    f.write("\n")
                info["listing_file"] = os.path.abspath(args.output)
            elif not args.extract_dir:
                info["files"] = entries
            if args.extract_dir:
                info["extracted_to"] = os.path.abspath(args.extract_dir)
                info["skipped"] = [{"path": n, "reason": r} for n, r in skipped]
            result["layer"] = info
        else:
            if args.output:
                print(f"Wrote listing to {args.output}")
            print(f"\n{count} entries, {human(total)} uncompressed file data")
            if args.extract_dir:
                print(f"Extracted {count - len(skipped)} entries to {args.extract_dir}")
                for name, reason in skipped:
                    print(f"  skipped {name}: {reason}")

    if args.json:
        json.dump(result, sys.stdout, indent=2)
        sys.stdout.write("\n")


if __name__ == "__main__":
    main()
