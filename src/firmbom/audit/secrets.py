"""Secrets in file contents: fixed-format tokens, JWTs, JWT signing secrets and passwords in configuration.

Findings go to scan.json ``secrets``. Each one carries the kind (``api_token``, ``signing_secret`` or
``password``), the file, the line (text) or the offset (binary), a short description and a fingerprint: the
first 12 hex digits of the SHA-256 of the value. A value is never output, nor any substring of it.

Token formats are matched by their published prefix and shape, with a format check (JWT header decodes to a JSON
object with an ``alg``; example values that carry ``EXAMPLE`` are placeholders). Generic assignments are matched
only in text files, by key name (password, passphrase, pwd, psk, secret, token, api key, uci ``option key``,
.netrc, chap-secrets, pap-secrets, rsyncd.secrets); a value must pass the placeholder and reference rules
(``changeme``, ``<password>``, ``${VAR}``, ``****``, values equal to the key, paths, URLs). Public certificates are
not secrets and are never reported here.

Bounded: each file is scanned up to SCAN_BYTES; larger files are reported as partially scanned. Deterministic.
"""

from __future__ import annotations

import base64
import bisect
import functools
import hashlib
import json
import re
import zlib
from typing import Any

SCAN_BYTES = 4 << 20
MAX_FINDINGS = 5000
SKIP_EXT = re.compile(r"\.(?:mp4|mkv|mov|mp3|ogg|jpe?g|png|gif|ttf|otf|woff2?|pdf)$", re.I)

# Token rules as data. Each rule: a published prefix and shape (``pattern``), the finding kind, a description and
# its reference (the public rule source the shape is taken from; gitleaks' default ruleset ids, or the provider's
# documentation). ``check`` is an optional validator over the matched value: it may return False (not a token of
# that format: dropped) or True/None (kept; True means the format's own checksum verified).
# Matches are over latin-1 text, so the patterns are ASCII.
_B62 = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"


def _base62(n: int, width: int) -> str:
    s = ""
    while n:
        n, r = divmod(n, 62)
        s = _B62[r] + s
    return s.rjust(width, "0")


def _github_crc(value: str) -> bool | None:
    """GitHub's new token format (2021): ``<prefix>_`` + 30 random characters + the base62 CRC32 of those 30,
    left-padded to 6. The legacy format has the same length with no checksum, so a mismatch is not dropped:
    the token is kept without the verified mark."""
    body = value.split("_", 1)[1]
    return _base62(zlib.crc32(body[:30].encode("latin-1")), 6) == body[30:] or None


TOKEN_RULES: list[dict[str, Any]] = [
    {"id": "github-token", "kind": "api_token", "description": "GitHub token",
     "pattern": r"(?<![A-Za-z0-9_])gh[pousr]_[A-Za-z0-9]{36}(?![A-Za-z0-9])",
     "source": "gitleaks github-pat / github-oauth; GitHub token format (2021 CRC32 checksum)",
     "check": _github_crc},
    {"id": "github-fine-grained", "kind": "api_token", "description": "GitHub fine-grained token",
     "pattern": r"(?<![A-Za-z0-9_])github_pat_[A-Za-z0-9_]{82}(?![A-Za-z0-9_])",
     "source": "gitleaks github-fine-grained-pat"},
    {"id": "gitlab-pat", "kind": "api_token", "description": "GitLab personal access token",
     "pattern": r"(?<![A-Za-z0-9_\-])glpat-[A-Za-z0-9_\-]{20}(?![A-Za-z0-9_\-])",
     "source": "gitleaks gitlab-pat"},
    {"id": "slack-token", "kind": "api_token", "description": "Slack token",
     "pattern": r"(?<![A-Za-z0-9_\-])xox[abposr]-(?:[0-9]+-){1,4}[A-Za-z0-9]{10,64}(?![A-Za-z0-9])",
     "source": "gitleaks slack-access-token"},
    {"id": "slack-webhook", "kind": "api_token", "description": "Slack incoming webhook URL",
     "pattern": r"https://hooks\.slack\.com/services/T[A-Z0-9]{8,12}/B[A-Z0-9]{8,12}/[A-Za-z0-9]{24}",
     "source": "gitleaks slack-webhook-url; Slack incoming webhook URL format"},
    {"id": "stripe-secret", "kind": "api_token", "description": "Stripe secret key",
     "pattern": r"(?<![A-Za-z0-9_])(?:sk|rk)_(?:live|test)_[0-9A-Za-z]{24,99}(?![0-9A-Za-z])",
     "source": "gitleaks stripe-access-token"},
    {"id": "google-api-key", "kind": "api_token", "description": "Google API key",
     "pattern": r"(?<![A-Za-z0-9_\-])AIza[0-9A-Za-z_\-]{35}(?![A-Za-z0-9_\-])",
     "source": "gitleaks gcp-api-key"},
    {"id": "npm-token", "kind": "api_token", "description": "npm access token",
     "pattern": r"(?<![A-Za-z0-9_])npm_[A-Za-z0-9]{36}(?![A-Za-z0-9])",
     "source": "gitleaks npm-access-token"},
    {"id": "pypi-token", "kind": "api_token", "description": "PyPI API token",
     "pattern": r"(?<![A-Za-z0-9_\-])pypi-AgEIcHlwaS5vcmc[A-Za-z0-9_\-]{50,1000}(?![A-Za-z0-9_\-])",
     "source": "gitleaks pypi-upload-token; PyPI API token format (macaroon prefix)"},
    {"id": "sendgrid-key", "kind": "api_token", "description": "SendGrid API key",
     "pattern": r"(?<![A-Za-z0-9_])SG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43}(?![A-Za-z0-9_\-])",
     "source": "gitleaks sendgrid-api-token"},
    {"id": "twilio-api-key", "kind": "api_token", "description": "Twilio API key SID",
     "pattern": r"(?<![A-Za-z0-9])SK[0-9a-fA-F]{32}(?![A-Za-z0-9])",
     "source": "gitleaks twilio-api-key"},
    {"id": "digitalocean-token", "kind": "api_token", "description": "DigitalOcean personal access token",
     "pattern": r"(?<![A-Za-z0-9_])dop_v1_[a-f0-9]{64}(?![a-f0-9])",
     "source": "gitleaks digitalocean-pat; DigitalOcean API token format (dop_v1_)"},
    {"id": "shopify-token", "kind": "api_token", "description": "Shopify access token",
     "pattern": r"(?<![A-Za-z0-9_])shp(?:at|ca|pa|ss)_[a-fA-F0-9]{32}(?![A-Za-z0-9])",
     "source": "gitleaks shopify-access-token; Shopify app token prefixes"},
    {"id": "azure-storage-key", "kind": "api_token", "description": "Azure storage account key (connection string)",
     "pattern": r"AccountKey=[A-Za-z0-9+/]{86}==",
     "source": "trufflehog AzureStorage detector (88-character base64 account key)"},
    {"id": "jwt", "kind": "api_token", "description": "JSON Web Token",
     "pattern": r"(?<![A-Za-z0-9_\-])eyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}",
     "source": "gitleaks jwt; JWT header decodes to a JSON object with alg"},
]
# (regex, kind, description) per rule, the shape the scanner loop reads
TOKEN_FORMATS: list[tuple[re.Pattern[str], str, str]] = [
    (re.compile(r["pattern"]), r["kind"], r["description"]) for r in TOKEN_RULES
]
# Literals every match of a rule contains: a file holding none of them is not searched with the rule's pattern (whose
# look-behind makes each of the file's positions a trial; on a 4 MiB binary that is most of the scan's cost).
TOKEN_NEEDLES: dict[str, tuple[str, ...]] = {
    "github-token": ("ghp_", "gho_", "ghu_", "ghs_", "ghr_"), "github-fine-grained": ("github_pat_",),
    "gitlab-pat": ("glpat-",), "slack-token": ("xox",), "slack-webhook": ("hooks.slack.com",),
    "stripe-secret": ("sk_live_", "sk_test_", "rk_live_", "rk_test_"), "google-api-key": ("AIza",),
    "npm-token": ("npm_",), "pypi-token": ("pypi-AgEIcHlwaS5vcmc",), "sendgrid-key": ("SG.",), "twilio-api-key": ("SK",),
    "digitalocean-token": ("dop_v1_",), "shopify-token": ("shpat_", "shpca_", "shppa_", "shpss_"),
    "azure-storage-key": ("AccountKey=",), "jwt": ("eyJ",),
}
AWS_ID = re.compile(r"(?<![A-Za-z0-9])(?:AKIA|ASIA)[A-Z0-9]{16}(?![A-Za-z0-9])")
AWS_SECRET_VALUE = re.compile(r"[A-Za-z0-9/+=]{40}")

ASSIGN_RE = re.compile(
    r"""(?<![A-Za-z0-9_.\-])([A-Za-z_][A-Za-z0-9_.\-]{0,63})["']?\s*(?:=|:(?=\s*["']?[^\s/]))\s*"""
    r"""(?:"([^"]*)"|'([^']*)'|([^\s"'<>;,]*))""")
UCI_RE = re.compile(r"""^\s*option\s+([A-Za-z_][\w\-]*)\s+(?:"([^"]*)"|'([^']*)'|(\S+))""")
XML_RE = re.compile(r"<([A-Za-z_][\w.\-]*)>\s*([^<\s][^<]*?)\s*</\1>")
NETRC_RE = re.compile(r"(?:^|\s)password\s+([^\s\"']+)")
NETRC_CONTEXT = re.compile(r"(?:^|\s)machine\s+\S+")  # a netrc file names its machines
PGPASS_RE = re.compile(r"[^:\s]+:(?:[0-9]+|\*):[^:]*:[^:]*:([^:\s]+)")  # host:port:database:user:password
SNMP_USER_RE = re.compile(r"createUser\s+\S+\s+\S+\s+(\S+)(?:\s+\S+\s+(\S+))?")
SNMP_COMMUNITY_RE = re.compile(r"(?:ro|rw)community6?\s+(\S+)|com2sec6?\s+\S+\s+\S+\s+(\S+)")  # community = password
RSYNC_LINE_RE = re.compile(r"[A-Za-z0-9_.@\-]+:([^\s:]{6,})")  # user:secret (rsyncd.secrets); no further colons
PPP_SERVER_RE = re.compile(r"[A-Za-z0-9*._\-]+")  # a host name, an address or '*' (not a key type or a key)
# first words of configuration directives that are also three-field lines (modprobe.d, sysctl-like tables)
MODPROBE_DIRECTIVES = {"alias", "options", "install", "remove", "blacklist", "softdep", "include", "driver",
                       "pre-install", "post-install", "pre-remove", "post-remove"}
IPV4_RE = re.compile(r"[0-9]{1,3}(?:\.[0-9]{1,3}){3}(?:/[0-9]{1,2})?$")
JWT_CONTEXT = re.compile(r"jwt|HS256|HS384|HS512", re.I)
REFERENCE = re.compile(r"\$\{|\$\(|%[sd]\b|\{\{|<[^<>]*>")
# a value that declares a type, with an argument, default or option list after it (validation schemas)
TYPE_DECLARATION = re.compile(r"(?:bool|boolean|string|str|int|integer|uint|uinteger|float|number|file|directory|"
                              r"list|array|enum|or|and|ipaddr|ip4addr|ip6addr|host|hostname|port|macaddr)"
                              r"(?:[:(]|$)")
NAME_EXCLUDE = {"file", "path", "dir", "cmd", "command", "url", "uri", "name", "id", "type", "len", "length", "size",
                "enable", "enabled", "required", "min", "max", "policy", "expiry", "expires", "timeout", "mode",
                "prompt", "label", "field", "var", "env", "ttl", "method", "algo", "algorithm", "format", "hint",
                "question", "reset", "change", "check", "validate", "flag", "count", "status", "state", "version",
                "prefix", "suffix", "fingerprint", "min", "help", "text", "message", "msg", "error"}
PLACEHOLDERS = {
    "", "changeme", "change_me", "change-me", "changeit", "password", "passwd", "passphrase", "secret", "secrets",
    "token", "apikey", "api_key", "api-key", "key", "null", "none", "nil", "empty", "undefined", "unset", "todo",
    "xxx", "xxxx", "example", "your_password", "yourpassword", "your-password", "your_token", "your_api_key",
    "redacted", "hidden", "default", "true", "false", "yes", "no", "on", "off", "enabled", "disabled", "0", "1",
    "not set", "n/a", "na", "-", "--",
}
# A password *assigned* one of these values is a preset default credential, the most common weakness in shipped
# firmware: reported (marked as a default), not skipped as a placeholder. In comments or prose they are not read.
WEAK_DEFAULTS = {"changeme", "change_me", "change-me", "changeit", "password", "passwd", "pass", "admin", "root",
                 "toor", "default", "secret", "1234", "12345", "123456", "12345678", "admin123", "password1"}
PASSWORD_WORDS = {"passwd", "password", "passwords", "passphrase", "passphrases", "pass", "pwd", "psk"}
TOKEN_WORDS = {"token", "tokens"}


def _fingerprint(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()[:12]


@functools.lru_cache(maxsize=65536)
def classify_key(key: str) -> str | None:
    """'password', 'api_token', 'secret' (a generic secret: a password unless JWT context says otherwise) or None."""
    words = [w for w in re.split(r"[^a-z0-9]+", key.lower()) if w]
    if not words or words[-1] in NAME_EXCLUDE:
        return None
    compact = "".join(words)
    if PASSWORD_WORDS & set(words) or re.search(r"password|passwd|passphrase|passwort", compact) \
            or compact.endswith(("pw", "pwd", "passwd")) or "pwd" in words:
        return "password"
    if "apikey" in compact or ("api" in words and "key" in words) or "accesskey" in compact or TOKEN_WORDS & set(words):
        return "api_token"
    if "secret" in words or "secrets" in words or compact.endswith("secret") or "secretkey" in compact:
        return "secret"
    if "jwt" in words and {"key", "signing", "keys"} & set(words):
        return "secret"
    return None


def _classes(v: str) -> int:
    return sum(bool(re.search(p, v)) for p in (r"[a-z]", r"[A-Z]", r"[0-9]", r"[^A-Za-z0-9]"))


def value_ok(value: str, key: str, category: str) -> bool:
    """Placeholder, reference and shape rules. Passwords need four characters with a letter or digit; generic
    API tokens need sixteen characters from at least two classes (the secondary gate; fixed formats skip it)."""
    v = value
    if not v or len(v) > 256:
        return False
    low = v.lower().strip()
    if category == "password" and low in WEAK_DEFAULTS and low != key.lower():  # password=password is a template
        return True  # a preset default credential (see WEAK_DEFAULTS)
    if low in PLACEHOLDERS or low == key.lower() or re.fullmatch(r"[*xX_.#-]+", v):
        return False
    if v[0] in "$@<%{`~/" or REFERENCE.search(v) or "://" in v or "EXAMPLE" in v:
        return False
    if TYPE_DECLARATION.match(low):  # a schema's type ('PasswordAuth:bool:1' in a UCI validation list)
        return False
    if len(set(v)) == 1:
        return False
    if category == "password":
        return len(v) >= 4 and bool(re.search(r"[A-Za-z0-9]", v))
    return len(v) >= 16 and _classes(v) >= 2


def _jwt_ok(token: str) -> bool:
    seg = token.split(".")[0]
    try:
        head = json.loads(base64.urlsafe_b64decode(seg + "=" * (-len(seg) % 4)))
    except (ValueError, TypeError):
        return False
    return isinstance(head, dict) and isinstance(head.get("alg"), str)


def _file_is(lines: list[str], pred) -> bool:
    """True when every content line (not blank, not a comment) satisfies ``pred`` and there is at least one."""
    seen = False
    for line in lines:
        s = line.strip()
        if not s or s[0] in "#;" or s.startswith("//"):
            continue
        if not pred(s):
            return False
        seen = True
    return seen


def _ppp_shaped(fields: list[str]) -> bool:
    """A PPP secrets entry: client, server, secret, and optionally the addresses it may use (IP list or '*').
    A line whose first field is an address is an address table, not a secrets file."""
    if len(fields) not in (3, 4) or IPV4_RE.match(fields[0]) or not PPP_SERVER_RE.fullmatch(fields[1]):
        return False
    if fields[1].startswith(("ssh-", "ecdsa-")):  # an SSH known_hosts entry: host, key type, key
        return False
    if fields[0].lower() in MODPROBE_DIRECTIVES:  # modprobe.d: alias NAME MODULE, options MODULE ARGS ...
        return False
    return len(fields) == 3 or fields[3] == "*" or bool(IPV4_RE.match(fields[3]))


def _is_text(head: bytes) -> bool:
    if not head or b"\x00" in head:
        return False
    # (the bytes left after deleting the printable ones are the others)
    printable = len(head) - len(head.translate(None, _PRINTABLE))
    return printable >= 0.9 * len(head)


_PRINTABLE = bytes(range(32, 127)) + b"\t\n\r"


def _line_starts(text: str) -> list[int]:
    starts = [0]
    i = text.find("\n")
    while i >= 0:
        starts.append(i + 1)
        i = text.find("\n", i + 1)
    return starts


def scan_content(data: bytes, name: str) -> list[dict[str, Any]]:
    """Findings in one file's bytes (already bounded by the caller). No path is set."""
    text = data.decode("latin-1")
    out: list[dict[str, Any]] = []
    starts: list[int] = []  # the line starts, built when a match needs a line number

    def line_of(pos: int) -> int:
        if not starts:
            starts.extend(_line_starts(text))
        return bisect.bisect_right(starts, pos)

    # fixed-format tokens, any file
    aws_lines: list[int] = []
    for rule, (rx, kind, desc) in zip(TOKEN_RULES, TOKEN_FORMATS):
        check = rule.get("check")
        needles = TOKEN_NEEDLES.get(rule["id"])
        if needles and not any(n in text for n in needles):
            continue
        for m in rx.finditer(text):
            value = m.group(0)
            if "EXAMPLE" in value:
                continue
            if rule["id"] == "jwt" and not _jwt_ok(value):
                continue
            ln = line_of(m.start())
            if rule["id"] == "jwt" and text[starts[ln - 1]:m.start()].lstrip().startswith(("#", "//", ";", "*")):
                continue  # a token pasted in a comment is an example, not a bearer token in use
            verified = check(value) if check else None
            if verified is False:
                continue
            entry = {"kind": kind, "line": ln, "description": desc,
                     "fingerprint": _fingerprint(value.encode("latin-1"))}
            if verified:
                entry["description"] = desc + " (format checksum verified)"
            out.append(entry)
    # an access key id is a finding only with a secret access key in the same file; EXAMPLE ids are placeholders
    aws_ids = [(line_of(m.start()), m.group(0)) for m in AWS_ID.finditer(text) if "EXAMPLE" not in m.group(0)] \
        if "AKIA" in text or "ASIA" in text else []
    aws_lines = [ln for ln, _ in aws_ids]
    n_tokens = len(out)
    token_lines = {f["line"] for f in out}  # a value with a fixed format is reported once, as that format

    if not _is_text(data[:8192]):
        return _dedupe(out)

    jwt_ctx = bool(JWT_CONTEXT.search(text))
    netrc = bool(NETRC_CONTEXT.search(text))
    lines = text.split("\n")
    ppp = _file_is(lines, lambda s: "=" not in s and not s.startswith(("config ", "option ", "set ", "export "))
                   and _ppp_shaped([f.strip('"\'') for f in s.split()]))
    rsync = _file_is(lines, lambda s: RSYNC_LINE_RE.fullmatch(s) is not None)
    for ln, line in enumerate(lines, 1):
        stripped = line.strip()
        if not stripped or stripped[0] in "#;" or stripped.startswith("//"):
            continue
        # (each pattern below contains a literal every match has: a line without it is not searched)
        if "option" in line:
            for m in UCI_RE.finditer(line):
                key = m.group(1)
                value = next(g for g in m.groups()[1:] if g is not None)
                cat = "password" if key == "key" else classify_key(key)
                _assign(out, ln, key, value, cat, jwt_ctx, aws_lines, "uci option")
        if "</" in line:
            for m in XML_RE.finditer(line):
                _assign(out, ln, m.group(1), m.group(2), classify_key(m.group(1)), jwt_ctx, aws_lines, "XML element")
        if "=" in line or ":" in line:
            for m in ASSIGN_RE.finditer(line):
                key = m.group(1)
                value = next(g for g in m.groups()[1:] if g is not None)
                _assign(out, ln, key, value, classify_key(key), jwt_ctx, aws_lines, "assignment")
        if netrc and "password" in line:
            for m in NETRC_RE.finditer(line):
                _assign(out, ln, "password", m.group(1), "password", jwt_ctx, aws_lines, "netrc entry")
        if ppp:  # client server secret [addresses] (chap-secrets, pap-secrets)
            fields = [f.strip('"\'') for f in stripped.split()]
            _assign(out, ln, "secret", fields[2], "password", jwt_ctx, aws_lines, "PPP secrets entry")
        pg = PGPASS_RE.fullmatch(stripped) if ":" in stripped else None
        if pg:  # host:port:database:user:password
            _assign(out, ln, "password", pg.group(1), "password", jwt_ctx, aws_lines, "pgpass entry")
        snmp = SNMP_USER_RE.match(stripped) if "createUser" in stripped else None
        if snmp:  # createUser name auth-proto auth-pass [priv-proto priv-pass]
            for val in snmp.groups():
                if val:
                    _assign(out, ln, "password", val, "password", jwt_ctx, aws_lines, "snmpd createUser")
        com = SNMP_COMMUNITY_RE.match(stripped) if "community" in stripped or "com2sec" in stripped else None
        if com:
            _assign(out, ln, "password", com.group(1) or com.group(2), "password", jwt_ctx, aws_lines,
                    "snmpd community")
        if rsync:  # user:secret
            _assign(out, ln, "password", RSYNC_LINE_RE.fullmatch(stripped).group(1), "password", jwt_ctx,
                    aws_lines, "rsyncd secrets entry")
    tokens, assigned = out[:n_tokens], [f for f in out[n_tokens:] if f["line"] not in token_lines]
    if any(f["description"] == "AWS secret access key" for f in assigned):
        tokens += [{"kind": "api_token", "line": ln, "description": "AWS access key id",
                    "fingerprint": _fingerprint(v.encode("latin-1"))} for ln, v in aws_ids]
    return _dedupe(tokens + assigned)


def _assign(out: list[dict[str, Any]], ln: int, key: str, value: str, cat: str | None, jwt_ctx: bool,
            aws_lines: list[int], origin: str) -> None:
    if cat is None:
        return
    value = value.strip()
    words = set(re.split(r"[^a-z0-9]+", key.lower()))
    if cat == "secret":  # generic secret: a signing secret next to JWT configuration, else a password
        kind = "signing_secret" if jwt_ctx else "password"
    elif cat == "password":
        kind = "password"
    else:
        kind = "api_token"
    if "jwt" in words and cat != "password":
        kind = "signing_secret"
    if kind == "api_token" and aws_lines and "secret" in key.lower() and AWS_SECRET_VALUE.fullmatch(value) \
            and "EXAMPLE" not in value \
            and _classes(value) >= 3 and len(set(value)) >= 12:
        # the secret half of an AWS key pair (the file also holds an access key id): the entropy gate applies
        out.append({"kind": "api_token", "line": ln, "description": "AWS secret access key",
                    "fingerprint": _fingerprint(value.encode("latin-1"))})
        return
    gate = "api_token" if kind == "api_token" else "password"
    if not value_ok(value, key, gate):
        return
    labels = {"password": "password", "api_token": "API token", "signing_secret": "JWT signing secret"}
    default = kind == "password" and value.lower().strip() in WEAK_DEFAULTS
    out.append({"kind": kind, "line": ln, "description": f"{labels[kind]} in {origin} (key {key[:40]})"
                + ("; a well-known default value" if default else ""),
                "fingerprint": _fingerprint(value.encode("latin-1")), **({"default": True} if default else {})})


def _dedupe(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    seen: set[tuple[Any, ...]] = set()
    out = []
    for f in sorted(findings, key=lambda f: (f.get("line", 0), f["kind"], f["fingerprint"], f["description"])):
        k = (f.get("line"), f.get("offset"), f["kind"], f["fingerprint"], f["description"])
        if k in seen:
            continue
        seen.add(k)
        out.append(f)
    return out[:MAX_FINDINGS]


def overview(view) -> dict[str, Any]:
    """Secrets in every leaf file of the image, once per distinct content, reported for each path."""
    findings: list[dict[str, Any]] = []
    scanned = partial = 0
    for sha, nodes in sorted(view.unique_leaf_files().items()):
        # eligibility is per path: the same bytes under a skipped name (a .pdf) and a scanned one (a config) are
        # scanned, and reported for the scanned paths only, whatever order the paths come in
        eligible = sorted((n for n in nodes if not SKIP_EXT.search(n.path)), key=lambda n: n.path)
        if not eligible:
            continue
        node = eligible[0]
        try:
            data = view.read(node, SCAN_BYTES)
        except OSError:
            continue
        if not data:
            continue
        scanned += 1
        if node.size > SCAN_BYTES:
            partial += 1
        hits_by_name: dict[str, list] = {}
        for n in eligible:  # a filename can change what a pattern means: scanned once per distinct name
            base = n.path.rsplit("/", 1)[-1]
            if base not in hits_by_name:
                hits_by_name[base] = scan_content(data, base)
            for h in hits_by_name[base]:
                findings.append({**h, "path": n.path})
    findings = sorted(findings, key=lambda f: (f["path"], f.get("line", 0), f["kind"], f["fingerprint"]))
    # the counts cover every finding; the list is bounded and says when it is
    by_kind: dict[str, int] = {}
    for f in findings:
        by_kind[f["kind"]] = by_kind.get(f["kind"], 0) + 1
    total = len(findings)
    findings = findings[:MAX_FINDINGS * 4]
    summary = {"files_scanned": scanned, "files_partly_scanned": partial, "bytes_scanned_per_file_limit": SCAN_BYTES,
               "by_kind": dict(sorted(by_kind.items())), "findings_total": total}
    if total > len(findings):
        summary["findings_truncated"] = True
    return {"findings": findings, "summary": summary}
