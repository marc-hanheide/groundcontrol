#!/usr/bin/env python3
"""Groundcontrol satellite: locally approved, time-boxed remote access for LLM agents.

Single file, Python standard library only (3.9+, Linux and macOS).  Run `satellite.py --help`
for the options and `docs/satellite.md` for the full documentation.

Security summary (details in docs/design.md and docs/protocol.md):
  * only outbound HTTP requests (long-polling) to the Groundcontrol relay;
  * every request is approved at this terminal (default deny, human presence required);
  * file access and working directories are confined to the workdir and session temporary directory;
  * session messages use HMAC-SHA256 keys derived from a one-time password;
  * messages are authenticated, not encrypted: use a tunnel (VPN, SSH, Netbird) or https.
"""
import argparse
import base64
import binascii
import difflib
import fnmatch
import getpass
import hashlib
import hmac
import http.client
import ipaddress
import json
import math
import os
import platform
import queue
import re
import secrets
import select
import shlex
import shutil
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unicodedata
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone

try:  # Python 3.11+
    import tomllib
except ImportError:  # pragma: no cover - exercised through parse_toml_subset in tests
    tomllib = None

__version__ = "0.1.0"

PROTOCOL = 1
DEFAULT_TTL = "2h"
# Output chunk per event.  The protocol allows 64 KB; 32 KB keeps the base64 event body under 64 KB,
# above which some servers (uvicorn) pause reading and add a 200 ms stall per request.
CHUNK = 32 * 1024
OUTPUT_CAP = 1024 * 1024        # output cap per request
READ_CAP = 1024 * 1024          # file read cap
WRITE_CAP = 180 * 1024          # decoded write_file size (the relay body limit is 256 KB)
LIST_CAP = 1000                 # directory entries per list_dir
DEFAULT_TIMEOUT = 120
MAX_TIMEOUT = 3600
POLL_HTTP_TIMEOUT = 40          # relay long-poll is about 25 s
OFFLINE_LIMIT = 600             # the relay ends the session after 10 offline minutes
REASON_MAX = 200
CROCKFORD = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"   # no I, L, O, U
NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,31}$")
CAPS = ["exec", "shell", "read_file", "write_file", "list_dir", "get_policy", "cancel"]
MODES = ("ask", "readonly-auto", "timed-auto")
DEFAULT_CONFIG_DIR = "~/.groundcontrol"


# ---------------------------------------------------------------------------------------------
# Small helpers: durations, text sanitising
# ---------------------------------------------------------------------------------------------

def parse_duration(text):
    """Parse '30m', '2h', '1d', '1h30m', '90s'.  'inf', 'forever' and '0' mean no limit (None)."""
    t = str(text).strip().lower()
    if t in ("inf", "infinity", "forever", "none", "0"):
        return None
    if re.fullmatch(r"\d+", t):
        return int(t)  # bare number: seconds
    parts = re.findall(r"(\d+)\s*([smhd])", t)
    if not parts or re.sub(r"(\d+)\s*([smhd])", "", t).strip():
        raise ValueError("invalid duration %r (examples: 30m, 2h, 1d, inf)" % text)
    unit = {"s": 1, "m": 60, "h": 3600, "d": 86400}
    total = sum(int(n) * unit[u] for n, u in parts)
    return total if total > 0 else None


def fmt_duration(seconds):
    if seconds is None:
        return "no limit"
    seconds = max(0, int(seconds))
    d, rem = divmod(seconds, 86400)
    h, rem = divmod(rem, 3600)
    m, s = divmod(rem, 60)
    if d:
        return "%dd %dh" % (d, h)
    if h:
        return "%dh %02dm" % (h, m)
    if m:
        return "%dm %02ds" % (m, s)
    return "%ds" % s


_ANSI_RE = re.compile(
    r"\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)"      # OSC ... BEL / ST
    r"|\x1b[P^_X][^\x1b]*(?:\x1b\\)"           # DCS, PM, APC, SOS ... ST
    r"|\x1b\[[0-?]*[ -/]*[@-~]"                # CSI
    r"|\x9b[0-?]*[ -/]*[@-~]"                  # 8-bit CSI
    r"|\x1b[@-Z\\-_]"                          # other two-byte escapes
    r"|\x1b"                                   # a lone ESC
)


def sanitise_reason(text, limit=REASON_MAX):
    """Make the agent's free-text reason safe to show: plain text only, one line, <= limit chars.

    Strips ANSI escape sequences and every control or format character (newlines become spaces),
    collapses whitespace and truncates with an ellipsis.  The result is untrusted text and is
    never used for policy decisions.
    """
    if not isinstance(text, str):
        return ""
    text = _ANSI_RE.sub("", text)
    out = []
    for ch in text:
        cat = unicodedata.category(ch)
        if ch in "\n\r\t" or cat == "Zs" or cat in ("Zl", "Zp"):
            out.append(" ")
        elif cat in ("Cc", "Cf", "Cs", "Co", "Cn"):
            continue
        else:
            out.append(ch)
    clean = re.sub(r" +", " ", "".join(out)).strip()
    if len(clean) > limit:
        clean = clean[: limit - 1].rstrip() + "…"
    return clean


def visible(text, keep_newlines=False):
    """Render text for the TRUSTED part of a prompt: control characters become visible escapes.

    A command must never be able to repaint the terminal (ANSI), hide itself (carriage returns,
    bidi overrides) or fake a different command, so everything non-printable is shown as \\xNN or
    \\uNNNN.  Returns (rendered, had_escapes).
    """
    out, flagged = [], False
    for ch in text:
        if ch == "\n" and keep_newlines:
            out.append(ch)
        elif ch.isprintable() or ch == " ":
            out.append(ch)
        else:
            flagged = True
            o = ord(ch)
            out.append("\\x%02x" % o if o < 256 else "\\u%04x" % o if o < 0x10000 else "\\U%08x" % o)
    return "".join(out), flagged


def render_argv(argv):
    """Unambiguous shell-style rendering of an argv list (quoted tokens, control chars escaped)."""
    toks, flagged = [], False
    for a in argv:
        v, f = visible(a)
        flagged = flagged or f
        toks.append(shlex.quote(v) if v else "''")
    return " ".join(toks), flagged


def now_iso():
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


# ---------------------------------------------------------------------------------------------
# Cryptography (docs/protocol.md sections 3 and 4)
# ---------------------------------------------------------------------------------------------

def b64(data):
    return base64.b64encode(data).decode("ascii")


def normalise_otp(text):
    """Case-insensitive, hyphen and spaces ignored.  Crockford look-alikes (O, I, L) are mapped."""
    t = re.sub(r"[\s-]", "", str(text)).upper().translate(str.maketrans("OIL", "011"))
    if len(t) != 8 or any(c not in CROCKFORD for c in t):
        raise ValueError("the one-time password has 8 characters (letters and digits), like ABCD-EFGH")
    return t


def derive_prk(otp, name):
    """PRK = scrypt(OTP, salt = "gc1|" + name, n = 2^14, r = 8, p = 1, dklen = 32)."""
    return hashlib.scrypt(otp.encode("ascii"), salt=("gc1|" + name).encode(), n=2 ** 14, r=8, p=1, dklen=32)


def hmac_bytes(key, *parts):
    return hmac.new(key, b"|".join(p if isinstance(p, bytes) else p.encode() for p in parts), hashlib.sha256).digest()


def pair_proof(prk, name, cnonce):
    return b64(hmac_bytes(prk, "pair", name, cnonce))


def server_proof(prk, cnonce, snonce):
    return b64(hmac_bytes(prk, "srv", cnonce, snonce))


def derive_keys(prk, cnonce, snonce, session):
    """Return (K_s2r, K_r2s, fingerprint).  Nonces are used in their transmitted base64 form."""
    k_s2r = hmac_bytes(prk, "s2r", cnonce, snonce, session)
    k_r2s = hmac_bytes(prk, "r2s", cnonce, snonce, session)
    return k_s2r, k_r2s, hashlib.sha256(k_s2r + k_r2s).hexdigest()[:6]


def message_mac(key, session, seq, label, body):
    """base64(HMAC(key, "gc1\\n" session "\\n" seq "\\n" label "\\n" body)).

    label is "METHOD /api/path" for requests and "STATUS /api/path" for relay responses.
    """
    head = ("gc1\n%s\n%d\n%s\n" % (session, seq, label)).encode()
    return b64(hmac.new(key, head + body, hashlib.sha256).digest())


# ---------------------------------------------------------------------------------------------
# Path scope (security relevant)
# ---------------------------------------------------------------------------------------------

class ScopeError(Exception):
    pass


def _is_within(path, root):
    """True if path equals root or lies below it.

    Walks up the parents and compares with os.path.samefile, so it also works on case-insensitive
    file systems (macOS) and with bind mounts, where string comparison can be fooled.
    """
    cur = path
    while True:
        try:
            if os.path.samefile(cur, root):
                return True
        except OSError:
            pass
        parent = os.path.dirname(cur)
        if parent == cur:
            return False
        cur = parent


class Scope:
    """Confines paths to the workdir and session temporary directory, excluding config."""

    def __init__(self, workdir, config_dir):
        self.workdir = os.path.realpath(workdir)
        self.config_dir = os.path.realpath(os.path.expanduser(config_dir))
        self.temp_dir = None
        self.temp_identity = None

    def _temp_valid(self):
        if self.temp_dir is None or self.temp_identity is None:
            return False
        try:
            st = os.lstat(self.temp_dir)
            return stat.S_ISDIR(st.st_mode) and (st.st_dev, st.st_ino) == self.temp_identity
        except OSError:
            return False

    def resolve(self, path, base=None):
        """Resolve path (relative to base or the workdir) and return the real absolute path.

        Symlinks and '..' are resolved BEFORE the checks, so a link inside the workdir that points
        elsewhere, or a '..' that climbs out, is denied.  The config directory (policy, audit log) is
        denied even when it lies inside the workdir.
        """
        if not isinstance(path, str) or not path or "\0" in path:
            raise ScopeError("invalid path")
        if path.startswith("~"):
            path = os.path.expanduser(path)
        full = path if os.path.isabs(path) else os.path.join(base or self.workdir, path)
        real = os.path.realpath(full)
        temp_allowed = (self._temp_valid() and _is_within(real, self.temp_dir) and self._temp_valid())
        if not (_is_within(real, self.workdir) or temp_allowed):
            raise ScopeError("path is outside the workdir and session temporary directory (%s)" % self.workdir)
        if _is_within(real, self.config_dir):
            raise ScopeError("path is inside the protected Groundcontrol config directory")
        return real

    def inside(self, path, base=None):
        try:
            self.resolve(path, base)
            return True
        except ScopeError:
            return False

    def in_config(self, path, base=None):
        full = os.path.expanduser(path) if path.startswith("~") else path
        full = full if os.path.isabs(full) else os.path.join(base or self.workdir, full)
        return _is_within(os.path.realpath(full), self.config_dir)


# ---------------------------------------------------------------------------------------------
# Policy (allow / ask / deny rules on parsed argv)
# ---------------------------------------------------------------------------------------------

DEFAULT_POLICY = '''\
# Groundcontrol satellite policy
#
# Every request from the agent is checked against these rules.  If several rules match, the most
# restrictive wins: deny beats ask, ask beats allow.  A request that matches nothing is asked at
# the terminal.  Rules apply to the PARSED argv of `exec` requests, never to the agent's stated
# reason.  `shell` requests (a string run with `sh -c`) are never matched by argv rules to allow
# them; only an exact `command` rule can allow one.  Deny and ask rules do look inside shell
# strings, on a best-effort basis (this is not a sandbox).
#
# Rule fields (all optional except action):
#   action          "allow" | "ask" | "deny"
#   type            "exec" (default) | "shell" | "read_file" | "write_file" | "list_dir"
#                   (a single value or a list)
#   argv            list of fnmatch patterns for the leading arguments (prefix match).
#                   A pattern for argv[0] without "/" is compared with the program's base name.
#   exact           true: argv must match completely, no extra arguments
#   any_arg         some argument after the prefix must match one of these patterns
#   within_workdir  true: every non-option argument must resolve inside an allowed directory
#   outside_workdir true: matches when any path-like argument resolves outside both allowed directories
#   command         exact shell string (type "shell")
#   path            fnmatch pattern for file verbs, relative to the workdir
#   cwd             exact working directory
#   sha256          exact content hash (write_file)
#   name            label shown in the audit log
#
# The modes of satellite.py (--mode) build on this file: "ask" follows these rules and asks about
# everything else; "readonly-auto" also approves read_file and list_dir inside allowed directories;
# "timed-auto" also approves other non-denied requests (never shell) during a limited window.

# ---- deny -------------------------------------------------------------------------------------
[[rule]]
name = "no access outside the workdir"
action = "deny"
outside_workdir = true

[[rule]]
name = "no recursive rm"
action = "deny"
argv = ["rm"]
any_arg = ["-*r*", "-*R*", "--recursive"]

[[rule]]
name = "no privilege escalation"
action = "deny"
argv = ["sudo"]

[[rule]]
name = "no su"
action = "deny"
argv = ["su"]

[[rule]]
name = "no doas"
action = "deny"
argv = ["doas"]

[[rule]]
name = "no docker prune"
action = "deny"
argv = ["docker", "system", "prune"]

[[rule]]
name = "no compose down with volumes"
action = "deny"
argv = ["docker", "compose", "down"]
any_arg = ["-v", "--volumes"]

[[rule]]
name = "no docker-compose down with volumes"
action = "deny"
argv = ["docker-compose", "down"]
any_arg = ["-v", "--volumes"]

# ---- ask --------------------------------------------------------------------------------------
[[rule]]
name = "git pull needs approval"
action = "ask"
argv = ["git", "pull"]

[[rule]]
name = "compose pull needs approval"
action = "ask"
argv = ["docker", "compose", "pull"]

[[rule]]
name = "compose up needs approval"
action = "ask"
argv = ["docker", "compose", "up"]

# ---- allow ------------------------------------------------------------------------------------
[[rule]]
name = "ls inside the workdir"
action = "allow"
argv = ["ls"]
within_workdir = true

[[rule]]
name = "cat inside the workdir"
action = "allow"
argv = ["cat"]
within_workdir = true

[[rule]]
name = "git status"
action = "allow"
argv = ["git", "status"]

[[rule]]
name = "git diff"
action = "allow"
argv = ["git", "diff"]

[[rule]]
name = "git log"
action = "allow"
argv = ["git", "log"]

[[rule]]
name = "compose ps"
action = "allow"
argv = ["docker", "compose", "ps"]

[[rule]]
name = "compose logs"
action = "allow"
argv = ["docker", "compose", "logs"]

[[rule]]
name = "read files in the workdir"
action = "allow"
type = "read_file"

[[rule]]
name = "list directories in the workdir"
action = "allow"
type = "list_dir"
'''

_RULE_KEYS = {"name", "action", "type", "argv", "exact", "any_arg", "within_workdir", "outside_workdir",
              "command", "path", "cwd", "sha256"}
_REQUEST_TYPES = ("exec", "shell", "read_file", "write_file", "list_dir")


class PolicyError(Exception):
    pass


def parse_toml_subset(text):
    """Minimal TOML reader for Python < 3.11: [[table]] arrays, strings, bools, ints, string arrays."""
    data, cur = {}, None
    buf = ""
    for raw in text.splitlines():
        # strip comments outside strings
        line, in_s, esc, q = "", False, False, ""
        for ch in raw:
            if in_s:
                line += ch
                if esc:
                    esc = False
                elif ch == "\\" and q == '"':
                    esc = True
                elif ch == q:
                    in_s = False
            elif ch in "\"'":
                in_s, q = True, ch
                line += ch
            elif ch == "#":
                break
            else:
                line += ch
        line = line.strip()
        if not line and not buf:
            continue
        buf = (buf + " " + line).strip() if buf else line
        if buf.count("[") - buf.count("]") > 0 and not buf.startswith("[["):
            continue  # multi-line array continues
        stmt, buf = buf, ""
        m = re.fullmatch(r"\[\[\s*([A-Za-z0-9_.-]+)\s*\]\]", stmt)
        if m:
            cur = {}
            data.setdefault(m.group(1), []).append(cur)
            continue
        m = re.fullmatch(r"([A-Za-z0-9_-]+)\s*=\s*(.+)", stmt)
        if not m:
            raise PolicyError("cannot parse line: %s" % stmt)
        target = cur if cur is not None else data
        target[m.group(1)] = _toml_value(m.group(2).strip())
    if buf:
        raise PolicyError("unterminated array")
    return data


def _toml_value(v):
    if v.startswith('"'):
        return json.loads(v)
    if v.startswith("'") and v.endswith("'"):
        return v[1:-1]
    if v in ("true", "false"):
        return v == "true"
    if re.fullmatch(r"-?\d+", v):
        return int(v)
    if v.startswith("[") and v.endswith("]"):
        inner, items, i = v[1:-1].strip(), [], 0
        while i < len(inner):
            while i < len(inner) and inner[i] in " ,":
                i += 1
            if i >= len(inner):
                break
            if inner[i] == '"':
                j = i + 1
                while inner[j] != '"':
                    j += 2 if inner[j] == "\\" else 1
                items.append(json.loads(inner[i:j + 1]))
                i = j + 1
            elif inner[i] == "'":
                j = inner.index("'", i + 1)
                items.append(inner[i + 1:j])
                i = j + 1
            else:
                j = i
                while j < len(inner) and inner[j] not in ", ":
                    j += 1
                items.append(_toml_value(inner[i:j]))
                i = j
        return items
    raise PolicyError("unsupported value: %s" % v)


def load_toml(text):
    if tomllib is not None:
        try:
            return tomllib.loads(text)
        except tomllib.TOMLDecodeError as e:
            raise PolicyError(str(e))
    return parse_toml_subset(text)


def argv_match(patterns, argv, exact=False):
    """Prefix match of argv against fnmatch patterns (all of argv when exact)."""
    if len(argv) < len(patterns) or (exact and len(argv) != len(patterns)):
        return False
    for i, (pat, arg) in enumerate(zip(patterns, argv)):
        if i == 0 and "/" not in pat:
            arg = os.path.basename(arg)  # /usr/bin/sudo matches "sudo"
        if not fnmatch.fnmatchcase(arg, pat):
            return False
    return True


def _pathlike(tok):
    return tok.startswith(("/", "~", "./", "../")) or tok in (".", "..") or "/" in tok


def path_candidates(argv):
    """Arguments of an exec request that may name files: paths, and values of --opt=value."""
    for tok in argv[1:]:
        if tok.startswith("-"):
            if "=" in tok:
                val = tok.split("=", 1)[1]
                if val and _pathlike(val):
                    yield val
        elif _pathlike(tok):
            yield tok


def shell_segments(command):
    """Best-effort split of a shell string into simple commands (argv lists) for deny/ask rules."""
    try:
        lex = shlex.shlex(command, posix=True, punctuation_chars=";&|()\n")
        lex.whitespace_split = True
        tokens = list(lex)
    except ValueError:
        return [command.split()]
    segs, cur = [], []
    for t in tokens:
        if t and set(t) <= set(";&|()\n"):
            if cur:
                segs.append(cur)
            cur = []
        else:
            cur.append(t)
    if cur:
        segs.append(cur)
    # also look inside `sh -c '...'`, `env X=1 cmd`, `sudo cmd` wrappers: just drop leading assignments
    out = []
    for s in segs:
        while s and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*=.*", s[0]):
            s = s[1:]
        if s:
            out.append(s)
    return out


class Rule:
    def __init__(self, d, source="policy"):
        unknown = set(d) - _RULE_KEYS
        if unknown:
            raise PolicyError("unknown rule field(s): %s" % ", ".join(sorted(unknown)))
        self.data = dict(d)
        self.action = d.get("action")
        if self.action not in ("allow", "ask", "deny"):
            raise PolicyError("rule action must be allow, ask or deny: %r" % (d,))
        t = d.get("type", "exec")
        self.types = set([t] if isinstance(t, str) else t)
        if not self.types <= set(_REQUEST_TYPES):
            raise PolicyError("unknown rule type %r" % t)
        self.argv = d.get("argv")
        if self.argv is not None and (not isinstance(self.argv, list) or not self.argv
                                      or not all(isinstance(x, str) for x in self.argv)):
            raise PolicyError("rule argv must be a non-empty list of strings")
        self.exact = bool(d.get("exact", False))
        self.any_arg = d.get("any_arg")
        self.within_workdir = bool(d.get("within_workdir", False))
        self.outside_workdir = bool(d.get("outside_workdir", False))
        self.command = d.get("command")
        self.path = d.get("path")
        self.cwd = d.get("cwd")
        self.sha256 = d.get("sha256")
        self.name = d.get("name") or "%s rule" % self.action
        self.source = source

    def label(self):
        return "%s:%s" % (self.source, self.name)

    def matches(self, req, scope):
        # deny and ask rules written for exec also inspect the segments of shell strings
        if req.type not in self.types and not (req.type == "shell" and "exec" in self.types
                                               and self.action in ("deny", "ask")):
            return False
        if self.cwd is not None and req.cwd != self.cwd:
            return False
        if req.type == "exec":
            return self._match_argv(req.argv, req.cwd, scope)
        if req.type == "shell":
            # An allow rule needs the exact string.  Deny/ask rules inspect the segments.
            if self.command is not None:
                return req.command == self.command
            if self.action == "allow" or not (self.argv or self.outside_workdir):
                return False
            return any(self._match_argv(seg, req.cwd, scope) for seg in shell_segments(req.command))
        # file verbs
        if self.path is not None:
            pat = self.path if os.path.isabs(self.path) else os.path.join(scope.workdir, self.path)
            if self.exact:
                if req.path != self.path:
                    return False
            elif not fnmatch.fnmatchcase(req.path, pat):
                return False
        if self.sha256 is not None and req.sha256 != self.sha256:
            return False
        return True

    def _match_argv(self, argv, cwd, scope):
        if self.argv is not None:
            if not argv_match(self.argv, argv, self.exact):
                return False
            rest = argv[len(self.argv):]
        else:
            rest = argv[1:]
        if self.any_arg is not None and not any(fnmatch.fnmatchcase(a, p) for a in rest for p in self.any_arg):
            return False
        if self.within_workdir:
            for tok in argv[1:]:
                if not tok.startswith("-") and not scope.inside(tok, cwd):
                    return False
        if self.outside_workdir:
            if not any(not scope.inside(tok, cwd) for tok in path_candidates(argv)):
                return False
        return True


class Policy:
    def __init__(self, rules=None):
        self.rules = list(rules or [])

    @classmethod
    def from_text(cls, text, source="policy"):
        data = load_toml(text)
        extra = set(data) - {"rule"}
        if extra:
            raise PolicyError("unknown policy section(s): %s" % ", ".join(sorted(extra)))
        return cls([Rule(r, source) for r in data.get("rule", [])])

    @classmethod
    def load(cls, path):
        with open(path, encoding="utf-8") as f:
            return cls.from_text(f.read())

    def evaluate(self, req, scope):
        """Return (action, rule) for the most restrictive matching rule, or (None, None)."""
        best = None
        order = {"deny": 3, "ask": 2, "allow": 1}
        for rule in self.rules:
            if rule.matches(req, scope) and (best is None or order[rule.action] > order[best.action]):
                best = rule
        return (best.action, best) if best else (None, None)


def rule_to_toml(d):
    """Serialise one rule dict as a [[rule]] block (strings through JSON, which TOML accepts)."""
    lines = ["", "[[rule]]"]
    for k, v in d.items():
        if isinstance(v, bool):
            lines.append("%s = %s" % (k, "true" if v else "false"))
        elif isinstance(v, list):
            lines.append("%s = [%s]" % (k, ", ".join(json.dumps(x) for x in v)))
        else:
            lines.append("%s = %s" % (k, json.dumps(v)))
    return "\n".join(lines) + "\n"


# ---------------------------------------------------------------------------------------------
# Audit log
# ---------------------------------------------------------------------------------------------

def ensure_private_dir(path):
    os.makedirs(path, mode=0o700, exist_ok=True)
    os.chmod(path, 0o700)


class AuditLog:
    """Append-only JSON Lines file, one per session, mode 0600 in a 0700 directory.

    Stores requests and decisions, byte counts and durations.  Never output or file contents.
    """

    def __init__(self, config_dir, name):
        self.dir = os.path.join(os.path.expanduser(config_dir), "audit")
        ensure_private_dir(os.path.dirname(self.dir))
        ensure_private_dir(self.dir)
        stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
        self.path = os.path.join(self.dir, "%s-%s.jsonl" % (stamp, name))
        self.session = None
        self._lock = threading.Lock()
        self._fd = os.open(self.path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)

    def write(self, event, **fields):
        entry = {"ts": now_iso(), "session": self.session, "event": event}
        entry.update(fields)
        line = (json.dumps(entry, ensure_ascii=True, separators=(",", ":")) + "\n").encode()
        with self._lock:
            os.write(self._fd, line)

    def close(self):
        try:
            os.close(self._fd)
        except OSError:
            pass


def read_audit(config_dir, last=20, session_file=None):
    d = os.path.join(os.path.expanduser(config_dir), "audit")
    files = [session_file] if session_file else [os.path.join(d, f) for f in sorted(os.listdir(d)) if f.endswith(".jsonl")]
    entries = []
    for fp in files:
        with open(fp, encoding="utf-8") as f:
            for line in f:
                try:
                    e = json.loads(line)
                except ValueError:
                    continue
                e["_file"] = os.path.basename(fp)
                entries.append(e)
    return entries[-last:] if last else entries


def format_audit_entry(e, ui):
    ts = e.get("ts", "")[:19].replace("T", " ")
    ev = e.get("event", "?")
    if ev == "request":
        what = e.get("command") if e.get("type") == "shell" else (
            render_argv(e["argv"])[0] if e.get("argv") else e.get("path", ""))
        dec = e.get("decision", "?")
        col = {"allow": "green", "deny": "red"}.get(dec, "yellow")
        who = e.get("decided_by", "")
        extra = "  (%s)" % e["deny_reason"] if e.get("deny_reason") else ""
        return "%s  %-4s %-9s %s  %s%s" % (ui.dim(ts), (e.get("id") or "")[:4], e.get("type", ""), visible(what)[0],
                                          ui.c(col, "%s by %s" % (dec, who)), extra)
    if ev == "result":
        return "%s  %-4s %-9s %s" % (ui.dim(ts), (e.get("id") or "")[:4], "result",
                                     "exit=%s signal=%s out=%s/%s bytes %.1fs%s" % (
                                         e.get("exit_code"), e.get("signal"), e.get("stdout_bytes", 0),
                                         e.get("stderr_bytes", 0), e.get("duration_s", 0),
                                         " (truncated)" if e.get("truncated") else ""))
    rest = {k: v for k, v in e.items() if k not in ("ts", "session", "event", "_file")}
    return "%s  %s %s" % (ui.dim(ts), ui.bold(ev), visible(json.dumps(rest, ensure_ascii=False))[0])


# ---------------------------------------------------------------------------------------------
# Terminal UI
# ---------------------------------------------------------------------------------------------

class Ui:
    """Coloured output that respects NO_COLOR, --no-color and non-TTY output."""

    CODES = {"red": "31", "green": "32", "yellow": "33", "blue": "34", "magenta": "35", "cyan": "36",
             "bold": "1", "dim": "2", "italic": "3"}

    def __init__(self, colour=None, out=None):
        self.out = out or sys.stdout
        if colour is None:
            colour = (self.out.isatty() and "NO_COLOR" not in os.environ and os.environ.get("TERM") != "dumb")
        self.colour = colour
        self.lock = threading.RLock()

    def c(self, style, text):
        if not self.colour:
            return text
        codes = ";".join(self.CODES[s] for s in style.split("+"))
        return "\x1b[%sm%s\x1b[0m" % (codes, text)

    def bold(self, t):
        return self.c("bold", t)

    def dim(self, t):
        return self.c("dim", t)

    def say(self, text="", end="\n"):
        with self.lock:
            self.out.write(text + end)
            self.out.flush()

    def info(self, text):
        self.say(self.c("cyan", "• ") + text)

    def ok(self, text):
        self.say(self.c("green", "✔ ") + text)

    def warn(self, text):
        self.say(self.c("yellow+bold", "! ") + self.c("yellow", text))

    def err(self, text):
        self.say(self.c("red+bold", "✘ ") + self.c("red", text))


class Console:
    """Line input from the terminal with a timeout, so the main loop can stay responsive."""

    def __init__(self, fd=None):
        self.fd = fd
        self.buf = b""

    def read_line(self, timeout=None, abort=None):
        """Return a line (without newline), or None on timeout or abort.  Raises EOFError on EOF."""
        deadline = None if timeout is None else time.monotonic() + timeout
        while True:
            if b"\n" in self.buf:
                line, self.buf = self.buf.split(b"\n", 1)
                return line.decode("utf-8", "replace").rstrip("\r")
            if abort and abort():
                return None
            wait = 0.2
            if deadline is not None:
                left = deadline - time.monotonic()
                if left <= 0:
                    return None
                wait = min(wait, left)
            if self.fd is None:
                time.sleep(wait)
                continue
            r, _, _ = select.select([self.fd], [], [], wait)
            if r:
                data = os.read(self.fd, 4096)
                if not data:
                    raise EOFError
                self.buf += data


# ---------------------------------------------------------------------------------------------
# Requests, decisions, diffs
# ---------------------------------------------------------------------------------------------

class Request:
    """A validated agent request.  Fields are only ever set from the relay message after checks."""

    def __init__(self, msg):
        self.msg = msg
        self.id = str(msg.get("id", ""))
        self.mseq = msg.get("mseq")
        self.type = msg.get("type")
        self.reason = sanitise_reason(msg.get("reason", ""))   # untrusted text; display only
        self.argv = None
        self.command = None
        self.cwd = None
        self.path = None          # resolved real path (file verbs)
        self.path_raw = None
        self.timeout_s = DEFAULT_TIMEOUT
        self.offset = 0
        self.max_bytes = READ_CAP
        self.content = None
        self.sha256 = None
        self.create_dirs = False
        self.cancelled = threading.Event()
        self.proc = None
        self.started = None

    def audit_fields(self):
        f = {"id": self.id, "type": self.type, "reason": self.reason}
        if self.type == "exec":
            f["argv"] = self.argv
        elif self.type == "shell":
            f["command"] = self.command
        else:
            f["path"] = self.path_raw
        if self.type in ("exec", "shell"):
            f["cwd"] = self.cwd
        if self.type == "write_file" and self.content is not None:
            f["bytes"] = len(self.content)
            f["sha256"] = self.sha256
        return f


class Decision:
    """Outcome of an approval, optionally remembering an exact request or argv pattern."""

    def __init__(self, allow, by="user", reason=None, remember=None):
        self.allow = allow
        self.by = by
        self.reason = reason
        self.remember = remember


def make_diff(rel, old, new):
    """Unified diff lines for write_file; binary content is summarised instead."""
    def text(b):
        try:
            return b.decode("utf-8")
        except UnicodeDecodeError:
            return None
    new_t = text(new)
    old_t = "" if old is None else text(old)
    if new_t is None or old_t is None:
        return ["(binary content)  old: %s  new: %d bytes sha256 %s" % (
            "none" if old is None else "%d bytes" % len(old), len(new), hashlib.sha256(new).hexdigest()[:16])]
    a = old_t.splitlines(keepends=True)
    b = new_t.splitlines(keepends=True)
    diff = list(difflib.unified_diff(a, b, "/dev/null" if old is None else "a/" + rel, "b/" + rel))
    if not diff:
        return ["(no changes: the file already has this content)"]
    return [l.rstrip("\n") for l in diff]


# ---------------------------------------------------------------------------------------------
# Approver (the pluggable decision function)
# ---------------------------------------------------------------------------------------------

class TerminalApprover:
    """Interactive approval at the terminal.

    The command (trusted, verbatim) is shown first.  The agent's reason is shown afterwards, in a
    separate, differently styled block labelled as the agent's unverified claim.  It can never
    replace or hide the command text and it is never used for decisions.
    """

    def __init__(self, ui, console, timeout=120):
        self.ui = ui
        self.console = console
        self.timeout = timeout

    def __call__(self, req, sat, ctx):
        ui = self.ui
        self.show(req, sat, ctx)
        options = ["[y]es", "[n]o"]
        keys = "yn"
        if req.type == "exec":
            options += ["[a]lways this exact request", "[p]attern for this session", "[s]ave pattern"]
            keys += "aps"
        else:
            options.append("[a]lways this exact request")
            keys += "a"
        options += ["[d]eny always", "[v]iew detail"]
        keys += "dv"
        ui.say("  " + "   ".join(options))
        deadline = time.monotonic() + self.timeout
        while True:
            left = deadline - time.monotonic()
            if left <= 0:
                ui.say()
                return Decision(False, "timeout", "the user did not answer in %ds" % self.timeout)
            ui.say(ui.bold("  Allow? ") + ui.dim("(answer within %ds) " % left), end="")
            try:
                line = self.console.read_line(timeout=left, abort=lambda: sat.should_abort(req))
            except EOFError:
                return Decision(False, "user", "terminal closed")
            if line is None:
                ui.say()
                if sat.should_abort(req):
                    return Decision(False, "agent" if req.cancelled.is_set() else "session",
                                    "cancelled" if req.cancelled.is_set() else "session ended")
                continue
            ans = line.strip().lower()[:1]
            if ans == "y":
                return Decision(True)
            if ans == "n" or ans == "":
                ui.say(ui.dim("  Optional reason for the agent (Enter to skip): "), end="")
                why = self.console.read_line(timeout=60, abort=lambda: sat.should_abort(req)) or ""
                return Decision(False, "user", sanitise_reason(why) or "denied by the user")
            if ans == "a":
                return Decision(True, remember=("always",))
            if ans == "d":
                return Decision(False, "user", "denied by the user (always)", remember=("deny_always",))
            if ans in ("p", "s") and req.type == "exec":
                default = " ".join(shlex.quote(t) for t in (req.argv[:2] + ["*"] if len(req.argv) > 2 else req.argv))
                ui.say("  Pattern (shell-style words, * wildcards; a trailing * allows any further arguments).")
                ui.say("  Press Enter for: " + ui.bold(default))
                ui.say("  Pattern> ", end="")
                pat = self.console.read_line(timeout=60, abort=lambda: sat.should_abort(req))
                if pat is None:
                    return Decision(False, "timeout", "pattern entry timed out or was cancelled")
                try:
                    toks = shlex.split(pat.strip() or default)
                except ValueError as e:
                    ui.warn("invalid pattern: %s" % e)
                    continue
                if not toks or toks[0] in ("*", "?"):
                    ui.warn("the program name must not be a wildcard")
                    continue
                if not argv_match(toks[:-1] if toks[-1] == "*" else toks, req.argv, exact=toks[-1] != "*"):
                    ui.warn("that pattern does not even match this request")
                    continue
                return Decision(True, remember=("pattern" if ans == "p" else "pattern_persist", toks))
            if ans == "v":
                self.detail(req, sat, ctx)
                continue
            ui.warn("please answer y, n, a, p, s, d or v")

    # -- rendering ---------------------------------------------------------------------------

    def show(self, req, sat, ctx):
        ui = self.ui
        ui.say()
        ui.say(ui.c("yellow+bold", "── Request %s: %s " % (req.id[:6], req.type.upper())) +
               ui.c("yellow", "─" * 30))
        if req.type == "exec":
            text, flagged = render_argv(req.argv)
            ui.say("  " + ui.bold("Command   ") + ui.bold(text))
        elif req.type == "shell":
            text, flagged = visible(req.command, keep_newlines=True)
            lines = text.split("\n")
            ui.say("  " + ui.bold("Shell     ") + ui.bold(lines[0]))
            for l in lines[1:]:
                ui.say("            " + ui.bold(l))
            ui.say("  " + ui.c("magenta", "(run with sh -c: the whole string is shown, nothing is hidden)"))
        else:
            flagged = False
            ui.say("  " + ui.bold("%-9s " % req.type.replace("_", " ").title()) + ui.bold(visible(req.path)[0]))
        if flagged:
            ui.say("  " + ui.c("red+bold", "Warning: contains control characters, shown as escapes."))
        if req.type in ("exec", "shell"):
            ui.say("  Directory " + visible(req.cwd)[0])
            ui.say("  Timeout   %ds" % req.timeout_s)
        if req.type == "read_file":
            ui.say("  Range     offset %d, up to %d bytes" % (req.offset, req.max_bytes))
        if req.type == "write_file":
            ui.say("  Size      %d bytes%s" % (len(req.content), ", creating directories" if req.create_dirs else ""))
            lines = ctx["diff"]
            for l in lines[:60]:
                self._diff_line(l)
            if len(lines) > 60:
                ui.say(ui.dim("  ... %d more lines, press v to see all" % (len(lines) - 60)))
        ui.say("  Runs as   %s" % sat.user)
        if ctx.get("note"):
            ui.say("  Policy    " + ui.dim(ctx["note"]))
        ui.say()
        ui.say("  " + ui.c("yellow", "Agent says") + ui.dim(" (an unverified claim, not checked, not used for decisions):"))
        claim = '"%s"' % req.reason if req.reason else "(no reason given)"
        ui.say("    " + ui.c("dim+italic", claim))
        ui.say()

    def _diff_line(self, l):
        v = visible(l)[0]
        if l.startswith("+") and not l.startswith("+++"):
            v = self.ui.c("green", v)
        elif l.startswith("-") and not l.startswith("---"):
            v = self.ui.c("red", v)
        else:
            v = self.ui.dim(v)
        self.ui.say("    " + v)

    def detail(self, req, sat, ctx):
        ui = self.ui
        ui.say(ui.bold("  Detail"))
        ui.say("    id        %s (message %s)" % (req.id, req.mseq))
        if req.type == "exec":
            for i, a in enumerate(req.argv):
                ui.say("    argv[%d]   %s" % (i, json.dumps(a)))
        elif req.type == "shell":
            ui.say("    command   %s" % json.dumps(req.command))
        else:
            ui.say("    path      %s (requested as %s)" % (req.path, json.dumps(req.path_raw)))
        if req.type == "write_file":
            ui.say("    sha256    %s" % req.sha256)
            for l in ctx["diff"]:
                self._diff_line(l)
        if req.cwd:
            ui.say("    cwd       %s" % req.cwd)
        ui.say("    policy    %s" % (ctx.get("note") or "no rule matched, asking"))


# ---------------------------------------------------------------------------------------------
# Relay transport
# ---------------------------------------------------------------------------------------------

class SessionGone(Exception):
    """The relay says the session has ended (410)."""


class AuthFailure(Exception):
    """A relay response failed MAC or sequence verification."""


class RelayError(Exception):
    def __init__(self, status, message=""):
        Exception.__init__(self, "relay answered %s %s" % (status, message))
        self.status = status


class Offline(Exception):
    pass


class _NoDelayHTTP(http.client.HTTPConnection):
    def connect(self):
        http.client.HTTPConnection.connect(self)
        # urllib sends headers and body separately; without TCP_NODELAY Nagle plus delayed ACK
        # adds about 200 ms to every large request.
        self.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)


class _NoDelayHTTPS(http.client.HTTPSConnection):
    def connect(self):
        http.client.HTTPSConnection.connect(self)
        self.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)


class _HTTPHandler(urllib.request.HTTPHandler):
    def http_open(self, req):
        return self.do_open(_NoDelayHTTP, req)


class _HTTPSHandler(urllib.request.HTTPSHandler):
    def https_open(self, req):
        return self.do_open(_NoDelayHTTPS, req, context=self._context)


_OPENER = urllib.request.build_opener(_HTTPHandler, _HTTPSHandler)   # keeps proxy environment variables


def http_call(url, method, body, headers, timeout):
    """One HTTP request.  Returns (status, headers, body); raises URLError/OSError when unreachable."""
    req = urllib.request.Request(url, data=body if method == "POST" else None, method=method, headers=headers)
    try:
        with _OPENER.open(req, timeout=timeout) as r:
            return r.status, r.headers, r.read()
    except urllib.error.HTTPError as e:
        return e.code, e.headers, e.read()


class Channel:
    """Authenticated requests to the relay (K_s2r out, K_r2s in).

    There are two independent sequence counters, "poll" and "event", because the long poll is
    outstanding while events are posted.  Each channel is used by one request at a time.  A relay
    response echoes the request's sequence number and is MACed with K_r2s, so a replayed or
    swapped response is rejected.
    """

    def __init__(self, relay, session, k_s2r, k_r2s, stop, transport=http_call, warn=None):
        self.relay = relay.rstrip("/")
        self.session = session
        self.k_out, self.k_in = k_s2r, k_r2s
        self.seq = {"poll": 0, "event": 0}
        self.locks = {"poll": threading.Lock(), "event": threading.Lock()}
        self.stop = stop
        self.transport = transport
        self.warn = warn or (lambda m: None)

    def call(self, chan, api_path, payload, timeout=15, attempts=None):
        body = json.dumps(payload, separators=(",", ":")).encode()
        with self.locks[chan]:
            self.seq[chan] += 1
            seq = self.seq[chan]
            headers = {"Content-Type": "application/json", "X-GC-Session": self.session, "X-GC-Seq": str(seq),
                       "X-GC-Mac": message_mac(self.k_out, self.session, seq, "POST " + api_path, body)}
            delay, first_fail, tries = 1.0, None, 0
            while True:
                try:
                    status, hdrs, data = self.transport(self.relay + api_path, "POST", body, headers, timeout)
                    break
                except (urllib.error.URLError, OSError, ValueError) as e:
                    tries += 1
                    first_fail = first_fail or time.monotonic()
                    if (attempts and tries >= attempts) or self.stop.is_set():
                        raise Offline(str(e))
                    if time.monotonic() - first_fail > OFFLINE_LIMIT:
                        raise Offline("relay unreachable for %ds" % OFFLINE_LIMIT)
                    if tries == 1 or tries % 5 == 0:
                        self.warn("relay unreachable (%s), retrying" % getattr(e, "reason", e))
                    self.stop.wait(delay)
                    delay = min(delay * 2, 15)
        if status == 410:
            raise SessionGone()
        if status not in (200, 204):
            msg = ""
            try:
                msg = json.loads(data.decode()).get("message", "")
            except Exception:
                pass
            raise RelayError(status, msg)
        label = "%d %s" % (status, api_path)
        want = message_mac(self.k_in, self.session, seq, label, data)
        got = hdrs.get("X-GC-Mac", "")
        if (hdrs.get("X-GC-Session") != self.session or hdrs.get("X-GC-Seq") != str(seq)
                or not hmac.compare_digest(want, got)):
            raise AuthFailure("relay response failed authentication")
        if status == 204 or not data:
            return status, {}
        try:
            return status, json.loads(data.decode())
        except ValueError:
            raise AuthFailure("relay response is not valid JSON")


def is_private_host(host):
    """True for loopback, private, link-local and CGNAT (VPN, Netbird, Tailscale) addresses."""
    cgnat = ipaddress.ip_network("100.64.0.0/10")
    try:
        addrs = [ipaddress.ip_address(host)]
    except ValueError:
        if host == "localhost" or host.endswith(".localhost"):
            return True
        try:
            addrs = [ipaddress.ip_address(i[4][0]) for i in socket.getaddrinfo(host, None)]
        except (OSError, ValueError):
            return False
    return bool(addrs) and all(a.is_private or a.is_loopback or a.is_link_local or (a.version == 4 and a in cgnat)
                               for a in addrs)


def describe_transport(relay_url):
    """Return (label, warning or None) for the banner."""
    u = urllib.parse.urlparse(relay_url)
    if u.scheme == "https":
        return "https", None
    host = u.hostname or ""
    label = "http (MAC only)"
    if is_private_host(host):
        return label, None
    return label, ("Plain http to a non-private address: commands and output are readable on the way. "
                   "Use https, a VPN, an SSH tunnel or Netbird.")


# ---------------------------------------------------------------------------------------------
# The satellite
# ---------------------------------------------------------------------------------------------

class Satellite:
    def __init__(self, relay, name, workdir, ttl=7200, mode="ask", policy=None, config_dir=DEFAULT_CONFIG_DIR,
                 ui=None, console=None, approver=None, auto_for=900, approval_timeout=120, transport=http_call,
                 poll_hold=None, policy_path=None):
        self.relay = relay.rstrip("/")
        self.name = name
        self.scope = Scope(workdir, config_dir)
        self.workdir = self.scope.workdir
        self.ttl = ttl                      # seconds or None
        self.mode = mode
        self.config_dir = os.path.expanduser(config_dir)
        self.policy_path = os.path.expanduser(policy_path) if policy_path else os.path.join(self.config_dir, "policy.toml")
        self.policy = policy or Policy()
        self.ui = ui or Ui(colour=False)
        self.console = console or Console(None)
        self.approver = approver or TerminalApprover(self.ui, self.console, approval_timeout)
        self.auto_for = auto_for
        self.transport = transport
        self.user = getpass.getuser() if hasattr(os, "getuid") else "?"
        self.audit = AuditLog(config_dir, name)
        self.stop = threading.Event()
        self.end_reason = None
        self.chan = None
        self.session = None
        self.fingerprint = None
        self.pairing_id = None
        self.pairing_deadline = None
        self.inbox = queue.Queue()
        self.cancelled_ids = set()
        self.current = None                  # Request being executed
        self.last_mseq = 0
        self.expires = None                  # monotonic deadline or None
        self.started = None
        self.auto_until = None
        self._warned = set()
        self._fin_lock = threading.Lock()
        self._lock = threading.Lock()
        self._worker = None
        self.exit_code = 0

    # -- pairing --------------------------------------------------------------------------------

    def start_pairing(self):
        """Register this satellite and return the remaining pairing lifetime in seconds."""
        if self.pairing_id is None:
            self.pairing_id = secrets.token_urlsafe(24)
        body = json.dumps({"v": PROTOCOL, "name": self.name, "registration_id": self.pairing_id}).encode()
        started = time.monotonic()
        try:
            status, _, data = self.transport(self.relay + "/v1/pair/register", "POST", body,
                                             {"Content-Type": "application/json"}, 10)
        except (urllib.error.URLError, OSError) as e:
            raise RelayError(0, "cannot register with the relay: %s" % getattr(e, "reason", e))
        try:
            reply = json.loads(data.decode() or "{}")
        except ValueError:
            raise AuthFailure("malformed registration reply")
        if not isinstance(reply, dict):
            raise AuthFailure("malformed registration reply")
        if status != 200:
            self.pairing_id = None
            raise RelayError(status, reply.get("message", ""))
        remaining = reply.get("expires_in_s")
        if (isinstance(remaining, bool) or not isinstance(remaining, (int, float))
                or not math.isfinite(remaining) or remaining <= 0):
            raise AuthFailure("invalid pairing request lifetime")
        self.pairing_deadline = started + remaining
        return max(0, self.pairing_deadline - time.monotonic())

    def cancel_pairing(self):
        if self.pairing_id is None:
            return
        body = json.dumps({"v": PROTOCOL, "name": self.name, "registration_id": self.pairing_id}).encode()
        try:
            status, _, data = self.transport(self.relay + "/v1/pair/cancel", "POST", body,
                                             {"Content-Type": "application/json"}, 5)
        except (urllib.error.URLError, OSError) as e:
            raise RelayError(0, "cannot cancel pairing request: %s" % getattr(e, "reason", e))
        if status not in (200, 404):
            raise RelayError(status, "cannot cancel pairing request")
        self.pairing_id = None

    def pair(self, otp_text):
        """Pair with the relay.  Raises ValueError (bad input), RelayError or AuthFailure."""
        if self.pairing_id is None:
            raise RelayError(0, "register a pairing request first")
        otp = normalise_otp(otp_text)
        if self.scope.temp_dir is None:
            path = os.path.realpath(tempfile.mkdtemp(prefix="groundcontrol-", dir="/tmp"))
            st = os.lstat(path)
            self.scope.temp_dir = path
            self.scope.temp_identity = (st.st_dev, st.st_ino)
        prk = derive_prk(otp, self.name)
        cnonce = b64(secrets.token_bytes(16))
        body = json.dumps({
            "v": PROTOCOL, "name": self.name, "registration_id": self.pairing_id, "cnonce": cnonce,
            "info": {"os": "%s %s" % (platform.system(), platform.release()), "user": self.user,
                     "workdir": self.workdir, "temp_dir": self.scope.temp_dir,
                     "pyver": platform.python_version(), "caps": CAPS,
                     "ttl_s": self.ttl or 0, "mode": self.mode, "version": __version__},
            "proof": pair_proof(prk, self.name, cnonce)}).encode()
        try:
            status, _, data = self.transport(self.relay + "/v1/pair", "POST", body,
                                             {"Content-Type": "application/json"}, 30)
        except (urllib.error.URLError, OSError) as e:
            raise RelayError(0, "cannot reach the relay: %s" % getattr(e, "reason", e))
        try:
            reply = json.loads(data.decode() or "{}")
        except ValueError:
            reply = {}
        if status != 200:
            raise RelayError(status, reply.get("message", ""))
        snonce, session = reply.get("snonce"), reply.get("session")
        if not isinstance(snonce, str) or not isinstance(session, str) or not re.fullmatch(r"[A-Za-z0-9_-]{8,64}", session):
            raise AuthFailure("malformed pairing reply")
        # Mutual authentication: the relay must prove that it knows the OTP too.
        if not hmac.compare_digest(server_proof(prk, cnonce, snonce), str(reply.get("sproof", ""))):
            raise AuthFailure("the relay did not prove knowledge of the one-time password")
        k_s2r, k_r2s, self.fingerprint = derive_keys(prk, cnonce, snonce, session)
        self.session = session
        self.pairing_id = None
        self.audit.session = session
        self.chan = Channel(self.relay, session, k_s2r, k_r2s, self.stop, self.transport, self.ui.warn)
        relay_ttl = reply.get("ttl")
        if isinstance(relay_ttl, int) and relay_ttl > 0 and (self.ttl is None or relay_ttl < self.ttl):
            self.ttl = relay_ttl
        self.started = time.monotonic()
        self.expires = None if self.ttl is None else self.started + self.ttl
        if self.mode == "timed-auto":
            self.auto_until = self.started + self.auto_for
        self.audit.write("pair", name=self.name, relay=self.relay, ok=True, fingerprint=self.fingerprint)
        self.audit.write("session_start", name=self.name, workdir=self.workdir, mode=self.mode,
                         ttl_s=self.ttl, user=self.user, relay=self.relay)
        return self.fingerprint

    # -- lifetime -------------------------------------------------------------------------------

    def cleanup_temp(self):
        path = self.scope.temp_dir
        if path is None:
            return
        try:
            st = os.lstat(path)
            if not stat.S_ISDIR(st.st_mode) or (st.st_dev, st.st_ino) != self.scope.temp_identity:
                raise OSError("temporary directory was replaced; refusing to remove it")
            shutil.rmtree(path)
        except FileNotFoundError:
            pass
        except OSError as e:
            self.ui.warn("could not remove session temporary directory %s: %s" % (path, e))
            self.exit_code = 1
            return
        self.scope.temp_dir = None
        self.scope.temp_identity = None

    def remaining(self):
        return None if self.expires is None else max(0.0, self.expires - time.monotonic())

    def extend(self, seconds):
        if self.expires is None:
            return False
        self.expires += seconds
        self._warned.clear()
        self.audit.write("extend", seconds=seconds, remaining_s=int(self.remaining()))
        try:
            self.chan.call("event", "/v1/event", {"v": PROTOCOL, "id": "session", "kind": "extend",
                                                 "expires_in_s": int(self.remaining())}, attempts=3)
        except (Offline, RelayError, SessionGone, AuthFailure) as e:
            self.ui.warn("could not tell the relay about the extension (%s)" % e)
        return True

    def _check_ttl(self):
        rem = self.remaining()
        if rem is None:
            return
        if rem <= 0:
            self.finish("session time expired (ttl)")
            return
        for limit in (60, 300):
            if rem <= limit:
                if limit not in self._warned:
                    self._warned.update(l for l in (60, 300) if l >= limit)
                    self.ui.warn("session ends in %s. Type /extend 1h to prolong it." % fmt_duration(rem))
                break

    def should_abort(self, req=None):
        if self.stop.is_set():
            return True
        rem = self.remaining()
        if rem is not None and rem <= 0:
            return True
        return bool(req is not None and (req.cancelled.is_set() or req.id in self.cancelled_ids))

    def finish(self, reason, notify=True, exit_code=0):
        """End the session, once.  Kills a running command and says goodbye to the relay."""
        with self._fin_lock:
            if self.stop.is_set():
                return
            self.end_reason = reason
            self.exit_code = exit_code
            self.stop.set()
        cur = self.current
        if cur is not None:
            cur.cancelled.set()
            self._kill(cur)
        if notify and self.chan is not None:
            try:
                self.chan.call("event", "/v1/bye", {"v": PROTOCOL, "reason": reason}, timeout=5, attempts=1)
            except Exception:
                pass
        self.audit.write("session_end", reason=reason)
        self.ui.say()
        self.ui.say(self.ui.c("yellow+bold", "Session ended: ") + reason)
        self.ui.say(self.ui.dim("The agent has no access any more. Audit log: " + self.audit.path))

    # -- polling --------------------------------------------------------------------------------

    def _poll_loop(self):
        ack = 0
        while not self.stop.is_set():
            try:
                status, data = self.chan.call("poll", "/v1/poll", {"v": PROTOCOL, "ack": ack}, POLL_HTTP_TIMEOUT)
            except SessionGone:
                self.finish("the relay ended the session", notify=False)
                return
            except Offline as e:
                if not self.stop.is_set():
                    self.finish("lost the relay (%s)" % e, notify=False)
                return
            except AuthFailure as e:
                self.finish("SECURITY: %s, stopping" % e, notify=False, exit_code=1)
                return
            except RelayError as e:
                self.finish("relay error: %s" % e, notify=False, exit_code=1)
                return
            msgs = data.get("messages", []) if status == 200 else []
            for m in msgs if isinstance(msgs, list) else []:
                if not isinstance(m, dict) or not isinstance(m.get("mseq"), int):
                    continue
                if m["mseq"] <= self.last_mseq:
                    ack = max(ack, self.last_mseq)    # redelivery of something already handled
                    continue
                self.last_mseq = ack = m["mseq"]
                self._dispatch(m)

    def _dispatch(self, m):
        t = m.get("type")
        if t == "end":
            self.finish("ended by the agent (%s)" % sanitise_reason(m.get("reason", "")) if m.get("reason")
                        else "ended by the agent", notify=True)
        elif t == "cancel":
            target = str(m.get("target", ""))
            self.cancelled_ids.add(target)
            cur = self.current
            if cur is not None and cur.id == target:
                cur.cancelled.set()
                self._kill(cur)
        else:
            self.inbox.put(m)

    # -- main loop ------------------------------------------------------------------------------

    def run(self):
        """Serve requests until the session ends.  Returns the exit code."""
        threading.Thread(target=self._poll_loop, name="poll", daemon=True).start()
        try:
            while not self.stop.is_set():
                self._check_ttl()
                try:
                    m = self.inbox.get_nowait()
                except queue.Empty:
                    try:
                        line = self.console.read_line(timeout=0.2, abort=self.stop.is_set)
                    except EOFError:
                        self.finish("terminal closed")
                        break
                    if line is not None:
                        self._command(line.strip())
                    continue
                try:
                    self._handle(m)
                except Exception as e:          # never let one bad request kill the session loop
                    self.current = None
                    self.ui.err("internal error handling a request: %s" % e)
                    self.emit(str(m.get("id", ""))[:64], "error", message="internal error: %s" % e)
        except KeyboardInterrupt:
            self.finish("stopped by the user (Ctrl-C)", exit_code=130)
        w = self._worker
        if w is not None:
            w.join(5)
        self.cleanup_temp()
        self.audit.close()
        return self.exit_code

    def _command(self, line):
        ui = self.ui
        if not line:
            return
        parts = line.split()
        cmd = parts[0].lower()
        if cmd in ("/help", "/?", "help"):
            ui.say("  /status        show session state and time left")
            ui.say("  /extend 1h     prolong the session (30m, 2h, 1d)")
            ui.say("  /log [N]       show the last N audit entries (default 10)")
            ui.say("  /revoke        end the session now (the agent loses access)")
        elif cmd == "/status":
            self.show_status()
        elif cmd == "/extend":
            try:
                secs = parse_duration(parts[1]) if len(parts) > 1 else None
            except ValueError as e:
                ui.warn(str(e))
                return
            if secs is None:
                ui.warn("usage: /extend 30m")
            elif self.extend(secs):
                ui.ok("extended, %s left" % fmt_duration(self.remaining()))
            else:
                ui.info("this session has no time limit")
        elif cmd in ("/revoke", "/quit", "/exit"):
            self.finish("revoked by the user (/revoke)")
        elif cmd == "/log":
            n = int(parts[1]) if len(parts) > 1 and parts[1].isdigit() else 10
            for e in read_audit(self.config_dir, n, self.audit.path):
                ui.say("  " + format_audit_entry(e, ui))
        else:
            ui.warn("unknown command %s (try /help)" % cmd)

    def show_status(self):
        rem = self.remaining()
        busy = "running %s" % self.current.type if self.current else "idle"
        self.ui.say("  [%s] %s | %s left | %s | mode %s | /help for commands" % (
            self.fingerprint, self.name, fmt_duration(rem), busy, self.mode))

    # -- request handling -----------------------------------------------------------------------

    def emit(self, req_id, kind, **fields):
        payload = {"v": PROTOCOL, "id": req_id, "kind": kind}
        payload.update(fields)
        try:
            self.chan.call("event", "/v1/event", payload)
        except SessionGone:
            self.finish("the relay ended the session", notify=False)
        except (Offline, RelayError) as e:
            if not self.stop.is_set():
                self.finish("lost the relay (%s)" % e, notify=False)
        except AuthFailure as e:
            self.finish("SECURITY: %s, stopping" % e, notify=False, exit_code=1)

    def _validate(self, req):
        """Fill the request from the message and enforce the path scope.  Raises ValueError/ScopeError."""
        m = req.msg
        t = req.type
        if t not in _REQUEST_TYPES and t != "get_policy":
            raise ValueError("unsupported request type %r" % (t,))
        if not req.id or len(req.id) > 64:
            raise ValueError("bad request id")
        if t in ("exec", "shell"):
            cwd = m.get("cwd") or "."
            if not isinstance(cwd, str):
                raise ValueError("cwd must be a string")
            req.cwd = self.scope.resolve(cwd)
            if not os.path.isdir(req.cwd):
                raise ValueError("cwd is not a directory")
            try:
                req.timeout_s = max(1, min(MAX_TIMEOUT, int(m.get("timeout_s") or DEFAULT_TIMEOUT)))
            except (TypeError, ValueError):
                raise ValueError("bad timeout_s")
            if m.get("env"):
                raise ValueError("env is not supported by this satellite")
        if t == "exec":
            argv = m.get("argv")
            if not (isinstance(argv, list) and argv and all(isinstance(a, str) and "\0" not in a for a in argv)):
                raise ValueError("argv must be a non-empty list of strings")
            if len(argv) > 1000 or sum(len(a) for a in argv) > 100000:
                raise ValueError("argv too large")
            req.argv = argv
        elif t == "shell":
            c = m.get("command")
            if not isinstance(c, str) or not c.strip() or "\0" in c or len(c) > 100000:
                raise ValueError("command must be a non-empty string")
            req.command = c
        elif t in ("read_file", "write_file", "list_dir"):
            raw = m.get("path", ".") if t == "list_dir" else m.get("path")
            req.path_raw = raw
            req.path = self.scope.resolve(raw)
            if t == "read_file":
                req.offset = max(0, int(m.get("offset") or 0))
                req.max_bytes = max(1, min(READ_CAP, int(m.get("max_bytes") or READ_CAP)))
            elif t == "write_file":
                try:
                    req.content = base64.b64decode(m.get("content_b64", ""), validate=True)
                except (binascii.Error, ValueError, TypeError):
                    raise ValueError("content_b64 is not valid base64")
                if len(req.content) > WRITE_CAP:
                    raise ValueError("content too large (max %d bytes)" % WRITE_CAP)
                req.sha256 = hashlib.sha256(req.content).hexdigest()
                req.create_dirs = bool(m.get("create_dirs"))
                if os.path.isdir(req.path):
                    raise ValueError("path is a directory")

    def decide(self, req):
        """Return (action, by, note) with action allow | ask | deny.  The reason is never consulted."""
        if req.type == "get_policy":
            return "allow", "mode", "policy sharing"
        # Built-in protection of the config directory, independent of the policy file.
        if req.type == "exec":
            hit = req.argv[0] and self.scope.in_config(req.argv[0], req.cwd)
            hit = hit or any(self.scope.in_config(p, req.cwd) for p in path_candidates(req.argv))
            hit = hit or self.scope.in_config(req.cwd)
        elif req.type == "shell":
            hit = (self.scope.config_dir in req.command or self.config_dir in req.command
                   or self.scope.in_config(req.cwd))
        else:
            hit = False
        if hit:
            return "deny", "policy", "builtin: the Groundcontrol config directory is protected"
        action, rule = self.policy.evaluate(req, self.scope)
        if action == "deny":
            return "deny", "policy", rule.label()
        if action == "ask":
            return "ask", None, rule.label()
        if action == "allow":
            return "allow", "policy", rule.label()
        # No rule matched: the mode decides.  shell is never auto-allowed here.
        if self.mode in ("readonly-auto", "timed-auto") and req.type in ("read_file", "list_dir"):
            return "allow", "mode", "mode %s" % self.mode
        if (self.mode == "timed-auto" and self.auto_until and time.monotonic() < self.auto_until
                and req.type in ("exec", "write_file")):
            return "allow", "mode", "mode timed-auto (%s of the window left)" % fmt_duration(self.auto_until - time.monotonic())
        return "ask", None, "no rule matched"

    def _handle(self, m):
        req = Request(m)
        if req.id in self.cancelled_ids:
            self.emit(req.id, "error", message="cancelled by the agent", cancelled=True)
            return
        if self.current is not None:
            self.emit(req.id, "error", message="busy: another request is running")
            return
        try:
            self._validate(req)
        except (ValueError, ScopeError) as e:
            self.audit.write("request", **req.audit_fields(), decision="deny", decided_by="policy", deny_reason=str(e))
            self.ui.warn("refused %s request: %s" % (req.type, e))
            self.emit(req.id, "error", message=str(e))
            return
        action, by, note = self.decide(req)
        ctx = {"note": note}
        if req.type == "write_file":
            old = None
            if os.path.isfile(req.path):
                with open(req.path, "rb") as f:
                    old = f.read(READ_CAP)
            ctx["diff"] = make_diff(os.path.relpath(req.path, self.workdir), old, req.content)
        decision = None
        if action == "ask":
            self.emit(req.id, "pending")
            try:
                decision = self.approver(req, self, ctx)
            except Exception as e:  # a broken approver must fail closed
                decision = Decision(False, "user", "approval failed: %s" % e)
        elif action == "allow":
            decision = Decision(True, by)
        else:
            decision = Decision(False, "policy", "denied by policy: %s" % note)
        if self.stop.is_set():
            return
        if req.id in self.cancelled_ids or req.cancelled.is_set():
            self.audit.write("request", **req.audit_fields(), decision="deny", decided_by="agent", deny_reason="cancelled")
            self.emit(req.id, "error", message="cancelled by the agent", cancelled=True)
            return
        if decision.remember:
            self._remember(req, decision)
        if action == "ask":
            decided_by = decision.by                      # user, timeout, agent, session
        else:
            decided_by = "%s:%s" % (by if decision.allow else "policy", note)
        self.audit.write("request", **req.audit_fields(), decision="allow" if decision.allow else "deny",
                         decided_by=decided_by, rule=note, deny_reason=None if decision.allow else decision.reason)
        if not decision.allow:
            self.ui.say(self.ui.c("red", "✘ denied") + " %s %s (%s)" % (req.type, req.id[:6], decision.reason))
            self.emit(req.id, "denied", reason=decision.reason or "denied", by=decision.by)
            return
        if action == "allow":
            self.ui.say(self.ui.c("green", "✔ auto-approved") + " %s %s (%s)" % (
                req.type, self._short(req), note))
            if req.type == "get_policy" and req.reason:
                self.ui.say("  Agent says (unverified claim): " + req.reason)
        self.emit(req.id, "approved")
        req.started = time.monotonic()
        if req.type == "get_policy":
            result = {"mode": self.mode, "rules": [{"source": rule.source, **rule.data} for rule in self.policy.rules],
                      "timed_auto_remaining_s": max(0, self.auto_until - time.monotonic()) if self.auto_until else 0,
                      "note": ("Policy is advisory; deny overrides ask and allow, shell patterns cannot auto-allow, "
                               "and the config directory remains protected. Local decisions are authoritative.")}
            if len(json.dumps(result, ensure_ascii=True).encode()) > 200 * 1024:
                self.emit(req.id, "error", message="policy is too large to share")
            else:
                self.emit(req.id, "result", policy=result)
            self.audit.write("result", id=req.id, duration_s=round(time.monotonic() - req.started, 3))
        elif req.type in ("exec", "shell"):
            self.current = req
            self._worker = threading.Thread(target=self._run_process, args=(req,), name="exec", daemon=True)
            self._worker.start()
        else:
            self.current = req
            try:
                self._run_file_verb(req)
            finally:
                self.current = None

    def _short(self, req):
        if req.type == "exec":
            return render_argv(req.argv)[0][:80]
        if req.type == "shell":
            return visible(req.command)[0][:80]
        if req.type == "get_policy":
            return "effective policy"
        return visible(req.path)[0]

    def _remember(self, req, decision):
        """Apply 'always', 'pattern' and 'deny always' answers."""
        kind = decision.remember[0]
        d = {"name": "%s by the user %s" % (kind.replace("_", " "), now_iso()[:10])}
        if kind in ("pattern", "pattern_persist"):
            toks = decision.remember[1]
            prefix = toks[:-1] if toks[-1] == "*" else toks
            d.update(action="allow", type="exec", argv=prefix, exact=toks[-1] != "*")
            if kind == "pattern":
                self.policy.rules.append(Rule(d, "session"))
                self.ui.ok("allowed for this session: " + " ".join(shlex.quote(t) for t in toks))
                return
        else:
            d["action"] = "allow" if kind == "always" else "deny"
            d["type"] = req.type
            if req.type == "exec":
                d.update(argv=req.argv, exact=True, cwd=req.cwd)
            elif req.type == "shell":
                d.update(command=req.command, cwd=req.cwd)
            else:
                d.update(path=req.path, exact=True)
                if req.type == "write_file":
                    d["sha256"] = req.sha256
        try:
            with open(self.policy_path, "a", encoding="utf-8") as f:
                f.write(rule_to_toml(d))
            self.policy.rules.append(Rule(d, "policy"))
            self.ui.ok("saved to %s: %s" % (self.policy_path, "allow pattern" if kind == "pattern_persist" else
                                           ("allow" if kind == "always" else "deny") + " this exact request"))
        except OSError as e:
            self.policy.rules.append(Rule(d, "session"))
            self.ui.warn("could not write %s (%s), rule kept for this session only" % (self.policy_path, e))

    # -- executing ------------------------------------------------------------------------------

    def _kill(self, req):
        p = req.proc
        if p is None or p.poll() is not None:
            return
        try:
            os.killpg(p.pid, signal.SIGTERM)
        except OSError:
            return

        def hard():
            time.sleep(2)
            if p.poll() is None:
                try:
                    os.killpg(p.pid, signal.SIGKILL)
                except OSError:
                    pass
        threading.Thread(target=hard, daemon=True).start()

    def _run_process(self, req):
        out = {"n": 0, "sent": 0, "truncated": False, "bytes": {"stdout": 0, "stderr": 0}}
        lock = threading.Lock()
        argv = req.argv if req.type == "exec" else ["/bin/sh", "-c", req.command]
        try:
            proc = subprocess.Popen(argv, cwd=req.cwd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                    stderr=subprocess.PIPE, start_new_session=True)
        except OSError as e:
            self.audit.write("result", id=req.id, exit_code=None, signal=None, stdout_bytes=0, stderr_bytes=0,
                             duration_s=0, error=str(e))
            self.emit(req.id, "error", message="cannot start: %s" % e)
            self.current = None
            return
        req.proc = proc

        def pump(stream, label):
            while True:
                try:
                    data = os.read(stream.fileno(), CHUNK)
                except OSError:
                    break
                if not data:
                    break
                with lock:
                    out["bytes"][label] += len(data)
                    room = OUTPUT_CAP - out["sent"]
                    if room <= 0:
                        out["truncated"] = True
                        continue
                    if len(data) > room:
                        data = data[:room]
                        out["truncated"] = True
                    out["sent"] += len(data)
                    out["n"] += 1
                    n = out["n"]
                self.emit(req.id, "output", stream=label, n=n, data_b64=b64(data))

        readers = [threading.Thread(target=pump, args=(proc.stdout, "stdout"), daemon=True),
                   threading.Thread(target=pump, args=(proc.stderr, "stderr"), daemon=True)]
        for r in readers:
            r.start()
        timed_out = False
        while proc.poll() is None:
            if time.monotonic() - req.started > req.timeout_s and not timed_out:
                timed_out = True
                self._kill(req)
            if self.stop.is_set() or req.cancelled.is_set():
                self._kill(req)
            time.sleep(0.05)
        for r in readers:
            r.join(3)
        rc = proc.returncode
        sig = None
        if rc is not None and rc < 0:
            try:
                sig = signal.Signals(-rc).name
            except ValueError:
                sig = str(-rc)
            rc = None
        dur = round(time.monotonic() - req.started, 3)
        cancelled = req.cancelled.is_set() and not self.stop.is_set()
        if not self.stop.is_set():
            self.emit(req.id, "exit", code=rc, signal=sig, total_bytes=out["bytes"]["stdout"] + out["bytes"]["stderr"],
                      truncated=out["truncated"], timed_out=timed_out, cancelled=cancelled, duration_s=dur)
        self.audit.write("result", id=req.id, exit_code=rc, signal=sig, stdout_bytes=out["bytes"]["stdout"],
                         stderr_bytes=out["bytes"]["stderr"], duration_s=dur, truncated=out["truncated"],
                         timed_out=timed_out, cancelled=cancelled)
        self.current = None

    def _run_file_verb(self, req):
        t0 = time.monotonic()
        stats = {"id": req.id, "exit_code": 0, "signal": None, "stdout_bytes": 0, "stderr_bytes": 0}
        try:
            if req.type == "read_file":
                data, size, more = self._read(req)
                n = 0
                for i in range(0, len(data), CHUNK):
                    n += 1
                    self.emit(req.id, "output", stream="stdout", n=n, data_b64=b64(data[i:i + CHUNK]))
                stats["stdout_bytes"] = len(data)
                self.emit(req.id, "result", size=size, offset=req.offset, bytes=len(data), truncated=more)
            elif req.type == "write_file":
                created = self._write(req)
                stats["stdout_bytes"] = 0
                self.emit(req.id, "result", path=req.path, bytes=len(req.content), created=created)
            else:
                entries, more = self._list(req)
                self.emit(req.id, "result", path=req.path, entries=entries, truncated=more)
        except (OSError, ValueError) as e:
            stats["exit_code"] = None
            stats["error"] = str(e)
            self.emit(req.id, "error", message=str(e))
        stats["duration_s"] = round(time.monotonic() - t0, 3)
        self.audit.write("result", **stats)

    def _read(self, req):
        # O_NOFOLLOW: the path was resolved already, never follow a link swapped in since then.
        fd = os.open(req.path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise ValueError("not a regular file")
            os.lseek(fd, req.offset, os.SEEK_SET)
            chunks, left = [], req.max_bytes
            while left > 0:
                b = os.read(fd, min(left, CHUNK))
                if not b:
                    break
                chunks.append(b)
                left -= len(b)
            data = b"".join(chunks)
            return data, st.st_size, req.offset + len(data) < st.st_size
        finally:
            os.close(fd)

    def _write(self, req):
        parent = os.path.dirname(req.path)
        if req.create_dirs:
            os.makedirs(parent, exist_ok=True)
        existed = os.path.exists(req.path)
        fd = os.open(req.path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o644)
        try:
            view = memoryview(req.content)
            while view:                      # os.write may write less than asked
                view = view[os.write(fd, view):]
        finally:
            os.close(fd)
        return not existed

    def _list(self, req):
        if not os.path.isdir(req.path):
            raise ValueError("not a directory")
        entries = []
        names = sorted(os.listdir(req.path))
        for name in names[:LIST_CAP]:
            full = os.path.join(req.path, name)
            try:
                st = os.lstat(full)
            except OSError:
                continue
            kind = "link" if stat.S_ISLNK(st.st_mode) else "dir" if stat.S_ISDIR(st.st_mode) else \
                "file" if stat.S_ISREG(st.st_mode) else "other"
            entries.append({"name": name, "type": kind, "size": st.st_size, "mtime": int(st.st_mtime)})
        # the config directory is invisible to the agent even when it lies inside the workdir
        entries = [e for e in entries if not _is_within(os.path.join(req.path, e["name"]), self.scope.config_dir)]
        return entries, len(names) > LIST_CAP


# ---------------------------------------------------------------------------------------------
# Command line
# ---------------------------------------------------------------------------------------------

DESCRIPTION = """\
Groundcontrol satellite {version}

Lets an LLM agent work on THIS machine for a limited time, with every request approved by you at
this terminal. It only makes outbound HTTP requests to the Groundcontrol relay (a long poll), it
needs no open ports, and it stops (and exits) when the session ends.

Start it in a foreground terminal. It registers a pairing request; ask the agent to find it and
give you a one-time password (XXXX-XXXX). Enter it before the pairing request expires.
"""

EPILOG = """\
examples:
  satellite.py --relay https://example.org/groundcontrol --name devbox
      pair, then serve the current directory for 2 hours, asking about every request
  satellite.py --relay http://10.0.0.5:5467 --name devbox --workdir ~/project --ttl 30m
  satellite.py --relay http://127.0.0.1:5467 --name devbox --mode readonly-auto --ttl inf
  satellite.py log --last 20
      show the 20 most recent audit log entries

commands at the idle prompt:  /status  /extend 1h  /log [N]  /revoke  /help

files (in --config-dir, default ~/.groundcontrol):
  policy.toml        allow / ask / deny rules (created with a commented default on first run)
  audit/*.jsonl      append-only audit log, one file per session

docs: docs/satellite.md   exit status: 0 session ended, 1 error, 2 refused to start, 130 Ctrl-C
"""


def build_parser():
    p = argparse.ArgumentParser(prog="satellite.py", description=DESCRIPTION.format(version=__version__),
                                epilog=EPILOG, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--version", action="version", version="satellite.py " + __version__)
    p.add_argument("--relay", metavar="URL", required=True,
                   help="Groundcontrol relay URL including any path prefix, e.g. https://host/groundcontrol "
                        "or http://10.0.0.5:5467 (printed by the install_instructions tool)")
    p.add_argument("--name", metavar="NAME", default=None,
                   help="name of this satellite, as the agent knows it (letters, digits, . _ -; max 32). "
                        "Default: the short host name")
    p.add_argument("--workdir", metavar="DIR", default=".",
                   help="the only directory the agent may touch: file access and working directories are "
                        "confined to it (default: current directory)")
    p.add_argument("--ttl", metavar="DURATION", default=DEFAULT_TTL,
                   help="lifetime of the session, e.g. 30m, 2h, 1d; inf, forever or 0 for no limit "
                        "(default: %(default)s). The session ends and the satellite exits afterwards; "
                        "extend it with /extend at the prompt")
    p.add_argument("--mode", choices=MODES, default="ask",
                   help="ask: follow the policy, ask about everything else (default); "
                        "readonly-auto: also approve read_file and list_dir inside allowed directories; "
                        "timed-auto: also approve other non-denied requests (never shell) for --auto-for")
    p.add_argument("--auto-for", metavar="DURATION", default="15m",
                   help="length of the automatic window in timed-auto mode (default: %(default)s)")
    p.add_argument("--policy", metavar="FILE", default=None,
                   help="policy file (default: POLICY in --config-dir, created on first run)")
    p.add_argument("--config-dir", metavar="DIR", default=DEFAULT_CONFIG_DIR,
                   help="configuration, policy and audit log directory (default: %(default)s, mode 0700)")
    p.add_argument("--approval-timeout", metavar="SECONDS", type=int, default=120,
                   help="deny a request nobody answered after this long (default: %(default)s)")
    p.add_argument("--no-color", "--no-colour", dest="no_color", action="store_true",
                   help="plain output (also set by the NO_COLOR environment variable or a non-TTY)")
    p.add_argument("--allow-root", action="store_true",
                   help="allow running as root (refused by default: run unprivileged)")
    return p


def log_main(argv):
    p = argparse.ArgumentParser(prog="satellite.py log", description="Show the audit log.")
    p.add_argument("--last", type=int, default=20, metavar="N", help="number of entries (default 20, 0 = all)")
    p.add_argument("--config-dir", default=DEFAULT_CONFIG_DIR)
    p.add_argument("--file", metavar="FILE", default=None, help="one audit file instead of all sessions")
    p.add_argument("--json", action="store_true", help="print raw JSON lines")
    p.add_argument("--no-color", "--no-colour", dest="no_color", action="store_true")
    a = p.parse_args(argv)
    ui = Ui(colour=False if a.no_color else None)
    try:
        entries = read_audit(a.config_dir, a.last, a.file)
    except OSError as e:
        ui.err("no audit log found (%s)" % e)
        return 1
    for e in entries:
        e.pop("_file", None)
        ui.say(json.dumps(e) if a.json else format_audit_entry(e, ui))
    if not entries:
        ui.info("the audit log is empty")
    return 0


def default_name():
    n = re.sub(r"[^A-Za-z0-9._-]", "-", socket.gethostname().split(".")[0])[:32].strip("-.")
    return n or "satellite"


def banner(sat, ui, relay, transport, warning):
    ui.say()
    ui.say(ui.c("cyan+bold", "Groundcontrol satellite %s" % __version__))
    rows = [("Name", sat.name), ("Relay", "%s   [%s]" % (relay, ui.c("green" if transport == "https" else "yellow", transport))),
            ("Workdir", sat.workdir), ("Mode", sat.mode + (" (auto window %s)" % fmt_duration(sat.auto_for)
                                                           if sat.mode == "timed-auto" else "")),
            ("Lifetime", "%s%s" % (fmt_duration(sat.ttl), "" if sat.ttl is None else
                                   " (ends about %s)" % datetime.fromtimestamp(time.time() + sat.ttl).strftime("%H:%M")))]
    if sat.fingerprint:
        rows.append(("Fingerprint", ui.bold(sat.fingerprint) + "  (the agent can show the same one: compare them)"))
        rows.append(("Session temp", sat.scope.temp_dir + "  (removed when the session ends)"))
    for k, v in rows:
        ui.say("  %-12s%s" % (k, v))
    if warning:
        ui.warn(warning)
    if not sat.fingerprint:
        ui.info("The paired agent can request the effective policy rules and mode without another prompt.")
    ui.say()


class _Graceful(Exception):
    pass


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv and argv[0] == "log":
        return log_main(argv[1:])
    args = build_parser().parse_args(argv)
    ui = Ui(colour=False if args.no_color else None)
    # Human presence: refuse to run without an interactive terminal.
    if not sys.stdin.isatty():
        ui.err("stdin is not a terminal. The satellite needs a human at a foreground terminal, so it "
               "cannot run from a pipe, cron, nohup or a background job.")
        return 2
    if hasattr(os, "geteuid") and os.geteuid() == 0 and not args.allow_root:
        ui.err("refusing to run as root. Run the satellite as an unprivileged user (or pass --allow-root).")
        return 2
    name = args.name or default_name()
    if not NAME_RE.match(name):
        ui.err("invalid --name: use letters, digits, '.', '_' and '-', at most 32 characters")
        return 2
    try:
        ttl = parse_duration(args.ttl)
        auto_for = parse_duration(args.auto_for) or 900
    except ValueError as e:
        ui.err(str(e))
        return 2
    parsed = urllib.parse.urlparse(args.relay)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        ui.err("--relay must be an http:// or https:// URL")
        return 2
    workdir = os.path.realpath(os.path.expanduser(args.workdir))
    if not os.path.isdir(workdir):
        ui.err("workdir does not exist: %s" % workdir)
        return 2
    config_dir = os.path.expanduser(args.config_dir)
    ensure_private_dir(config_dir)
    policy_path = args.policy or os.path.join(config_dir, "policy.toml")
    if not os.path.exists(policy_path):
        if args.policy:
            ui.err("policy file not found: %s" % policy_path)
            return 2
        fd = os.open(policy_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(DEFAULT_POLICY)
        ui.info("created a default policy at %s (read it, then edit it to taste)" % policy_path)
    try:
        policy = Policy.load(policy_path)
    except (PolicyError, OSError, ValueError) as e:
        ui.err("cannot load the policy %s: %s" % (policy_path, e))
        return 2

    console = Console(sys.stdin.fileno())
    sat = Satellite(args.relay, name, workdir, ttl, args.mode, policy, config_dir, ui, console,
                    auto_for=auto_for, approval_timeout=args.approval_timeout, policy_path=policy_path)
    label, warning = describe_transport(args.relay)
    banner(sat, ui, args.relay.rstrip("/"), label, warning)
    def on_signal(signum, frame):
        raise _Graceful(signal.Signals(signum).name)
    for s in (signal.SIGTERM, getattr(signal, "SIGHUP", signal.SIGTERM)):
        signal.signal(s, on_signal)

    try:
        try:
            remaining = sat.start_pairing()
        except (RelayError, AuthFailure) as e:
            ui.err("could not register pairing request: %s" % e)
            return 1
        ui.say(ui.bold("Pairing request registered for %s." % name))
        ui.say("Ask your agent to find it and give you the one-time password.")
        ui.say("Enter it within %s. Nothing is possible before that." % fmt_duration(remaining))
        ui.say()
        failures = 0
        while True:
            ui.say(ui.bold("One-time password: "), end="")
            try:
                line = console.read_line(timeout=max(0, sat.pairing_deadline - time.monotonic()))
            except EOFError:
                return 1
            if line is None or time.monotonic() >= sat.pairing_deadline:
                ui.err("pairing request expired; restart the satellite to try again")
                return 1
            try:
                sat.pair(line)
                break
            except ValueError as e:
                ui.warn(str(e))
            except OSError as e:
                ui.err("could not create or use the session temporary directory: %s" % e)
                return 1
            except (RelayError, AuthFailure) as e:
                failures += 1
                st = getattr(e, "status", None)
                if st == 401:
                    ui.err("wrong password (the agent's request allows only 3 attempts)")
                elif st == 429:
                    ui.err("too many wrong attempts: restart the satellite to request a new pairing.")
                    sat.audit.write("pair", name=name, ok=False, error="attempts exhausted")
                    return 1
                elif st == 404:
                    ui.err("pairing request expired or was cancelled; restart the satellite")
                    return 1
                elif st == 409:
                    ui.err("the agent has not issued a password yet; ask it to pair %r" % name)
                elif st == 0:
                    ui.err(str(e))
                else:
                    ui.err("pairing failed: %s" % e)
                sat.audit.write("pair", name=name, ok=False, error=str(e))
                if failures >= 3:
                    ui.err("giving up after 3 failed attempts")
                    return 1
        ui.say()
        ui.ok("paired. Session fingerprint: " + ui.bold(sat.fingerprint) + ui.dim("  (compare with what the agent shows)"))
        banner(sat, ui, args.relay.rstrip("/"), label, warning)
        ui.say(ui.dim("Waiting for requests. Every request is shown here for approval. Type /help for commands, "
                      "/revoke or Ctrl-C to end the session."))
        return sat.run()
    except (KeyboardInterrupt, _Graceful) as e:
        sat.finish("stopped by the user (%s)" % ("Ctrl-C" if isinstance(e, KeyboardInterrupt) else e), exit_code=130)
        return 130
    finally:
        if sat.pairing_id is not None:
            try:
                sat.cancel_pairing()
            except RelayError as e:
                ui.warn("could not cancel pairing request; it will expire: %s" % e)
        sat.cleanup_temp()


if __name__ == "__main__":
    sys.exit(main())
