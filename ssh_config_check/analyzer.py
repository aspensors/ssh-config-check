"""A deliberately limited parser, not an implementation of sshd_config(5)."""
from collections import Counter
from dataclasses import asdict, dataclass
import re
import shlex

MAX_BYTES = 1024 * 1024
INT_MAX = 2_147_483_647
BOOL = {"yes", "no"}


def _parse_positive_int(raw):
    if not re.fullmatch(r"[0-9]{1,10}", raw):
        return None
    number = int(raw)
    if number < 1 or number > INT_MAX:
        return None
    return str(number)


# Only these single-valued options are interpreted. Unknown options are inventoried.
VALUES = {
    "permitrootlogin": {"yes", "no", "prohibit-password", "without-password", "forced-commands-only"},
    "passwordauthentication": BOOL,
    "permitemptypasswords": BOOL,
    "pubkeyauthentication": BOOL,
    "strictmodes": BOOL,
    "kbdinteractiveauthentication": BOOL,
    "loglevel": {"QUIET", "FATAL", "ERROR", "INFO", "VERBOSE", "DEBUG", "DEBUG1", "DEBUG2", "DEBUG3"},
    "x11forwarding": BOOL,
    "permituserenvironment": BOOL,
    "allowagentforwarding": BOOL,
    "allowtcpforwarding": {"yes", "no", "local", "remote", "all"},
    "permittunnel": {"yes", "no", "point-to-point", "ethernet"},
    "maxauthtries": _parse_positive_int,
}
NOTES = {
    "permitrootlogin": ("Controls authentication as root; restrictions depend on the displayed value.", "Review whether direct root access is needed; verify an alternative administrator login first."),
    "passwordauthentication": ("Controls password authentication; AuthenticationMethods may require it as an MFA factor.", "Review authentication policy, MFA and network exposure before changing access."),
    "permitemptypasswords": ("Controls empty-password authentication, subject to other authentication conditions.", "Review account policy and disable empty passwords where not explicitly required."),
    "pubkeyauthentication": ("Controls public-key authentication; the displayed value is an observation of this option only.", "Review available authentication methods; this alone does not prove a vulnerability."),
    "strictmodes": ("Controls OpenSSH ownership/mode checks for user files; actual permissions are not inspected.", "Review file permissions and any exception to ownership/mode checks."),
    "kbdinteractiveauthentication": ("Keyboard-interactive may provide PAM or MFA; enabled does not imply a weakness.", "Review PAM and AuthenticationMethods together."),
    "loglevel": ("Logging policy affects visibility and may expose extra details at debug levels.", "Review audit requirements and avoid persistent debug logging unless needed."),
    "x11forwarding": ("Controls X11 forwarding; enabling it expands session attack surface when graphical forwarding is unused.", "Disable X11 forwarding unless a required workflow depends on it."),
    "permituserenvironment": ("Controls user-supplied environment variables; enabling it may bypass restrictions on some systems. Pattern lists are not assessed.", "Keep disabled unless explicitly required and review any allowed variable names."),
    "allowagentforwarding": ("Controls SSH agent forwarding; forwarding can expose the client agent socket to privileged users on the remote host.", "Disable agent forwarding where unused, or limit it per context with Match."),
    "allowtcpforwarding": ("Controls TCP port forwarding; local and remote restrict direction compared to yes/all, and PermitOpen is not inspected.", "Review whether port forwarding is needed and narrow it with local, remote, no or Match."),
    "permittunnel": ("Controls tun(4) device forwarding for Layer 2/3 tunneling; modes other than no allow tunnel creation where permitted.", "Keep set to no unless SSH tunneling is explicitly required and scoped."),
    "maxauthtries": ("Limits authentication attempts per connection; OpenSSH counts failures and offers against this threshold.", "Review whether a value above 6 is needed alongside brute-force controls and authentication policy."),
}


@dataclass
class Finding:
    check: str
    status: str
    value: str | None
    line: int | None
    explanation: str
    suggestion: str


def _normalize_value(key, raw):
    spec = VALUES[key]
    if callable(spec):
        return spec(raw)
    candidate = raw.upper() if key == "loglevel" else raw.lower()
    return candidate if candidate in spec else None


def _needs_review(key, value):
    return (
        (key == "permitrootlogin" and value == "yes")
        or (key in {"passwordauthentication", "permitemptypasswords", "x11forwarding", "permituserenvironment", "allowagentforwarding"} and value == "yes")
        or (key in {"pubkeyauthentication", "strictmodes"} and value == "no")
        or (key == "loglevel" and value in {"QUIET", "DEBUG", "DEBUG1", "DEBUG2", "DEBUG3"})
        or (key == "allowtcpforwarding" and value in {"yes", "all"})
        or (key == "permittunnel" and value != "no")
        or (key == "maxauthtries" and int(value) > 6)
    )


def analyze(text, *, effective=False, source="provided text"):
    if len(text.encode("utf-8")) > MAX_BYTES:
        raise ValueError("Input exceeds the 1 MiB limit")
    findings, options, skipped, effective_duplicates = [], {}, set(), set()
    global_scope_known = True
    for number, raw in enumerate(text.split("\n"), 1):
        raw = raw.removesuffix("\r")
        if any(ord(c) < 32 and c != "\t" or ord(c) == 127 for c in raw):
            findings.append(Finding("syntax", "UNKNOWN", None, number, "Control characters in input.", "Use an unmodified UTF-8 text configuration."))
            global_scope_known = False
            continue
        stripped = raw.lstrip()
        if not stripped or stripped.startswith("#"):
            continue
        directive = re.fullmatch(r"([A-Za-z][A-Za-z0-9]*)(?:[ \t]*=[ \t]*|[ \t]+)(.*)", stripped)
        if directive:
            key, arguments = directive.group(1).lower(), directive.group(2)
        elif re.fullmatch(r"[A-Za-z][A-Za-z0-9]*", stripped):
            key, arguments = stripped.lower(), ""
        else:
            findings.append(Finding("syntax", "UNKNOWN", None, number, "Unsupported directive syntax; remaining global scope is uncertain.", "Validate the original file with sshd -t."))
            global_scope_known = False
            continue
        # shlex supplies quoted-value handling for our supported subset only.
        # OpenSSH only treats '#' at the start of a line as a comment.
        try:
            lexer = shlex.shlex(arguments, posix=True)
            lexer.whitespace_split = True
            lexer.commenters = ""
            lexer.quotes = "\"'"
            lexer.escape = ""
            args = list(lexer)
        except ValueError:
            findings.append(Finding("syntax", "UNKNOWN", None, number, "Unclosed quote or unsupported escaping.", "Validate the original file with sshd -t."))
            global_scope_known = False
            continue
        if key in {"include", "match"}:
            findings.append(Finding(key, "UNKNOWN", " ".join(args), number,
                "Include files and Match contexts are not evaluated by this offline parser.",
                "Capture sshd -T -f FILE -C user=USER,host=HOST,addr=IP for each relevant connection context."))
            if key == "match":
                global_scope_known = False
            continue
        if not global_scope_known:
            continue
        if key not in VALUES:
            skipped.add(key)
            continue
        normalized = _normalize_value(key, args[0]) if len(args) == 1 else None
        if normalized is None:
            findings.append(Finding(key, "UNKNOWN", " ".join(args), number, "Unsupported value or syntax.", "Validate with your installed OpenSSH version using sshd -t."))
            # Never use a later declaration to mask an invalid first value.
            options.setdefault(key, (None, number))
            continue
        if key in options:
            if effective:
                # sshd -T output should not contain duplicate supported scalar options.
                effective_duplicates.add(key)
                findings.append(Finding("duplicate", "UNKNOWN", key, number,
                    "Repeated supported option in effective output; captured sshd -T output should contain one value per scalar option.",
                    "Recapture a single sshd -T run into a clean file or pipe directly via stdin."))
            else:
                findings.append(Finding("duplicate", "INFO", key, number,
                    "Repeated supported option; the first global declaration is retained.",
                    "Review directive order; use authentic sshd -T output to resolve effective values."))
        else:
            options[key] = (normalized, number)
    for key in VALUES:
        value, line = options.get(key, (None, None))
        why, next_step = NOTES[key]
        if key in effective_duplicates:
            findings.append(Finding(key, "UNKNOWN", None, line,
                "Repeated in effective output; no single value is trusted.",
                "Recapture sshd -T output for a single configuration and connection context."))
            continue
        if value is None:
            missing_note = (
                "No interpretable value in effective output; version-dependent defaults are not assumed."
                if effective else
                "No interpretable global value; version-dependent defaults are not assumed."
            )
            findings.append(Finding(key, "UNKNOWN", None, line, missing_note, "Capture sshd -T output for the relevant configuration and context."))
            continue
        findings.append(Finding(key, "WARN" if _needs_review(key, value) else "INFO", value, line, why, next_step))
    return {
        "schema_version": 1, "source": source, "mode": "effective-output" if effective else "static-global",
        "coverage": "partial", "unassessed_directives": sorted(skipped),
        "limitations": [
            f"Only {len(VALUES)} explicit scalar options are assessed. No security score or PASS verdict.",
            "Static mode does not resolve Include, Match, defaults, command-line overrides or all OpenSSH syntax.",
            "Effective-output mode trusts the supplied text; its origin and connection context are not verified.",
            "A WARN is a review prompt, not proof of a vulnerability. INFO is not proof of security.",
            "Running service state, actual access, PAM, keys, algorithms and filesystem permissions are not checked.",
        ],
        "summary": dict(Counter(item.status for item in findings)),
        "findings": [asdict(item) for item in findings],
    }


def _snapshot_meta(report):
    extra_findings = report["findings"][:-len(VALUES)]
    return {
        "source": report["source"],
        "summary": report["summary"],
        "unassessed_directives": report["unassessed_directives"],
        "extra_findings": extra_findings,
    }


def compare(before_text, after_text, *, effective=True, before_source="before", after_source="after"):
    before = analyze(before_text, effective=effective, source=before_source)
    after = analyze(after_text, effective=effective, source=after_source)
    before_options = {item["check"]: item for item in before["findings"][-len(VALUES):]}
    after_options = {item["check"]: item for item in after["findings"][-len(VALUES):]}
    changes = []
    for key in VALUES:
        left, right = before_options[key], after_options[key]
        if (left["status"], left["value"]) != (right["status"], right["value"]):
            changes.append({
                "check": key,
                "before": {"status": left["status"], "value": left["value"], "line": left["line"]},
                "after": {"status": right["status"], "value": right["value"], "line": right["line"]},
            })
    return {
        "schema_version": 1,
        "comparison": True,
        "mode": before["mode"],
        "coverage": "partial",
        "before": _snapshot_meta(before),
        "after": _snapshot_meta(after),
        "changes": changes,
        "limitations": [
            f"Only {len(VALUES)} explicit scalar options are compared. No security score or PASS verdict.",
            "Static mode does not resolve Include, Match, defaults, command-line overrides or all OpenSSH syntax.",
            "Effective-output mode trusts the supplied text; its origin and connection context are not verified.",
            "Unchanged values can still differ in unassessed directives, Include files or Match contexts.",
            "A changed status is a review prompt, not proof of improvement or regression.",
        ],
        "summary": {
            "CHANGED": len(changes),
            "UNCHANGED": len(VALUES) - len(changes),
            "BEFORE_UNKNOWN": before["summary"].get("UNKNOWN", 0),
            "AFTER_UNKNOWN": after["summary"].get("UNKNOWN", 0),
            "AFTER_WARN": after["summary"].get("WARN", 0),
        },
    }


def _decode_bytes(raw):
    if len(raw) > MAX_BYTES:
        raise ValueError("Input exceeds the 1 MiB limit")
    return raw.decode("utf-8-sig")


def read_stream(stream):
    return _decode_bytes(stream.read(MAX_BYTES + 1))


def read_input(path):
    with path.open("rb") as stream:
        return read_stream(stream)
