import argparse
import json
from pathlib import Path
import sys
from . import __version__
from .analyzer import analyze, compare, read_input, read_stream

DEMO = """# Fictional teaching example, not a deployment template
PermitRootLogin yes
PasswordAuthentication yes
PermitEmptyPasswords no
PubkeyAuthentication yes
StrictModes yes
KbdInteractiveAuthentication yes
LogLevel INFO
X11Forwarding no
PermitUserEnvironment no
AllowAgentForwarding no
AllowTcpForwarding no
PermitTunnel no
MaxAuthTries 4
"""


def terminal_safe(value):
    return "".join(c if c.isprintable() else f"\\x{ord(c):02x}" for c in str(value))


def _load_source(path):
    if str(path) == "-":
        stream = getattr(sys.stdin, "buffer", None)
        if stream is None:
            raise ValueError("Binary stdin is unavailable")
        return read_stream(stream), "stdin"
    return read_input(path), str(path)


def _format_compare_state(state):
    location = f" (line {state['line']})" if state["line"] else ""
    if state["value"] is None:
        return f"no value{location}" if state["line"] else "missing"
    return f"{terminal_safe(state['value'])}{location}"


def _print_finding_header(prefix, item):
    location = f" (line {item['line']})" if item["line"] else ""
    value = f": {terminal_safe(item['value'])}" if item["value"] is not None else ""
    print(f"{prefix}[{item['status']}] {item['check']}{location}{value}")


def main(argv=None):
    parser = argparse.ArgumentParser(description="Offline OpenSSH server configuration observations. No automatic changes.")
    parser.add_argument("--version", action="version", version=__version__)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--config", type=Path, metavar="FILE", help="Read a file (or - for stdin); inspect explicit global options only")
    source.add_argument("--effective", type=Path, metavar="FILE", help="Read previously captured sshd -T output (or - for stdin)")
    source.add_argument("--compare", nargs=2, type=Path, metavar=("BEFORE", "AFTER"), help="Compare two snapshots (one may be - for stdin)")
    source.add_argument("--demo", action="store_true", help="Analyze a fictional configuration without host inspection")
    parser.add_argument("--mode", choices=("effective", "config"), default=None, help="Interpretation mode for --compare (default: effective)")
    parser.add_argument("--format", choices=("text", "json"), default="text")
    parser.add_argument("--strict", action="store_true", help="Exit 2 on UNKNOWN, otherwise 1 on WARN, otherwise 0")
    args = parser.parse_args(argv)
    if args.compare is None and args.mode is not None:
        parser.error("--mode can only be used with --compare")
    if args.compare is not None and str(args.compare[0]) == "-" and str(args.compare[1]) == "-":
        print("Cannot analyze input: stdin ('-') can only be used once", file=sys.stderr)
        return 2
    try:
        if args.compare is not None:
            before_text, before_source = _load_source(args.compare[0])
            after_text, after_source = _load_source(args.compare[1])
            result = compare(
                before_text,
                after_text,
                effective=(args.mode or "effective") == "effective",
                before_source=before_source,
                after_source=after_source,
            )
        elif args.demo:
            result = analyze(DEMO, effective=False, source="fictional demo")
        else:
            path = args.config if args.config is not None else args.effective
            text, label = _load_source(path)
            result = analyze(text, effective=args.effective is not None, source=label)
    except (OSError, ValueError) as exc:
        print(f"Cannot analyze input: {terminal_safe(exc)}", file=sys.stderr)
        return 2
    result.update(tool_version=__version__, demo=args.demo)
    if args.format == "json":
        print(json.dumps(result, indent=2, ensure_ascii=True))
    elif args.compare is not None:
        summary = result["summary"]
        print(f"ssh-config-check {__version__} | {terminal_safe(result['before']['source'])} -> {terminal_safe(result['after']['source'])}")
        print(f"Mode: {result['mode']} | Coverage: partial")
        print(f"Changed: {summary['CHANGED']} | Unchanged: {summary['UNCHANGED']} | Unknowns: before {summary['BEFORE_UNKNOWN']}, after {summary['AFTER_UNKNOWN']}")
        if result["changes"]:
            print()
            for item in result["changes"]:
                left, right = item["before"], item["after"]
                print(f"[{left['status']} -> {right['status']}] {item['check']}: {_format_compare_state(left)} -> {_format_compare_state(right)}")
        else:
            print(f"\nNo changes among the {summary['UNCHANGED']} supported scalar options.")
        for label, side in (("Before", result["before"]), ("After", result["after"])):
            for item in side["extra_findings"]:
                _print_finding_header(f"\n{label} ", item)
        for note in result["limitations"]:
            print(f"\nScope: {note}")
    else:
        print(f"ssh-config-check {__version__} | {terminal_safe(result['source'])}")
        print(f"Mode: {result['mode']} | Coverage: partial")
        for item in result["findings"]:
            _print_finding_header("\n", item)
            print(f"  Why: {terminal_safe(item['explanation'])}")
            print(f"  Next: {terminal_safe(item['suggestion'])}")
        for note in result["limitations"]:
            print(f"\nScope: {note}")
    if args.strict:
        if args.compare is not None:
            has_unknown = result["summary"]["BEFORE_UNKNOWN"] or result["summary"]["AFTER_UNKNOWN"]
            return 2 if has_unknown else 1 if result["summary"]["AFTER_WARN"] else 0
        return 2 if result["summary"].get("UNKNOWN") else 1 if result["summary"].get("WARN") else 0
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
