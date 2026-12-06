#!/usr/bin/env python3
"""Cross-platform CLI protocol v2 smoke tests for compiled native-lite-server."""

import json
import subprocess
import sys


def run_bin(binary, args, stdin_bytes=b""):
    return subprocess.run(
        [binary, *args],
        input=stdin_bytes,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=30,
    )


def assert_auth_error(proc, label, forbidden_secret=None):
    assert proc.returncode == 2, f"{label}: expected exit 2, got {proc.returncode}; stderr={proc.stderr!r}"
    stdout_text = proc.stdout.decode("utf-8", errors="replace")
    lines = [ln for ln in stdout_text.splitlines() if ln.strip()]
    assert len(lines) == 1, f"{label}: expected exactly 1 stdout JSON line, got {lines!r}"
    event = json.loads(lines[0])
    assert event.get("event") == "authResult", f"{label}: unexpected event {event!r}"
    assert event.get("ok") is False, f"{label}: expected ok=false, got {event!r}"
    assert isinstance(event.get("reason"), str) and event["reason"], f"{label}: missing reason in {event!r}"
    if forbidden_secret:
        assert forbidden_secret not in stdout_text, f"{label}: secret leaked to stdout"
        assert forbidden_secret not in proc.stderr.decode("utf-8", errors="replace"), f"{label}: secret leaked to stderr"


def main():
    if len(sys.argv) != 2:
        print(f"usage: {sys.argv[0]} <native-lite-server>", file=sys.stderr)
        return 2
    binary = sys.argv[1]

    # 1. --help and -h exit 0 with unified usage text.
    for flag in ("--help", "-h"):
        proc = run_bin(binary, [flag])
        assert proc.returncode == 0, f"{flag}: expected exit 0, got {proc.returncode}; stderr={proc.stderr!r}"
        out = proc.stdout.decode("utf-8", errors="replace")
        for token in ("--runtime-dir", "--base-dir", "--host", "--port", "--login", "--authenticate"):
            assert token in out, f"{flag}: missing {token} in help output: {out!r}"

    # 2. Removed legacy flags, unknown flags, and invalid/missing values exit 2.
    bad_arg_cases = [
        ["--serve"],
        ["--serve", "session", "12340"],
        ["--login", "user:pass"],
        ["--login", "--authenticate"],
        ["--authenticate", "--login"],
        ["--code-from-file"],
        ["--log-level", "info"],
        ["--unknown-flag"],
        ["--port"],
        ["--port", "0"],
        ["--port", "not-a-port"],
        ["--port", "70000"],
        ["--runtime-dir"],
        ["--base-dir"],
        ["--host"],
        ["--proxy", "--authenticate"],
        ["--proxy", "--login"],
        ["--host", "--help"],
    ]
    for args in bad_arg_cases:
        proc = run_bin(binary, args)
        assert proc.returncode == 2, f"args {args}: expected exit 2, got {proc.returncode}"
        assert proc.stdout == b"", f"args {args}: expected empty stdout, got {proc.stdout!r}"
        assert proc.stderr.strip() != b"", f"args {args}: expected error on stderr"

    # 3. --authenticate with empty / invalid / incomplete stdin JSON exits 2 and
    #    emits exactly one authResult error JSON line on stdout.
    assert_auth_error(run_bin(binary, ["--authenticate"], b""), "empty stdin")
    assert_auth_error(run_bin(binary, ["--authenticate"], b"not-json\n"), "malformed json")
    assert_auth_error(
        run_bin(binary, ["--authenticate"], b'{"username":"alice@example.com"}\n'),
        "missing password",
    )
    assert_auth_error(
        run_bin(binary, ["--authenticate"], b'{"username":"","password":"top-secret-pw"}\n'),
        "empty username",
        forbidden_secret="top-secret-pw",
    )
    assert_auth_error(
        run_bin(binary, ["--authenticate"], b'{"username":"alice@example.com","password":""}\n'),
        "empty password",
    )

    # 4. --login with empty / incomplete interactive input exits 2 with prompts/errors
    #    on stderr and empty stdout (never leaks password or emits JSON authResult).
    login_bad_cases = [
        ("login empty stdin", b"", None),
        ("login missing password", b"alice@example.com\n", None),
        ("login empty password", b"alice@example.com\n\n", None),
        ("login empty username", b"   \ntop-secret-pw\n", "top-secret-pw"),
    ]
    for label, payload, secret in login_bad_cases:
        proc = run_bin(binary, ["--login"], payload)
        assert proc.returncode == 2, f"{label}: expected exit 2, got {proc.returncode}; stderr={proc.stderr!r}"
        assert proc.stdout == b"", f"{label}: expected empty stdout, got {proc.stdout!r}"
        stderr_text = proc.stderr.decode("utf-8", errors="replace")
        assert "Apple ID:" in stderr_text, f"{label}: missing Apple ID prompt in stderr={stderr_text!r}"
        if secret:
            assert secret not in stderr_text, f"{label}: secret leaked to stderr"

    # 5. Inline --login user:password must exit 2 and never echo the secret to stderr.
    proc_inline = run_bin(binary, ["--login", "alice@example.com:inline-secret-999"])
    assert proc_inline.returncode == 2, f"inline login: expected exit 2, got {proc_inline.returncode}"
    assert proc_inline.stdout == b"", f"inline login: expected empty stdout, got {proc_inline.stdout!r}"
    inline_err = proc_inline.stderr.decode("utf-8", errors="replace")
    assert "interactively" in inline_err, f"inline login: missing hint in stderr={inline_err!r}"
    assert "inline-secret-999" not in inline_err, f"inline login: password leaked to stderr={inline_err!r}"

    print(f"smoke_cli_v2: all checks passed for {binary}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
