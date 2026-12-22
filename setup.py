#!/usr/bin/env python3
"""Check Tailcat and configure the CLIProxyAPI client key on the trusted server."""

import argparse
import getpass
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

config = Path(os.environ.get("XDG_CONFIG_HOME", ""))
if not config.is_absolute():
    config = Path.home() / ".config"
token_file = config / "osbx" / "cliproxy.token"
router_file = config / "t3code-cliproxy-credential.json"


def check_tailcat():
    executable = shutil.which("tailcat")
    if executable:
        try:
            result = subprocess.run([executable, "version"], capture_output=True, text=True, timeout=5)
            version = re.search(r"v?(\d+)\.(\d+)", result.stdout + result.stderr)
            if result.returncode == 0 and version and tuple(map(int, version.groups())) >= (0, 8):
                print("[OK] Tailcat", version[0])
                return True
        except (OSError, subprocess.TimeoutExpired):
            pass
    print("[Missing] Install Tailcat 0.8+ on PATH from https://github.com/tailscale/tailcat/releases")
    return False


def valid(value):
    return isinstance(value, str) and re.fullmatch(r"[!-~]+", value) is not None


def current_key():
    path = token_file if token_file.exists() else router_file
    try:
        if os.name != "nt" and path.stat().st_mode & 0o777 != 0o600:
            return False
        value = path.read_text(encoding="utf-8").strip()
        if path == router_file:
            value = json.loads(value)["token"]
        return valid(value)
    except (OSError, ValueError, KeyError, TypeError):
        return False


def save_key(value):
    token_file.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    fd, name = tempfile.mkstemp(dir=token_file.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as file:
            if os.name != "nt":
                os.fchmod(fd, 0o600)
            file.write(value + "\n")
        os.replace(name, token_file)
    finally:
        Path(name).unlink(missing_ok=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--gpu", action="store_true", help="GPU host only. Check Tailcat without accessing provider keys.")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--check", action="store_true", help="Read-only, noninteractive validation")
    mode.add_argument("--reconfigure", action="store_true", help="Replace the osbx client key on the trusted server")
    args = parser.parse_args()
    ready = check_tailcat()
    if args.gpu:
        return 0 if ready else 1

    configured = current_key()
    if configured:
        print("[OK] CLIProxyAPI client key configured")
    if not args.check and (args.reconfigure or not configured):
        print("Use a client key from your CLIProxyAPI server's API Keys page.")
        print("Only run this step on the trusted server. The key is saved in", token_file)
        while True:
            value = getpass.getpass("CLIProxyAPI client key: ").strip()
            if valid(value):
                save_key(value)
                configured = True
                break
            print("Enter a nonempty key without whitespace.")
    if not configured:
        print("[Missing] Run python3 setup.py to configure a private CLIProxyAPI client key.")
    return 0 if ready and configured else 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (EOFError, KeyboardInterrupt):
        sys.exit(130)
    except OSError as error:
        sys.exit(f"Could not configure the private key file: {error.strerror}")
