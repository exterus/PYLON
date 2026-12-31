"""Read-only PYLON CLI installation planner. No apply operation."""
import argparse
import os
from pathlib import Path
import re
import shutil
import stat
import sys

SOURCE = Path(__file__).resolve().parents[1]
FILES = ("VERSION", "pylon.sh", "modules/wireless/wireless.sh", "scripts/pylon-legacy.sh")
EXISTING = ("opt/pylon", "usr/local/bin/pylon.sh", "var/lib/pylon-audit", "etc/pylon")


def inspect(root, relative):
    """Do not descend through links or ambiguous parents."""
    path = root
    for part in Path(relative).parts:
        path /= part
        try:
            mode = path.lstat().st_mode
        except FileNotFoundError:
            return "absent"
        except OSError:
            return "unknown"
        if stat.S_ISLNK(mode):
            return "link"
        if not stat.S_ISDIR(mode):
            if path != root / relative:
                return "blocked"
            return "file" if stat.S_ISREG(mode) else "special"
    return "directory"


def check(source, system, preview, lookup=shutil.which):
    result = 0
    for name in FILES:
        if (inspect(source, name) != "file" or
                not os.access(source / name, os.R_OK) or
                (name.endswith(".sh") and not os.access(source / name, os.X_OK))):
            print("BLOCKED source", name)
            return 2
    try:
        version = (source / "VERSION").read_text(encoding="ascii")
    except (OSError, UnicodeError):
        return 2
    if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+(?:-[a-zA-Z0-9.-]+)?\n?", version):
        print("BLOCKED malformed VERSION")
        return 2
    version = version.strip()
    print("PYLON", version, "| CLI plan only")
    try:
        kali = any(line in ('ID=kali', 'ID="kali"') for line in
                   (system / "etc/os-release").read_text().splitlines())
    except (OSError, UnicodeError):
        kali = False
    if not kali:
        print("REVIEW Kali environment unconfirmed")
        result = 1
    for tool in ("bash", "python3", "sha256sum", "flock", "systemctl", "journalctl",
                 "iw", "ip", "nmcli", "nft", "macchanger", "iwconfig", "ethtool", "rfkill"):
        if not lookup(tool):
            print("REVIEW missing from PATH", tool)
            result = 1
    for item in EXISTING:
        state = inspect(system, item)
        if state != "absent":
            print("REVIEW preserve /" + item, state)
            result = 1
    base = "opt/pylon-cli"
    entry = "usr/local/bin/pylon"
    for item in (base, entry):
        state = inspect(system, item)
        if state != "absent":
            print("BLOCKED destination /" + item, state)
            result = 2
    if preview:
        if result == 2:
            print("Plan withheld due to destination conflict")
        else:
            prefix = "/" + base + "/" + version
            print("PROPOSED root:root 0755 directories under", prefix)
            for name in FILES:
                mode = "0644" if name == "VERSION" else "0755"
                print("COPY root:root", mode, name, "->", prefix + "/" + name)
            print("WRAPPER root:root 0755 /" + entry, "->", prefix + "/pylon.sh")
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_mutually_exclusive_group(required=True)
    modes.add_argument("--check", action="store_true")
    modes.add_argument("--dry-run", action="store_true")
    args = parser.parse_args()
    result = check(SOURCE, Path("/"), args.dry_run)
    print(("PASS", "REVIEW", "BLOCKED")[result], "| No installation performed")
    return result


if __name__ == "__main__":
    sys.exit(main())
