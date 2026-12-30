#!/usr/bin/env python3
"""PYLON independent, read-only host/evidence audit. Python 3.9+.
No network scans, service changes, evidence copies, or raw secret/log output.
"""
import argparse
import ast
from collections import Counter
import datetime
import hashlib
import ipaddress
import json
import os
import pwd
import re
import shutil
import stat
import subprocess
import sys
import tempfile
from pathlib import Path

VERSION = "0.1.1"
ROOT = Path("/opt/pylon")
BASE = ROOT / "telemetry"
ARCHIVE = BASE / "archive"
PROCESSED = BASE / "processed"
INCOMING = Path("/srv/pylon-ingest/incoming")
CAPTURE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}-[0-9]{8}-[0-9]{6}Z-full\Z")
LINE = re.compile(r"([0-9a-fA-F]{64}) [ *]([A-Za-z0-9_.-]+)\Z")
COMMAND_ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C",
               "SYSTEMD_PAGER": "cat", "SYSTEMD_COLORS": "0"}
SCRIPTS = ("capture-stats.sh", "dns-intelligence.py", "engine-health.sh",
           "ingest-firewall.sh", "intrusion-detection.py", "network-telemetry.py",
           "normalize-80211.py", "normalize-worker.py", "pylon-dashboard.sh",
           "pylon-ingest.py", "pylon-normalize.sh", "tls-fingerprints.py")
SERVICES = ("suricata.service", "pylon-ssh.service", "pylon-dashboard.service",
            "pylon-ingest-ssh.service", "pylon-ingest-firewall.service")
LEVELS = ("PASS", "WARN", "FAIL", "SKIP", "INFO")


class AuditError(Exception):
    pass


class BudgetError(AuditError):
    pass


class Report:
    def __init__(self):
        self.rows = []

    def add(self, status, check, detail):
        assert status in LEVELS
        self.rows.append({"status": status, "check": check, "detail": detail})

    def check(self, condition, check, good, bad, severity="FAIL"):
        self.add("PASS" if condition else severity, check, good if condition else bad)

    def render(self, as_json=False):
        totals = {k: sum(r["status"] == k for r in self.rows) for k in LEVELS}
        verdict = ("FAIL" if totals["FAIL"] else "REVIEW" if
                   totals["WARN"] or totals["SKIP"] else "PASS")
        utc = datetime.datetime.now(datetime.timezone.utc).isoformat()
        if as_json:
            print(json.dumps({"version": VERSION, "utc": utc, "verdict": verdict,
                              "counts": totals, "checks": self.rows}, indent=2))
        else:
            print("===== PYLON READ-ONLY AUDIT =====")
            print(f"Version: {VERSION} | UTC: {utc}")
            for row in self.rows:
                print(f'{row["status"]:4} | {row["check"]} | {row["detail"]}')
            print("===== AUDIT SUMMARY =====")
            print(" | ".join(f"{k}={v}" for k, v in totals.items()))
            print("Audit verdict:", verdict)
        return 2 if totals["FAIL"] else 1 if totals["WARN"] or totals["SKIP"] else 0


def command(*args, timeout=15):
    exe = shutil.which(args[0], path=COMMAND_ENV["PATH"])
    if not exe:
        return None
    try:
        return subprocess.run([exe, *args[1:]], env=COMMAND_ENV,
                              stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL, text=True,
                              errors="replace", timeout=timeout, check=False)
    except (OSError, subprocess.TimeoutExpired):
        return None


def directory_fd(path):
    """Open all path components without following symlinks."""
    path = Path(path)
    if not path.is_absolute() or ".." in path.parts:
        raise AuditError("Absolute non-traversing path required")
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    fd = os.open("/", flags)
    try:
        for part in path.parts[1:]:
            child = os.open(part, flags, dir_fd=fd)
            os.close(fd)
            fd = child
        return fd
    except BaseException:
        os.close(fd)
        raise


def plain_stat(path):
    path = Path(path)
    fd = directory_fd(path.parent)
    try:
        return os.stat(path.name, dir_fd=fd, follow_symlinks=False)
    finally:
        os.close(fd)


def checked_file(fd, name):
    if not re.fullmatch(r"[A-Za-z0-9_.-]+", name) or name in (".", ".."):
        raise AuditError("Unsafe filename")
    child = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK |
                    os.O_CLOEXEC, dir_fd=fd)
    try:
        st = os.fstat(child)
        if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
            raise AuditError("Not a single-link regular file")
        return child, st
    except BaseException:
        os.close(child)
        raise


def signature(st):
    return (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns)


def read_small(fd, name, limit=65536):
    child, before = checked_file(fd, name)
    with os.fdopen(child, "rb") as f:
        if before.st_size > limit:
            raise AuditError("Text file exceeds limit")
        data = f.read(limit + 1)
        if len(data) > limit or signature(before) != signature(os.fstat(f.fileno())):
            raise AuditError("File changed during read")
        return data


class Budget:
    def __init__(self, limit):
        self.remaining = limit
        self.used = 0

    def hash(self, fd, name, frames=None):
        child, before = checked_file(fd, name)
        with os.fdopen(child, "rb") as f:
            if before.st_size > self.remaining:
                raise BudgetError("Read budget exhausted")
            h = hashlib.sha256()
            total = frame_count = 0
            while True:
                if frames is not None:
                    data = f.readline(min(64, self.remaining + 1))
                else:
                    data = f.read(min(1024 * 1024, self.remaining + 1))
                if not data:
                    break
                if len(data) > self.remaining:
                    raise BudgetError("Read budget exhausted")
                self.remaining -= len(data)
                self.used += len(data)
                total += len(data)
                h.update(data)
                if frames is not None:
                    frame_count += 1
                    if data not in (f"{frame_count}\n".encode(), f"{frame_count}\r\n".encode()):
                        raise AuditError("Nonsequential frame index")
            if frames is not None and frame_count != frames:
                raise AuditError("Frame index count differs from metadata")
            if total != before.st_size or signature(before) != signature(os.fstat(f.fileno())):
                raise AuditError("File changed during hashing")
            return h.hexdigest()


def manifest_entries(data, expected):
    lines = data.decode("ascii", errors="strict").splitlines()
    entries = {}
    for line in lines:
        match = LINE.fullmatch(line)
        if not match:
            raise AuditError("Invalid manifest syntax")
        digest, name = match.groups()
        if name not in expected or name in entries:
            raise AuditError("Unexpected or duplicate manifest entry")
        entries[name] = digest.lower()
    if set(entries) != set(expected):
        raise AuditError("Missing manifest entries")
    return entries


def root_path_safe(path):
    for part in [Path("/"), *reversed(Path(path).parents), Path(path)]:
        st = plain_stat(part) if part != Path("/") else os.lstat("/")
        if st.st_uid != 0 or st.st_mode & 0o022 or stat.S_ISLNK(st.st_mode):
            return False
    return True


def directory_check(report, label, path, uid, mode):
    try:
        fd = directory_fd(path)
        try:
            s = os.fstat(fd)
            good = uid is not None and s.st_uid == uid and stat.S_IMODE(s.st_mode) == mode
        finally:
            os.close(fd)
        report.check(good, label, "Expected owner and mode", "Unexpected owner or mode")
    except (OSError, AuditError):
        report.add("FAIL", label, "Missing, inaccessible or symlinked directory")


def get_user(name):
    try:
        return pwd.getpwnam(name)
    except KeyError:
        return None


def host_permissions(report):
    for path in (ROOT, ROOT / "bin", BASE):
        try:
            s = plain_stat(path)
            good = stat.S_ISDIR(s.st_mode) and root_path_safe(path)
            report.check(good, str(path), "Root-owned, no group/other-write ancestry",
                         "Unsafe ownership, write permissions or ancestry")
        except (OSError, AuditError):
            report.add("FAIL", str(path), "Directory missing or inaccessible")
    for name in SCRIPTS:
        try:
            p = ROOT / "bin" / name
            s = plain_stat(p)
            good = stat.S_ISREG(s.st_mode) and s.st_nlink == 1 and root_path_safe(p)
            report.check(good, "script/" + name, "Protected source and ancestry",
                         "Source not a protected, ordinary root-owned file")
            if good:
                fd = directory_fd(p.parent)
                try:
                    code = read_small(fd, p.name, 1024 * 1024)
                finally:
                    os.close(fd)
                try:
                    if p.suffix == ".py":
                        ast.parse(code)
                        valid = True
                    else:
                        bash = shutil.which("bash", path=COMMAND_ENV["PATH"])
                        valid = bool(bash and subprocess.run(
                            [bash, "--noprofile", "--norc", "-n"], input=code,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                            env=COMMAND_ENV, timeout=10, check=False).returncode == 0)
                    report.check(valid, "syntax/" + name, "Static syntax valid", "Syntax check failed")
                except (SyntaxError, ValueError, subprocess.TimeoutExpired, OSError):
                    report.add("FAIL", "syntax/" + name, "Static syntax check failed")
        except (OSError, AuditError):
            report.add("FAIL", "script/" + name, "Missing or inaccessible")
    users = {u: get_user(u) for u in ("pylon-ingest", "pylon-normalize")}
    for name, user in users.items():
        report.check(bool(user and user.pw_uid != 0 and
                          user.pw_shell.rsplit("/", 1)[-1] in ("nologin", "false")),
                     "identity/" + name, "Non-root account; non-login shell",
                     "Missing or unsuitable service identity")
    ing, norm = users.values()
    report.check(bool(ing and norm and ing.pw_uid != norm.pw_uid),
                 "identity/separation", "Distinct service UIDs", "Service UIDs not distinct")
    directory_check(report, "archive", ARCHIVE, 0, 0o750)
    directory_check(report, "archive/private staging", ARCHIVE / ".staging", 0, 0o700)
    directory_check(report, "ingestion state", Path("/var/lib/pylon-ingest"), 0, 0o700)
    directory_check(report, "ingestion dropbox", INCOMING, ing.pw_uid if ing else None, 0o700)
    directory_check(report, "normalization state", Path("/var/lib/pylon-normalize"),
                    norm.pw_uid if norm else None, 0o700)
    # Publication root may retain setgid but must not allow group/other writes.
    try:
        s = plain_stat(PROCESSED)
        report.check(bool(norm and stat.S_ISDIR(s.st_mode) and s.st_uid == norm.pw_uid
                          and not s.st_mode & 0o022 and s.st_mode & 0o700 == 0o700),
                     "processed root", "Normalizer-owned; group/other cannot write",
                     "Unexpected publication root permissions")
    except (OSError, AuditError):
        report.add("FAIL", "processed root", "Missing or inaccessible")
    try:
        report.check(root_path_safe(INCOMING.parent), "SFTP chroot ancestry",
                     "Root-owned, no group/other write", "Unsafe chroot ancestry")
    except (OSError, AuditError):
        report.add("FAIL", "SFTP chroot ancestry", "Cannot verify")
    try:
        archive_group = plain_stat(ARCHIVE).st_gid
        ngroups = set(os.getgrouplist(norm.pw_name, norm.pw_gid)) if norm else set()
        igroups = set(os.getgrouplist(ing.pw_name, ing.pw_gid)) if ing else set()
        # Ingestion transport must not share the operator/archive reader group.
        report.check(bool(norm and ing and archive_group != 0 and archive_group in ngroups
                          and archive_group not in igroups and 0 not in ngroups and 0 not in igroups),
                     "identity/archive groups", "Normalizer can read archive; transport cannot",
                     "Review archive group and service account memberships")
    except (OSError, AuditError):
        report.add("FAIL", "identity/archive groups", "Cannot verify group separation")
    report.add("INFO", "derivative custody",
               "Normalizer-owned derivatives are not immutable; checksums are consistency checks.")
    return norm.pw_uid if norm else None


def props(unit, names):
    result = command("systemctl", "show", unit, "--no-pager",
                     *[f"--property={name}" for name in names])
    if not result or result.returncode:
        return {}
    return dict(line.split("=", 1) for line in result.stdout.splitlines() if "=" in line)


def protected_unit_paths(report, unit, data):
    source = data.get("FragmentPath", "")
    paths = [source, *data.get("DropInPaths", "").split()]
    try:
        good = bool(source) and all(Path(p).is_absolute() and root_path_safe(Path(p))
                                    for p in paths)
    except (OSError, AuditError):
        good = False
    report.check(good, unit + "/unit files", "Protected unit and drop-ins",
                 "Unit/drop-in ownership or ancestry could not be verified")


def services(report):
    fields = ("LoadState", "ActiveState", "SubState", "Result", "ExecMainStatus",
              "FragmentPath", "DropInPaths", "UnitFileState", "User", "Type",
              "NoNewPrivileges", "PrivateTmp", "ProtectSystem", "ProtectHome",
              "PrivateNetwork", "PrivateDevices", "CapabilityBoundingSet",
              "ReadWritePaths", "ReadOnlyPaths", "InaccessiblePaths", "ExecStart")
    for unit in SERVICES:
        d = props(unit, fields)
        report.check(d.get("LoadState") == "loaded" and d.get("ActiveState") == "active",
                     unit, "Loaded and active", "Not loaded/active or query failed")
        if d.get("LoadState") == "loaded" and unit.startswith("pylon-"):
            protected_unit_paths(report, unit, d)
            if unit == "pylon-ingest-ssh.service":
                report.check("/etc/ssh/sshd_config_pylon_ingest" in d.get("ExecStart", ""),
                             "SFTP/service config binding", "Unit references restricted config",
                             "Active unit does not reference expected config")
            if unit == "pylon-ingest-firewall.service":
                report.check("/opt/pylon/bin/ingest-firewall.sh" in d.get("ExecStart", ""),
                             "firewall/service script binding", "Unit references dedicated script",
                             "Active unit does not reference expected script")
    for name, expected_user, expected_exec in (
        ("pylon-ingest", "root", "/opt/pylon/bin/pylon-ingest.py"),
        ("pylon-normalize", "pylon-normalize", "/opt/pylon/bin/pylon-normalize.sh"),
    ):
        unit = name + ".service"
        d = props(unit, fields)
        state = d.get("ActiveState")
        if d.get("LoadState") != "loaded":
            report.add("FAIL", unit, "Not loaded or query failed")
        elif state in ("activating", "active", "deactivating"):
            report.add("WARN", unit, "Execution in progress; run audit again when idle")
        elif state == "inactive" and d.get("Result") == "success" and d.get("ExecMainStatus") == "0":
            report.add("PASS", unit, "Oneshot idle; last reported result successful")
        else:
            report.add("FAIL", unit, "Non-success result or unexpected processor state")
        if d.get("LoadState") == "loaded":
            protected_unit_paths(report, unit, d)
            wanted = {"Type": "oneshot", "User": expected_user, "NoNewPrivileges": "yes",
                      "PrivateTmp": "yes", "ProtectSystem": "strict", "ProtectHome": "yes"}
            if name == "pylon-normalize":
                wanted.update({"PrivateNetwork": "yes", "PrivateDevices": "yes",
                               "CapabilityBoundingSet": ""})
            failed = [k for k, v in wanted.items() if d.get(k) != v]
            if expected_exec not in d.get("ExecStart", ""):
                failed.append("ExecStart")
            expected_rw = ({str(ARCHIVE), "/var/lib/pylon-ingest"} if name == "pylon-ingest"
                           else {str(PROCESSED), "/var/lib/pylon-normalize"})
            observed_rw = set(d.get("ReadWritePaths", "").split())
            if observed_rw != expected_rw:
                failed.append("ReadWritePaths")
            if name == "pylon-normalize":
                if str(ARCHIVE) not in d.get("ReadOnlyPaths", "").split():
                    failed.append("ReadOnlyPaths")
                if "/srv/pylon-ingest" not in d.get("InaccessiblePaths", "").split():
                    failed.append("InaccessiblePaths")
            report.check(not failed, name + "/sandbox", "Expected effective restrictions",
                         "Review effective properties: " + ", ".join(failed))
        timer = name + ".timer"
        t = props(timer, ("LoadState", "ActiveState", "UnitFileState", "LastTriggerUSec",
                          "Triggers", "FragmentPath", "DropInPaths"))
        report.check(t.get("LoadState") == "loaded" and t.get("ActiveState") == "active"
                     and t.get("UnitFileState") == "enabled" and unit in t.get("Triggers", "").split(),
                     timer, "Enabled, active and targets processor",
                     "Not enabled/active or trigger does not match")
        if t.get("LoadState") == "loaded":
            protected_unit_paths(report, timer, t)
        last = t.get("LastTriggerUSec", "")
        report.check(last not in ("", "n/a", "0", "never"), timer + "/trigger",
                     "At least one trigger recorded", "No trigger recorded", "WARN")
        j = command("journalctl", "-u", unit, "--since=-15min", "-n", "400", "-o", "cat", "--no-pager")
        if not j or j.returncode:
            report.add("SKIP", name + "/journal", "Journal unavailable")
            continue
        lines = j.stdout.splitlines()
        completed = sum(bool(re.search(r"\| SCAN COMPLETE\s*$|NORMALIZATION SCAN COMPLETE", x))
                        for x in lines)
        bad = sum(bool(re.search(r"\| (?:DEFERRED|REJECTED|ERROR|FAILED) \||\bFAIL:|\bDEFERRED:|Failed with result", x))
                  for x in lines)
        report.check(bad == 0, name + "/journal", "No recognized failure/defer events in bounded sample",
                     f"{bad} recognized failure/defer events in recent sample", "WARN")
        report.check(completed > 0, name + "/recent scans",
                     f"{completed} completion markers in recent sample",
                     "No completion marker in bounded 15-minute/400-line sample", "WARN")


def parse_sshd_settings(output):
    """Parse effective configuration with arbitrary horizontal whitespace.

    Keep repeated directives separate until joined; do not silently discard
    duplicate values for scalar security settings.
    """
    settings = {}
    for line in output.splitlines():
        parts = line.strip().split(maxsplit=1)
        if len(parts) == 2 and re.fullmatch(r"[A-Za-z][A-Za-z0-9]*", parts[0]):
            key, value = parts
            settings.setdefault(key.lower(), []).append(value.strip())
    return {key: " ".join(values) for key, values in settings.items()}


def query_sshd_settings(cfg):
    """Prefer extended test; only fall back after a successful config/key test.

    Distinguish no readable configuration from a real policy mismatch.
    Never return or print command stderr.
    """
    required = {"port", "permitrootlogin", "passwordauthentication",
                "kbdinteractiveauthentication", "pubkeyauthentication",
                "authenticationmethods", "disableforwarding", "permittty",
                "strictmodes", "chrootdirectory", "forcecommand",
                "allowusers", "listenaddress"}
    r = command("/usr/sbin/sshd", "-T", "-f", str(cfg))
    values = parse_sshd_settings(r.stdout) if r and r.returncode == 0 else {}
    if required <= values.keys():
        return values, "-T"
    # A missing directive in an otherwise usable dump must not be hidden by
    # falling back to another query. Fall back only if the dump is unusable.
    if values and "port" in values and "passwordauthentication" in values:
        return values, "-T"
    check = command("/usr/sbin/sshd", "-t", "-f", str(cfg))
    if not check or check.returncode != 0:
        return {}, None
    r = command("/usr/sbin/sshd", "-G", "-f", str(cfg))
    values = parse_sshd_settings(r.stdout) if r and r.returncode == 0 else {}
    return (values, "-G after successful -t") if values else ({}, None)


def ssh_policy(report):
    cfg = Path("/etc/ssh/sshd_config_pylon_ingest")
    try:
        safe = root_path_safe(cfg) and stat.S_ISREG(plain_stat(cfg).st_mode)
    except (OSError, AuditError):
        safe = False
    report.check(safe, "SFTP/config custody", "Protected configuration", "Missing or not protected")
    if not safe:
        return
    values, method = query_sshd_settings(cfg)
    if method is None or not values:
        report.add("FAIL", "SFTP/effective policy", "No usable effective configuration; verification incomplete")
        return
    report.add("INFO", "SFTP/query", f"Effective configuration via {method}; {len(values)} directive names parsed")
    expected = {"port": "2222", "permitrootlogin": "no", "passwordauthentication": "no",
                "kbdinteractiveauthentication": "no", "pubkeyauthentication": "yes",
                "authenticationmethods": "publickey", "disableforwarding": "yes",
                "permittty": "no", "strictmodes": "yes",
                "chrootdirectory": "/srv/pylon-ingest"}
    failed = [k for k, v in expected.items() if values.get(k) != v]
    forced = values.get("forcecommand", "")
    required_denials = {"read", "remove", "rmdir", "rename", "posix-rename", "symlink",
                        "hardlink", "mkdir", "setstat", "fsetstat"}
    match = re.search(r"(?:^|\s)-P\s+(\S+)", forced)
    if not (forced.startswith("internal-sftp ") and "-d /incoming" in forced and
            "-u 077" in forced and match and required_denials <= set(match.group(1).split(","))):
        failed.append("forcecommand")
    allow = values.get("allowusers", "").split()
    src = dst = None
    try:
        if len(allow) != 1 or not allow[0].startswith("pylon-ingest@"):
            raise ValueError()
        src = ipaddress.IPv4Address(allow[0].split("@", 1)[1])
        if src.is_unspecified or src.is_multicast:
            raise ValueError()
    except ValueError:
        failed.append("allowusers")
        src = None
    try:
        listen = values.get("listenaddress", "").split()
        if len(listen) != 1 or not listen[0].endswith(":2222"):
            raise ValueError()
        dst = ipaddress.IPv4Address(listen[0].rsplit(":", 1)[0])
        if dst.is_unspecified or dst.is_multicast:
            raise ValueError()
    except ValueError:
        failed.append("listenaddress")
        dst = None
    report.check(not failed, "SFTP/effective base policy", "Required restrictions present",
                 "Review effective settings: " + ", ".join(failed))
    if dst is not None:
        sockets = command("ss", "-H", "-ltn", "sport = :2222")
        if not sockets or sockets.returncode:
            report.add("SKIP", "SFTP/listener", "Local listener inventory unavailable")
        else:
            endpoints = [x.split()[3] for x in sockets.stdout.splitlines() if len(x.split()) >= 5]
            report.check(endpoints == [f"{dst}:2222"], "SFTP/listener",
                         "Exactly one listener at configured address and port",
                         "Listener inventory differs from expected single binding")
    report.add("INFO", "SFTP/scope", "Base configuration checked; no login attempt or Match-context test.")
    return (src, dst) if src is not None and dst is not None else None


def firewall_policy(report, ssh_endpoints=None):
    r = command("nft", "-j", "list", "table", "inet", "pylon_ingest")
    if not r or r.returncode:
        report.add("FAIL", "firewall/ingestion", "Dedicated table missing or query failed")
        return
    try:
        data = json.loads(r.stdout)["nftables"]
        chains = [x["chain"] for x in data if "chain" in x]
        rules = [x["rule"] for x in data if "rule" in x and x["rule"].get("chain") == "input"]
        chain_ok = any(x.get("name") == "input" and x.get("hook") == "input" and
                       x.get("type") == "filter" for x in chains)

        def match_fields(rule):
            fields = {}
            actions = set()
            for e in rule["expr"]:
                if "match" in e:
                    m = e["match"]
                    l = m.get("left", {})
                    p = l.get("payload", {})
                    field = (p.get("protocol"), p.get("field")) if p else ("meta", l.get("meta", {}).get("key"))
                    if m.get("op") != "==" or field in fields:
                        raise AuditError("Unexpected match")
                    fields[field] = m.get("right")
                elif "counter" not in e:
                    actions.update(e.keys())
            return fields, actions

        f1, a1 = match_fields(rules[0])
        f2, a2 = match_fields(rules[1])
        src = ipaddress.IPv4Address(f1[("ip", "saddr")])
        dst = ipaddress.IPv4Address(f1[("ip", "daddr")])
        good = (chain_ok and len(rules) == 2 and a1 == {"accept"} and a2 == {"drop"}
                and set(f1) == {("meta", "iifname"), ("ip", "saddr"), ("ip", "daddr"), ("tcp", "dport")}
                and isinstance(f1[("meta", "iifname")], str)
                and not any(c in f1[("meta", "iifname")] for c in "*?[]")
                and not src.is_unspecified and not dst.is_unspecified and src != dst
                and f1[("tcp", "dport")] == 2222
                and f2 == {("tcp", "dport"): 2222})
        report.check(good, "firewall/ingestion", "Expected scoped allow followed by port drop",
                     "Rule structure differs from the reviewed dedicated-table baseline")
        if ssh_endpoints is not None:
            report.check((src, dst) == ssh_endpoints, "firewall/SFTP alignment",
                         "Allowed source/destination agree with restricted SSH config",
                         "Firewall and restricted SSH config disagree")
        else:
            report.add("SKIP", "firewall/SFTP alignment", "SSH endpoint comparison unavailable")
    except (ValueError, KeyError, TypeError, IndexError, AuditError):
        report.add("FAIL", "firewall/ingestion", "Could not verify expected rule structure")
    report.add("INFO", "firewall/scope", "Structural check of dedicated table only; no traffic sent.")


def wireless_audit(report):
    # Read-only checks of the original concept, without changing the interface.
    r = command("iw", "dev", "PYLON", "info")
    if not r or r.returncode:
        report.add("WARN", "wireless/interface", "PYLON adapter absent or not queryable")
    else:
        m = re.search(r"^\s*type\s+(monitor|managed)\s*$", r.stdout, re.M)
        if m:
            report.add("PASS", "wireless/interface", "Adapter present; mode " + m.group(1))
        else:
            report.add("WARN", "wireless/interface", "Adapter present; mode outside expected baseline")
    checked = 0
    for p in (Path("/usr/local/bin/pylon.sh"), Path("/etc/nftables-pylon.nft")):
        try:
            fd = directory_fd(p.parent)
            try:
                data = read_small(fd, p.name, 1024 * 1024)
            finally:
                os.close(fd)
            checked += 1
            hazard = bool(re.search(rb"(?m)^\s*(?:nft\s+)?flush\s+ruleset(?:\s|$)", data))
            report.check(not hazard, "wireless/legacy " + p.name,
                         "No exact global-flush statement detected",
                         "Global nftables flush statement present; review before use")
        except FileNotFoundError:
            pass
        except (OSError, AuditError):
            report.add("SKIP", "wireless/legacy " + p.name, "Cannot safely inspect")
    if not checked:
        report.add("INFO", "wireless/legacy", "Known standalone locations not present")
    report.add("INFO", "wireless/scope", "Mode and known-file checks only; no RF transmission or capture test.")


def derivative_names(name):
    return {name + "-80211.pcapng", name + "-ethernet.pcap", "normalization.log",
            "native-capture-info.txt", "ethernet-capture-info.txt", "protocol-hierarchy.txt",
            "native-frame-index.txt", "ethernet-frame-index.txt", "PROCESSING.txt"}


def audit_bundle(fd, name, owner, derivative, budget):
    """Strictly verify expected entries and modes; do not trust paths in manifests."""
    st = os.fstat(fd)
    if owner is None or st.st_uid != owner or stat.S_IMODE(st.st_mode) != 0o550:
        raise AuditError("Publication ownership or directory mode mismatch")
    expected = derivative_names(name) if derivative else {name + ".etl", name + ".pcapng"}
    manifest = "SHA256SUMS" if derivative else name + ".sha256"
    inventory = expected | {manifest} | (set() if derivative else {"INGESTION.txt"})
    if set(os.listdir(fd)) != inventory:
        raise AuditError("Unexpected or missing publication files")
    for filename in inventory:
        s = os.stat(filename, dir_fd=fd, follow_symlinks=False)
        if (not stat.S_ISREG(s.st_mode) or s.st_nlink != 1 or s.st_uid != owner
                or stat.S_IMODE(s.st_mode) != 0o440):
            raise AuditError("Unsafe publication file ownership, type or mode")
    entries = manifest_entries(read_small(fd, manifest), expected)
    frames = None
    if not derivative:
        receipt = read_small(fd, "INGESTION.txt").decode("ascii", "strict")
        if "Integrity: SHA256 verified" not in receipt.splitlines() or "Status: VERIFIED" not in receipt.splitlines():
            raise AuditError("Missing verification receipt markers")
    else:
        metadata = read_small(fd, "PROCESSING.txt").decode("ascii", "strict")
        native = re.findall(r"^Native frames: ([0-9]{1,12})$", metadata, re.M)
        normalized = re.findall(r"^Normalized frames: ([0-9]{1,12})$", metadata, re.M)
        if len(native) != 1 or len(normalized) != 1 or int(native[0]) == 0 or native[0] != normalized[0]:
            raise AuditError("Reported frame-count mismatch")
        frames = int(native[0])
    for filename, digest in sorted(entries.items()):
        index_count = frames if derivative and filename in {
            "native-frame-index.txt", "ethernet-frame-index.txt"} else None
        if budget.hash(fd, filename, frames=index_count) != digest:
            raise AuditError("SHA-256 mismatch")
    if signature(st) != signature(os.fstat(fd)):
        raise AuditError("Directory changed during verification")


def evidence(report, norm_uid, budget):
    found = {}
    for path, owner, derivative in ((ARCHIVE, 0, False), (PROCESSED, norm_uid, True)):
        label = "derivatives" if derivative else "original evidence"
        found[derivative] = set()
        verified = failed = skipped = legacy = staging = 0
        reasons = Counter()
        try:
            fd = directory_fd(path)
        except (OSError, AuditError):
            report.add("FAIL", label, "Publication root unavailable")
            continue
        try:
            for name in sorted(os.listdir(fd)):
                if name.startswith("."):
                    staging += 1
                    continue
                if not CAPTURE.fullmatch(name):
                    legacy += 1
                    continue
                found[derivative].add(name)
                try:
                    child = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW |
                                    os.O_CLOEXEC, dir_fd=fd)
                    try:
                        audit_bundle(child, name, owner, derivative, budget)
                    finally:
                        os.close(child)
                    verified += 1
                except BudgetError:
                    skipped += 1
                except AuditError as exc:
                    failed += 1
                    reasons[str(exc)] += 1
                except (OSError, UnicodeError, ValueError):
                    failed += 1
                    reasons["Unreadable, changed or malformed publication"] += 1
            report.check(failed == 0 and verified > 0, label,
                         f"{verified} full bundle(s) verified; {failed} failed",
                         f"{verified} verified; {failed} failed; no successful verification if zero",
                         "FAIL" if failed else "WARN")
            for reason, count in sorted(reasons.items()):
                report.add("INFO", label + "/failure category", f"{count}: {reason}")
            if skipped:
                report.add("SKIP", label + "/budget", f"{skipped} bundle(s) not fully verified")
            if legacy:
                report.add("SKIP", label + "/legacy", f"{legacy} non-full entries outside strict bundle contract")
            if staging and derivative:
                report.add("WARN", label + "/staging", f"{staging} hidden entries; may be in-flight")
        finally:
            os.close(fd)
    pending = found[False] - found[True]
    orphan = found[True] - found[False]
    report.check(not pending, "evidence/normalization coverage", "Every full archive name has a derivative",
                 f"{len(pending)} full archive bundle(s) lack derivatives", "WARN")
    report.check(not orphan, "evidence/orphan derivatives", "No orphan derivative names",
                 f"{len(orphan)} derivative bundle(s) lack matching archive name")
    try:
        fd = directory_fd(INCOMING)
        try:
            arrived = set()
            unsafe = 0
            dropped = 0
            ing = get_user("pylon-ingest")
            for name in os.listdir(fd):
                st = os.stat(name, dir_fd=fd, follow_symlinks=False)
                if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or not ing or st.st_uid != ing.pw_uid or st.st_mode & 0o077:
                    unsafe += 1
                if name.endswith(".sha256") and CAPTURE.fullmatch(name[:-7]):
                    arrived.add(name[:-7])
                dropped += 1
            waiting = arrived - found[False]
            report.check(not unsafe, "incoming/custody", f"{dropped} ordinary private entries",
                         f"{unsafe} entries have unexpected type, links, owner or permissions")
            report.check(not waiting, "incoming/queue", "No unmatched full manifests",
                         f"{len(waiting)} full manifest(s) awaiting archive; may be in-flight", "WARN")
        finally:
            os.close(fd)
    except (OSError, AuditError):
        report.add("SKIP", "incoming/queue", "Cannot inspect dropbox safely")
    report.add("INFO", "evidence/read budget", f"{budget.used} payload bytes hashed")
    report.add("INFO", "evidence/limits", "Frame metadata and sequential indexes checked; not independent packet decoding or signature authenticity.")


def resources(report):
    try:
        free = shutil.disk_usage(BASE).free
        report.check(free >= 50 * 1024**3, "storage", f"{free / 1024**3:.1f} GiB free",
                     f"{free / 1024**3:.1f} GiB free; below normalizer threshold")
    except OSError:
        report.add("FAIL", "storage", "Cannot measure telemetry storage")
    for exe in ("python3", "bash", "iw", "editcap", "tshark", "capinfos", "sha256sum", "flock",
                "systemctl", "journalctl", "nft", "sshd", "ss"):
        report.check(bool(shutil.which(exe, path=COMMAND_ENV["PATH"])), "dependency/" + exe,
                     "Present", "Missing")


def compare_repo(report, repo):
    # Do not run Git or any code from an operator-writable checkout as root.
    path = Path(repo).absolute() / "modules/defensive-telemetry/bin"
    same = different = unavailable = 0
    for name in SCRIPTS:
        try:
            f1 = directory_fd(ROOT / "bin")
            try:
                a = read_small(f1, name, 1024 * 1024)
            finally:
                os.close(f1)
            f2 = directory_fd(path)
            try:
                b = read_small(f2, name, 1024 * 1024)
            finally:
                os.close(f2)
            if a == b:
                same += 1
            else:
                different += 1
        except (OSError, AuditError):
            unavailable += 1
    report.add("INFO", "repository/runtime", f"{same} identical; {different} different; {unavailable} unavailable")
    if different:
        report.add("WARN", "repository/drift", "Review differences privately; sanitization can intentionally change source.")
    if unavailable:
        report.add("SKIP", "repository/inventory", "Some comparisons were unavailable")


def self_test():
    # Regression fixture: some builds indent or tab-separate effective settings.
    fixture = "  port\t2222\nPasswordAuthentication  no\n\tPermitRootLogin\tno\n  allowusers test@192.0.2.1\n"
    vals = parse_sshd_settings(fixture)
    assert vals == {
        "port": "2222", "passwordauthentication": "no",
        "permitrootlogin": "no", "allowusers": "test@192.0.2.1"
    }
    assert parse_sshd_settings("port 2222\nport 22\n")["port"] == "2222 22"
    assert not parse_sshd_settings("   \n")
    print("PASS: effective SSH configuration parser handles spaces, tabs and duplicate directives")
    name = "TEST-20260101-000000Z-full"
    with tempfile.TemporaryDirectory() as tmp:
        folder = Path(tmp) / name
        folder.mkdir()
        data = {name + ".etl": b"synthetic ETL", name + ".pcapng": b"synthetic packet bytes"}
        for n, v in data.items():
            (folder / n).write_bytes(v)
        manifest = "".join(f"{hashlib.sha256(v).hexdigest()}  {n}\n" for n, v in data.items())
        (folder / (name + ".sha256")).write_text(manifest, encoding="ascii")
        (folder / "INGESTION.txt").write_text("Integrity: SHA256 verified\nStatus: VERIFIED\n")
        for p in folder.iterdir():
            p.chmod(0o440)
        folder.chmod(0o550)
        fd = directory_fd(folder)
        try:
            audit_bundle(fd, name, os.getuid(), False, Budget(4096))
            print("PASS: valid synthetic archive")
            try:
                audit_bundle(fd, name, os.getuid(), False, Budget(1))
                raise AssertionError("budget not enforced")
            except BudgetError:
                print("PASS: budget enforced")
            p = folder / (name + ".etl")
            p.chmod(0o640)
            p.write_bytes(b"changed")
            p.chmod(0o440)
            try:
                audit_bundle(fd, name, os.getuid(), False, Budget(4096))
                raise AssertionError("tampering not detected")
            except AuditError:
                print("PASS: tampered payload rejected")
            try:
                manifest_entries((manifest + "0"*64 + "  ../escape\n").encode(), set(data))
                raise AssertionError("unsafe manifest accepted")
            except AuditError:
                print("PASS: traversal rejected")
            folder.chmod(0o750)
            p.unlink()
            p.symlink_to("/dev/null")
            folder.chmod(0o550)
            try:
                audit_bundle(fd, name, os.getuid(), False, Budget(4096))
                raise AssertionError("symlink accepted")
            except AuditError:
                print("PASS: symlink rejected")
        finally:
            os.close(fd)
            folder.chmod(0o700)
        # Derivative fixture uses the real publication contract, not packet parsing.
        out = Path(tmp) / "derivative"
        out.mkdir()
        artifacts = {n: b"test-only" for n in derivative_names(name)}
        artifacts["PROCESSING.txt"] = b"Native frames: 3\nNormalized frames: 3\n"
        artifacts["native-frame-index.txt"] = b"1\n2\n3\n"
        artifacts["ethernet-frame-index.txt"] = b"1\n2\n3\n"
        for n, v in artifacts.items():
            (out / n).write_bytes(v)
        (out / "SHA256SUMS").write_text("".join(
            f"{hashlib.sha256(v).hexdigest()}  {n}\n" for n, v in artifacts.items()))
        for p in out.iterdir():
            p.chmod(0o440)
        out.chmod(0o550)
        fd = directory_fd(out)
        try:
            audit_bundle(fd, name, os.getuid(), True, Budget(4096))
            print("PASS: derivative manifest and frame-count metadata")
            out.chmod(0o750)
            meta = out / "PROCESSING.txt"
            meta.chmod(0o640)
            meta.write_bytes(b"Native frames: 3\nNormalized frames: 2\n")
            meta.chmod(0o440)
            artifacts["PROCESSING.txt"] = meta.read_bytes()
            sums = out / "SHA256SUMS"
            sums.chmod(0o640)
            sums.write_text("".join(f"{hashlib.sha256(v).hexdigest()}  {n}\n"
                                    for n, v in artifacts.items()))
            sums.chmod(0o440)
            out.chmod(0o550)
            try:
                audit_bundle(fd, name, os.getuid(), True, Budget(4096))
                raise AssertionError("frame-count mismatch accepted")
            except AuditError:
                print("PASS: inconsistent frame metadata rejected even with matching hashes")
        finally:
            os.close(fd)
            out.chmod(0o700)
    return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--json", action="store_true", help="Output redacted JSON")
    parser.add_argument("--repo", help="Compare source bytes with a local PYLON checkout, no Git execution")
    parser.add_argument("--max-gib", type=float, default=2, help="Total payload hash read budget (default 2 GiB)")
    parser.add_argument("--self-test", action="store_true", help="Test synthetic fixtures only, no sudo")
    args = parser.parse_args()
    if args.self_test:
        return self_test()
    if os.geteuid() != 0:
        parser.error("Host audit requires root; run the independently reviewed script using sudo")
    if not 0 < args.max_gib <= 1024:
        parser.error("--max-gib must be > 0 and <= 1024")
    report = Report()
    resources(report)
    norm_uid = host_permissions(report)
    services(report)
    ssh_endpoints = ssh_policy(report)
    firewall_policy(report, ssh_endpoints)
    wireless_audit(report)
    evidence(report, norm_uid, Budget(int(args.max_gib * 1024**3)))
    if args.repo:
        compare_repo(report, args.repo)
    return report.render(args.json)


if __name__ == "__main__":
    sys.exit(main())
