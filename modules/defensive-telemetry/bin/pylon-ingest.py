#!/usr/bin/env python3

import os
import re
import stat
import time
import grp
import fcntl
import shutil
import hashlib
import tempfile
from pathlib import Path
from datetime import datetime, timezone

INCOMING = Path("/srv/pylon-ingest/incoming")
BASE = Path("/opt/pylon/telemetry")
STAGING = BASE / "archive" / ".staging"
ARCHIVE = BASE / "archive"
STATE = Path("/var/lib/pylon-ingest")

MAX_FILE = 512 * 1024**2
MAX_MANIFEST = 4096
MIN_FREE = 50 * 1024**3
MIN_AGE = 30

GROUP = grp.getgrnam("pylon_operator").gr_gid

NAME_PATTERN = re.compile(
    r"COLLECTOR-\d{8}-\d{6}Z-full"
)

HASH_PATTERN = re.compile(
    r"([a-fA-F0-9]{64})  ([A-Za-z0-9_.-]+)"
)

def log(message):
    now = datetime.now(timezone.utc).isoformat()
    print(f"{now} | {message}", flush=True)

def digest(path):
    result = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1048576), b""):
            result.update(chunk)
    return result.hexdigest()

def snapshot(source, destination, limit):
    fd = os.open(
        source,
        os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    )

    with os.fdopen(fd, "rb") as src:
        before = os.fstat(src.fileno())

        if not stat.S_ISREG(before.st_mode):
            raise ValueError("Not a regular file")

        if before.st_nlink != 1:
            raise ValueError("Unexpected hard links")

        if not 0 < before.st_size <= limit:
            raise ValueError("Invalid file size")

        if time.time() - before.st_mtime < MIN_AGE:
            raise ValueError("File still recent")

        remaining = limit

        with destination.open("xb") as dst:
            while True:
                chunk = src.read(min(1048576, remaining + 1))

                if not chunk:
                    break

                remaining -= len(chunk)

                if remaining < 0:
                    raise ValueError("File exceeded size limit")

                dst.write(chunk)

            dst.flush()
            os.fsync(dst.fileno())

        after = os.fstat(src.fileno())

        if (
            before.st_size != after.st_size
            or before.st_mtime_ns != after.st_mtime_ns
            or before.st_ctime_ns != after.st_ctime_ns
        ):
            raise ValueError("Source changed during copy")

def ingest(manifest):
    name = manifest.stem

    if not NAME_PATTERN.fullmatch(name):
        return

    final = ARCHIVE / name

    if final.exists():
        return

    if shutil.disk_usage(BASE).free < MIN_FREE:
        raise RuntimeError("Minimum free storage threshold reached")

    expected_names = {
        name + ".etl",
        name + ".pcapng"
    }

    stage = Path(tempfile.mkdtemp(
        prefix=name + "-",
        dir=STAGING
    ))

    try:
        private_manifest = stage / manifest.name

        snapshot(
            manifest,
            private_manifest,
            MAX_MANIFEST
        )

        entries = {}

        for line in private_manifest.read_text(
            encoding="ascii"
        ).splitlines():

            match = HASH_PATTERN.fullmatch(line)

            if not match:
                raise ValueError("Invalid manifest format")

            expected_hash, filename = match.groups()

            if filename not in expected_names:
                raise ValueError("Unexpected manifest filename")

            if filename in entries:
                raise ValueError("Duplicate manifest entry")

            entries[filename] = expected_hash.lower()

        if set(entries) != expected_names:
            raise ValueError("Incomplete manifest")

        for filename, expected_hash in entries.items():
            destination = stage / filename

            snapshot(
                INCOMING / filename,
                destination,
                MAX_FILE
            )

            actual_hash = digest(destination)

            if actual_hash != expected_hash:
                raise ValueError(
                    f"SHA256 mismatch: {filename}"
                )

            log(f"VERIFIED | {filename} | {actual_hash}")

        receipt = stage / "INGESTION.txt"

        receipt.write_text(
            "Source: COLLECTOR\n"
            "Integrity: SHA256 verified\n"
            f"Received: {datetime.now(timezone.utc).isoformat()}\n"
            "Status: VERIFIED\n",
            encoding="ascii"
        )

        for path in stage.iterdir():
            os.chown(path, 0, GROUP)
            os.chmod(path, 0o440)

            with path.open("rb") as handle:
                os.fsync(handle.fileno())

        os.chown(stage, 0, GROUP)
        os.chmod(stage, 0o550)

        fd = os.open(stage, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)

        if final.exists():
            raise FileExistsError("Archive already exists")

        os.rename(stage, final)

        fd = os.open(ARCHIVE, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)

        log(f"ARCHIVED | {final}")

    finally:
        if stage.exists():
            shutil.rmtree(stage)

def main():
    with (STATE / "processor.lock").open("a") as lock:

        try:
            fcntl.flock(
                lock,
                fcntl.LOCK_EX | fcntl.LOCK_NB
            )
        except BlockingIOError:
            log("Another ingestion processor is active")
            return

        manifests = sorted(INCOMING.glob("*.sha256"))

        log(f"SCAN | {len(manifests)} manifest(s)")

        for manifest in manifests:
            try:
                ingest(manifest)
            except Exception as error:
                log(f"DEFERRED | {manifest.name} | {error}")

        log("SCAN COMPLETE")

if __name__ == "__main__":
    main()
