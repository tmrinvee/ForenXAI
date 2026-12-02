"""Download and combine the compatible Emerging Threats Open rules for Suricata."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
from datetime import datetime, timezone
from urllib.request import Request, urlopen

from app.services.suricata_service import CONFIG


BACKEND_DIR = Path(__file__).resolve().parent
DEFAULT_ENGINE = Path(os.environ.get("ProgramFiles", r"C:\Program Files")) / "Suricata" / "suricata.exe"
RULES_OUTPUT = BACKEND_DIR / "suricata" / "rules" / "suricata.rules"
RULES_METADATA = BACKEND_DIR / "suricata" / "rules" / "suricata.rules.metadata.json"
MAX_ARCHIVE_BYTES = 200 * 1024 * 1024
RULE_LINE = re.compile(r"^(?:alert|drop|pass|reject)\s", re.IGNORECASE)
FILE_MAGIC_RULE = re.compile(r"\bfile\.magic\s*;", re.IGNORECASE)


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def installed_engine() -> tuple[Path, str, str]:
    configured = os.environ.get("FORENXAI_SURICATA_EXECUTABLE", str(DEFAULT_ENGINE))
    executable = Path(configured)
    if not executable.is_absolute() or not executable.is_file():
        raise RuntimeError(
            f"Suricata was not found at {executable}. Install the Windows x64 engine "
            "or correct FORENXAI_SURICATA_EXECUTABLE in windows-settings.cmd."
        )

    completed = subprocess.run(
        [str(executable), "-V"],
        capture_output=True,
        text=True,
        timeout=10,
        check=True,
    )
    match = re.search(
        r"This is Suricata version (\d+)\.(\d+)\.(\d+) RELEASE",
        f"{completed.stdout}\n{completed.stderr}",
        re.IGNORECASE,
    )
    if match is None:
        raise RuntimeError("Could not read the installed Suricata version.")

    major, minor = int(match.group(1)), int(match.group(2))
    engine_version = ".".join(match.groups())
    if (major, minor) == (7, 0):
        rules_version = "7.0.3"
    elif (major, minor) == (8, 0):
        rules_version = ".".join(match.groups())
    else:
        raise RuntimeError(
            f"Suricata {major}.{minor} is unsupported. This setup supports 7.0.x and 8.0.x."
        )

    return executable, rules_version, engine_version


def download_archive(url: str, archive_path: Path) -> None:
    request = Request(url, headers={"User-Agent": "FORENXAI-Suricata-Setup/1.0"})
    total_bytes = 0
    with urlopen(request, timeout=60) as response, archive_path.open("wb") as output:
        while True:
            chunk = response.read(1024 * 1024)
            if not chunk:
                break
            total_bytes += len(chunk)
            if total_bytes > MAX_ARCHIVE_BYTES:
                raise RuntimeError("The rules archive exceeds the 200 MB setup limit.")
            output.write(chunk)

    if total_bytes == 0:
        raise RuntimeError("The rules server returned an empty archive.")


def validate_rules(executable: Path, rules_file: Path) -> None:
    with tempfile.TemporaryDirectory(prefix="forenxai-suricata-check-") as temporary:
        work = Path(temporary)
        shutil.copyfile(rules_file, work / "forenxai.rules")
        config = work / "suricata.yaml"
        config.write_text(
            CONFIG.replace("{rule_path}", json.dumps(str(work))),
            encoding="utf-8",
        )
        check = subprocess.run(
            [str(executable), "-T", "-c", str(config), "-l", str(work)],
            capture_output=True,
            text=True,
            timeout=90,
        )
        if check.returncode != 0:
            details = (check.stderr or check.stdout or "No diagnostic was returned.").strip()
            raise RuntimeError(
                "Suricata rejected the downloaded rules. Check the engine and rules versions. "
                + details[-1200:]
            )


def omit_file_magic_rules(rules_file: Path) -> int:
    staged = rules_file.with_suffix(".filtered")
    omitted = 0
    with rules_file.open("r", encoding="utf-8", errors="replace") as source:
        with staged.open("w", encoding="utf-8", newline="\n") as output:
            for line in source:
                if RULE_LINE.match(line) and FILE_MAGIC_RULE.search(line):
                    omitted += 1
                    continue
                output.write(line)
    if omitted:
        staged.replace(rules_file)
    else:
        staged.unlink(missing_ok=True)
    return omitted


def install_rules(executable: Path, rules_version: str, engine_version: str) -> int:
    url = (
        "https://rules.emergingthreats.net/open/"
        f"suricata-{rules_version}/emerging.rules.tar.gz"
    )
    RULES_OUTPUT.parent.mkdir(parents=True, exist_ok=True)

    with tempfile.TemporaryDirectory(prefix="forenxai-et-open-") as temporary:
        archive_path = Path(temporary) / "emerging.rules.tar.gz"
        staged_rules = Path(temporary) / "suricata.rules"
        print(f"Downloading ET Open rules for Suricata {rules_version}...")
        download_archive(url, archive_path)

        rule_count = 0
        with tarfile.open(archive_path, mode="r:gz") as archive:
            members = sorted(
                (
                    member
                    for member in archive.getmembers()
                    if member.isfile() and member.name.lower().endswith(".rules")
                ),
                key=lambda member: member.name.lower(),
            )
            if not members:
                raise RuntimeError("The downloaded archive contains no .rules files.")

            with staged_rules.open("w", encoding="utf-8", newline="\n") as output:
                output.write(f"# Proofpoint Emerging Threats Open rules for Suricata {rules_version}\n")
                output.write(f"# Source: {url}\n\n")
                for member in members:
                    source = archive.extractfile(member)
                    if source is None:
                        continue
                    with source:
                        for raw_line in source:
                            line = raw_line.decode("utf-8", errors="replace")
                            output.write(line)
                            if RULE_LINE.match(line):
                                rule_count += 1
                    output.write("\n")

        if rule_count == 0:
            raise RuntimeError("No usable signatures were found in the downloaded rules.")

        print("Validating the rules with the installed Suricata engine...")
        omitted_file_magic_rules = 0
        try:
            validate_rules(executable, staged_rules)
        except RuntimeError as exc:
            if "unknown rule keyword 'file.magic'" not in str(exc).lower():
                raise
            omitted_file_magic_rules = omit_file_magic_rules(staged_rules)
            if omitted_file_magic_rules == 0:
                raise
            print(
                f"Omitting {omitted_file_magic_rules:,} signatures that use unsupported file.magic, then validating again..."
            )
            validate_rules(executable, staged_rules)

        RULES_OUTPUT.parent.mkdir(parents=True, exist_ok=True)
        staged_rules.replace(RULES_OUTPUT)
        rules_digest = sha256_file(RULES_OUTPUT)
        metadata = {
            "engine_rules_version": rules_version,
            "source": url,
            "downloaded_at_utc": datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z"),
            "validated_with_engine": engine_version,
            "rules_sha256": rules_digest,
            "compatible_signature_count": rule_count - omitted_file_magic_rules,
            "omitted_file_magic_rules": omitted_file_magic_rules,
        }
        staged_metadata = RULES_METADATA.with_suffix(".json.tmp")
        staged_metadata.write_text(
            json.dumps(metadata, indent=2) + "\n",
            encoding="utf-8",
        )
        staged_metadata.replace(RULES_METADATA)

    print(f"Installed {rule_count - omitted_file_magic_rules:,} compatible signatures at:")
    print(RULES_OUTPUT)
    if omitted_file_magic_rules:
        print(
            f"Compatibility note: {omitted_file_magic_rules:,} signatures using file.magic were excluded."
        )
    return rule_count


def main() -> int:
    try:
        executable, rules_version, engine_version = installed_engine()
        install_rules(executable, rules_version, engine_version)
    except Exception as exc:
        print(f"Suricata rules setup failed: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
