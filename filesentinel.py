
# FileSentinel
# Author: Jennifer Kinsey
# Version: 1.0.0
# Description: File Integrity Monitoring and Tamper Detection Tool

import csv
import hashlib
import hmac
import json
import os
import re
import stat
import time

from pathlib import Path
from datetime import datetime, timezone

VERSION = "1.0.0"
AUTHOR = "Jennifer Kinsey"

PROJECT_DIR = Path(__file__).resolve().parent
BASELINE_DIR = PROJECT_DIR / "baselines"
REPORT_DIR = PROJECT_DIR / "reports"

DISCLAIMER = (
    "File integrity findings indicate observed changes, "
    "not confirmed malicious activity. Symbolic links and "
    "special files are excluded. Baseline checksums detect "
    "corruption or changes but do not establish authenticity "
    "if both the baseline and checksum are replaced."
)

SECURITY_RULES = {
    "MODIFIED": {
        "priority": "HIGH",
        "concern": "File contents have changed since baseline creation.",
        "recommendation": "Verify whether the modification was authorized."
    },
    "DELETED": {
        "priority": "HIGH",
        "concern": "A previously recorded file is missing.",
        "recommendation": "Investigate the removal and restore if necessary."
    },
    "NEW": {
        "priority": "MEDIUM",
        "concern": "A new file was discovered.",
        "recommendation": "Verify the origin and purpose of the file."
    },
    "METADATA CHANGED": {
        "priority": "LOW",
        "concern": "File timestamp changed but contents remain identical.",
        "recommendation": "Review whether the metadata change was expected."
    },
    "UNCHANGED": {
        "priority": "NONE",
        "concern": "No recorded changes detected.",
        "recommendation": "No immediate action required."
    }
}


def utc_now():
    return datetime.now(timezone.utc).isoformat()


def timestamp_filename():
    return datetime.now(timezone.utc).strftime(
        "%Y%m%d_%H%M%S_%f"
    )


def display_banner():
    print("=" * 60)
    print(f"FILESENTINEL v{VERSION}".center(60))
    print("File Integrity Monitoring Tool".center(60))
    print(f"Developed by {AUTHOR}".center(60))
    print("=" * 60)
    print("For authorized security monitoring only.")
    print()


def get_directory():
    while True:
        user_input = input(
            "Enter the directory to monitor: "
        ).strip()

        if not user_input:
            print("[ERROR] Please enter a directory path.")
            continue

        try:
            directory = Path(user_input).expanduser().resolve()

            if not directory.exists():
                print("[ERROR] Directory does not exist.")
                continue

            if not directory.is_dir():
                print("[ERROR] The specified path is not a directory.")
                continue

            invalid_location = False

            for storage in (BASELINE_DIR, REPORT_DIR):
                storage = storage.resolve()

                if (
                    directory == storage
                    or directory in storage.parents
                    or storage in directory.parents
                ):
                    invalid_location = True

            if invalid_location:
                print(
                    "[ERROR] Select a directory separate "
                    "from baseline and report storage."
                )
                continue

            return directory

        except (OSError, RuntimeError, ValueError) as error:
            print(f"[ERROR] Invalid directory path: {error}")


def calculate_hash(file_path):
    sha256 = hashlib.sha256()

    with file_path.open("rb") as file:
        while chunk := file.read(65536):
            sha256.update(chunk)

    return sha256.hexdigest()


def file_signature(metadata):
    return (
        metadata.st_size,
        metadata.st_mtime_ns,
        metadata.st_ctime_ns,
        metadata.st_ino,
        metadata.st_dev,
        metadata.st_mode
    )


def collect_file_metadata(file_path, directory):
    before = file_path.lstat()

    if not stat.S_ISREG(before.st_mode):
        raise OSError("Not a regular file.")

    flags = os.O_RDONLY

    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW

    if hasattr(os, "O_NONBLOCK"):
        flags |= os.O_NONBLOCK

    descriptor = os.open(file_path, flags)

    sha256 = hashlib.sha256()

    with os.fdopen(descriptor, "rb") as file:
        opened = os.fstat(file.fileno())

        if not stat.S_ISREG(opened.st_mode):
            raise OSError("Not a regular file.")

        if file_signature(before) != file_signature(opened):
            raise OSError("File changed before scanning.")

        while chunk := file.read(65536):
            sha256.update(chunk)

        after_read = os.fstat(file.fileno())

    after = file_path.lstat()

    if (
        file_signature(before) != file_signature(after_read)
        or file_signature(before) != file_signature(after)
    ):
        raise OSError("File changed during scanning.")

    return {
        "relative_path": file_path.relative_to(
            directory
        ).as_posix(),
        "size_bytes": after.st_size,
        "modified_utc": datetime.fromtimestamp(
            after.st_mtime,
            tz=timezone.utc
        ).isoformat(),
        "sha256": sha256.hexdigest()
    }


def scan_directory(directory):
    files = {}
    errors = []
    skipped = []

    start_time = time.perf_counter()

    def handle_walk_error(error):
        errors.append({
            "path": str(error.filename),
            "error": str(error)
        })

    print()
    print("[INFO] Scanning directory...")
    print()

    for root, directories, filenames in os.walk(
        directory,
        followlinks=False,
        onerror=handle_walk_error
    ):
        root_path = Path(root)

        for name in sorted(directories):
            path = root_path / name

            if path.is_symlink():
                skipped.append(
                    path.relative_to(directory).as_posix()
                )
                directories.remove(name)

        directories.sort()

        for name in sorted(filenames):
            file_path = root_path / name

            relative_path = file_path.relative_to(
                directory
            ).as_posix()

            try:
                if file_path.is_symlink():
                    skipped.append(relative_path)
                    print(f"[SKIPPED] {relative_path}")
                    continue

                if not stat.S_ISREG(file_path.lstat().st_mode):
                    skipped.append(relative_path)
                    print(f"[SKIPPED] {relative_path}")
                    continue

                metadata = collect_file_metadata(
                    file_path,
                    directory
                )

                files[relative_path] = metadata

                print(f"[HASHED] {relative_path}")

            except OSError as error:
                errors.append({
                    "path": relative_path,
                    "error": str(error)
                })

                print(f"[ERROR] {relative_path}: {error}")

    duration = round(
        time.perf_counter() - start_time,
        4
    )

    return files, errors, skipped, duration


def create_baseline(directory, files, skipped):
    return {
        "tool": "FileSentinel",
        "version": VERSION,
        "author": AUTHOR,
        "created_utc": utc_now(),
        "directory": str(directory),
        "hash_algorithm": "SHA-256",
        "total_files": len(files),
        "total_size_bytes": sum(
            file["size_bytes"] for file in files.values()
        ),
        "skipped_paths": skipped,
        "files": files
    }


def checksum_path(filepath):
    return filepath.with_suffix(".sha256")


def save_baseline(baseline):
    BASELINE_DIR.mkdir(parents=True, exist_ok=True)

    filepath = BASELINE_DIR / (
        f"baseline_{timestamp_filename()}.json"
    )

    checksum_file = checksum_path(filepath)

    data = json.dumps(
        baseline,
        indent=4,
        ensure_ascii=True
    ).encode("utf-8")

    digest = hashlib.sha256(data).hexdigest()

    baseline_created = False
    checksum_created = False

    try:
        with filepath.open("xb") as file:
            baseline_created = True
            file.write(data)

        with checksum_file.open("x", encoding="utf-8") as file:
            checksum_created = True
            file.write(digest + "\n")

    except OSError:
        if baseline_created:
            filepath.unlink(missing_ok=True)

        if checksum_created:
            checksum_file.unlink(missing_ok=True)

        raise

    return filepath


def verify_baseline_checksum(filepath, data=None):
    checksum_file = checksum_path(filepath)

    if not checksum_file.exists():
        return "MISSING"

    expected = checksum_file.read_text(
        encoding="utf-8"
    ).strip().lower()

    if not re.fullmatch(r"[a-f0-9]{64}", expected):
        return "INVALID"

    if data is None:
        data = filepath.read_bytes()

    actual = hashlib.sha256(data).hexdigest()

    if hmac.compare_digest(expected, actual):
        return "VERIFIED"

    return "MISMATCH"


def select_baseline():
    baselines = sorted(
        BASELINE_DIR.glob("baseline_*.json"),
        reverse=True
    )

    if not baselines:
        print("[ERROR] No baselines were found.")
        return None

    print()
    print("AVAILABLE BASELINES")
    print("-" * 60)

    for index, filepath in enumerate(baselines, start=1):
        print(f"{index}. {filepath.name}")

    print("0. Cancel")

    while True:
        choice = input("Select a baseline: ").strip()

        if choice == "0":
            return None

        try:
            index = int(choice)

            if 1 <= index <= len(baselines):
                return baselines[index - 1]

        except ValueError:
            pass

        print("[ERROR] Invalid selection.")


def validate_baseline(baseline):
    if not isinstance(baseline, dict):
        raise ValueError("Invalid baseline structure.")

    if baseline.get("tool") != "FileSentinel":
        raise ValueError("Not a FileSentinel baseline.")

    if baseline.get("hash_algorithm") != "SHA-256":
        raise ValueError("Unsupported hash algorithm.")

    directory = baseline.get("directory")

    if not isinstance(directory, str) or not directory:
        raise ValueError("Missing directory information.")

    files = baseline.get("files")

    if not isinstance(files, dict):
        raise ValueError("Invalid file records.")

    if (
        type(baseline.get("total_files")) is not int
        or baseline["total_files"] != len(files)
    ):
        raise ValueError(
            "Baseline file count does not match records."
        )

    skipped = baseline.get("skipped_paths", [])

    if (
        not isinstance(skipped, list)
        or not all(isinstance(path, str) for path in skipped)
    ):
        raise ValueError("Invalid skipped path records.")

    total_size = 0

    for path, metadata in files.items():
        if (
            not isinstance(path, str)
            or not path
            or Path(path).is_absolute()
            or ".." in Path(path).parts
        ):
            raise ValueError("Invalid relative file path.")

        if not isinstance(metadata, dict):
            raise ValueError(f"Invalid metadata: {path}")

        if metadata.get("relative_path") != path:
            raise ValueError(f"Invalid relative path: {path}")

        file_hash = metadata.get("sha256")

        if not isinstance(file_hash, str) or not re.fullmatch(
            r"[a-f0-9]{64}", file_hash
        ):
            raise ValueError(f"Invalid SHA-256 hash: {path}")

        size = metadata.get("size_bytes")

        if type(size) is not int or size < 0:
            raise ValueError(f"Invalid file size: {path}")

        total_size += size

        timestamp = metadata.get("modified_utc")

        if not isinstance(timestamp, str):
            raise ValueError(
                f"Invalid modification timestamp: {path}"
            )

        parsed_timestamp = datetime.fromisoformat(timestamp)

        if parsed_timestamp.tzinfo is None:
            raise ValueError(
                f"Missing timestamp timezone: {path}"
            )

    if baseline.get("total_size_bytes") != total_size:
        raise ValueError("Baseline total size does not match records.")

    return True


def load_baseline(filepath):
    data = filepath.read_bytes()

    verification = verify_baseline_checksum(
        filepath,
        data
    )

    if verification in ("MISMATCH", "INVALID"):
        raise ValueError(
            "Baseline checksum verification failed."
        )

    baseline = json.loads(data)

    validate_baseline(baseline)

    return baseline, verification


def compare_files(baseline_files, current_files):
    results = []

    all_paths = sorted(
        set(baseline_files) | set(current_files)
    )

    for path in all_paths:
        original = baseline_files.get(path)
        current = current_files.get(path)

        if original is None:
            status = "NEW"

        elif current is None:
            status = "DELETED"

        elif original["sha256"] != current["sha256"]:
            status = "MODIFIED"

        elif original["modified_utc"] != current["modified_utc"]:
            status = "METADATA CHANGED"

        else:
            status = "UNCHANGED"

        results.append({
            "relative_path": path,
            "status": status,
            "original": original,
            "current": current,
            "assessment": SECURITY_RULES[status].copy()
        })

    return results


def summarize_results(results):
    counts = {
        status: 0 for status in SECURITY_RULES
    }

    priorities = {
        "HIGH": 0,
        "MEDIUM": 0,
        "LOW": 0,
        "NONE": 0
    }

    for result in results:
        counts[result["status"]] += 1

        priority = result["assessment"]["priority"]
        priorities[priority] += 1

    return {
        "total_records": len(results),
        "total_changes": len(results) - counts["UNCHANGED"],
        "status_counts": counts,
        "review_priorities": priorities
    }


def display_scan_summary(files, errors, skipped, duration):
    total_size = sum(
        file["size_bytes"] for file in files.values()
    )

    print()
    print("=" * 60)
    print("SCAN SUMMARY".center(60))
    print("=" * 60)
    print(f"Files successfully hashed: {len(files)}")
    print(f"Total file size:           {total_size:,} bytes")
    print(f"Skipped paths:             {len(skipped)}")
    print(f"Scanning errors:           {len(errors)}")
    print(f"Scan duration:             {duration:.4f} seconds")
    print("=" * 60)


def display_integrity_results(results):
    summary = summarize_results(results)

    print()
    print("=" * 70)
    print("FILE INTEGRITY RESULTS".center(70))
    print("=" * 70)

    print(f"{'STATUS':<20}{'PRIORITY':<12}FILE")
    print("-" * 70)

    for result in results:
        status = result["status"]
        priority = result["assessment"]["priority"]
        path = result["relative_path"]

        print(f"{status:<20}{priority:<12}{path}")

    print("-" * 70)
    print()
    print("INTEGRITY SUMMARY")
    print("-" * 40)

    for status, count in summary["status_counts"].items():
        print(f"{status:<20}: {count}")

    print(
        f"{'TOTAL CHANGES':<20}: "
        f"{summary['total_changes']}"
    )

    if summary["total_changes"] == 0:
        print("[SUCCESS] No recorded changes detected.")
    else:
        print("[WARNING] File integrity changes detected.")

    print()
    print("SECURITY REVIEW PRIORITIES")

    for priority, count in summary["review_priorities"].items():
        print(f"{priority:<20}: {count}")

    return summary


def display_security_findings(results):
    print()
    print("=" * 60)
    print("SECURITY FINDINGS".center(60))
    print("=" * 60)

    findings = [
        result for result in results
        if result["status"] != "UNCHANGED"
    ]

    if not findings:
        print("No security findings.")
        return

    for result in findings:
        assessment = result["assessment"]

        print()
        print(f"File: {result['relative_path']}")
        print(f"Status: {result['status']}")
        print(f"Review priority: {assessment['priority']}")
        print(f"Concern: {assessment['concern']}")
        print(f"Recommendation: {assessment['recommendation']}")
        print("-" * 60)

    print()
    print(DISCLAIMER)


def create_report(
    directory,
    baseline,
    baseline_file,
    verification,
    results,
    files,
    skipped,
    duration
):
    return {
        "tool": "FileSentinel",
        "version": VERSION,
        "author": AUTHOR,
        "scan_timestamp_utc": utc_now(),
        "directory": str(directory),
        "hash_algorithm": "SHA-256",
        "baseline": {
            "filename": baseline_file.name,
            "created_utc": baseline.get("created_utc"),
            "version": baseline.get("version"),
            "checksum_status": verification,
            "total_files": baseline["total_files"]
        },
        "scan_statistics": {
            "files_scanned": len(files),
            "total_size_bytes": sum(
                file["size_bytes"] for file in files.values()
            ),
            "duration_seconds": duration,
            "skipped_paths": skipped,
            "baseline_skipped_paths": baseline.get(
                "skipped_paths", []
            ),
            "errors": 0
        },
        "summary": summarize_results(results),
        "disclaimer": DISCLAIMER,
        "results": results
    }


def safe_csv_value(value):
    if isinstance(value, str):
        stripped = value.lstrip()

        if (
            stripped.startswith(("=", "+", "-", "@"))
            or value.startswith(("\t", "\r", "\n"))
        ):
            return "'" + value

    return value


def export_csv(report, filepath):
    fields = [
        "scan_timestamp_utc",
        "directory",
        "baseline_filename",
        "baseline_checksum_status",
        "relative_path",
        "status",
        "review_priority",
        "original_sha256",
        "current_sha256",
        "original_size_bytes",
        "current_size_bytes",
        "original_modified_utc",
        "current_modified_utc",
        "concern",
        "recommendation",
        "disclaimer"
    ]

    with filepath.open(
        "x",
        newline="",
        encoding="utf-8"
    ) as file:
        writer = csv.DictWriter(
            file,
            fieldnames=fields
        )

        writer.writeheader()

        for result in report["results"]:
            original = result["original"] or {}
            current = result["current"] or {}
            assessment = result["assessment"]

            row = {
                "scan_timestamp_utc": report[
                    "scan_timestamp_utc"
                ],
                "directory": report["directory"],
                "baseline_filename": report[
                    "baseline"
                ]["filename"],
                "baseline_checksum_status": report[
                    "baseline"
                ]["checksum_status"],
                "relative_path": result["relative_path"],
                "status": result["status"],
                "review_priority": assessment["priority"],
                "original_sha256": original.get("sha256", ""),
                "current_sha256": current.get("sha256", ""),
                "original_size_bytes": original.get(
                    "size_bytes", ""
                ),
                "current_size_bytes": current.get(
                    "size_bytes", ""
                ),
                "original_modified_utc": original.get(
                    "modified_utc", ""
                ),
                "current_modified_utc": current.get(
                    "modified_utc", ""
                ),
                "concern": assessment["concern"],
                "recommendation": assessment["recommendation"],
                "disclaimer": report["disclaimer"]
            }

            writer.writerow({
                key: safe_csv_value(value)
                for key, value in row.items()
            })


def export_json(report, filepath):
    with filepath.open("x", encoding="utf-8") as file:
        json.dump(report, file, indent=4)


def export_reports(report):
    print()
    print("EXPORT SECURITY REPORT")
    print("-" * 40)
    print("1. CSV")
    print("2. JSON")
    print("3. Both CSV and JSON")
    print("4. Skip report export")

    while True:
        choice = input("Select an option: ").strip()

        if choice in ("1", "2", "3", "4"):
            break

        print("[ERROR] Invalid selection.")

    if choice == "4":
        return

    try:
        REPORT_DIR.mkdir(parents=True, exist_ok=True)

        filename = (
            f"filesentinel_{timestamp_filename()}"
        )

        if choice in ("1", "3"):
            filepath = REPORT_DIR / f"{filename}.csv"
            export_csv(report, filepath)
            print(f"[SUCCESS] CSV report saved: {filepath}")

        if choice in ("2", "3"):
            filepath = REPORT_DIR / f"{filename}.json"
            export_json(report, filepath)
            print(f"[SUCCESS] JSON report saved: {filepath}")

    except OSError as error:
        print(f"[ERROR] Unable to export report: {error}")


def baseline_workflow():
    directory = get_directory()

    print(f"[SUCCESS] Valid directory: {directory}")

    files, errors, skipped, duration = scan_directory(
        directory
    )

    display_scan_summary(
        files,
        errors,
        skipped,
        duration
    )

    if errors:
        print("[WARNING] Scan incomplete. No baseline created.")
        return

    if not files:
        print("[WARNING] No regular files found.")
        return

    baseline = create_baseline(
        directory,
        files,
        skipped
    )

    try:
        filepath = save_baseline(baseline)

        print()
        print("[SUCCESS] Baseline created successfully.")
        print(f"[INFO] Baseline saved to: {filepath}")
        print(
            f"[INFO] Checksum saved to: "
            f"{checksum_path(filepath)}"
        )

    except OSError as error:
        print(f"[ERROR] Unable to save baseline: {error}")


def integrity_workflow():
    filepath = select_baseline()

    if filepath is None:
        return

    try:
        baseline, verification = load_baseline(filepath)

    except (OSError, ValueError, TypeError) as error:
        print(f"[ERROR] Unable to load baseline: {error}")
        return

    print()
    print("[SUCCESS] Baseline loaded.")

    if verification == "VERIFIED":
        print("[SUCCESS] Baseline checksum verified.")

    elif verification == "MISSING":
        print("[WARNING] No baseline checksum was found.")
        print(
            "[WARNING] Baseline integrity cannot be verified."
        )

        confirmation = input(
            "Continue with unverified baseline? (y/n): "
        ).strip().lower()

        if confirmation != "y":
            print("[INFO] Integrity scan cancelled.")
            return

    print(f"Original directory: {baseline['directory']}")
    print(f"Baseline files: {baseline['total_files']}")
    print(f"Created: {baseline.get('created_utc', 'Unknown')}")

    directory = get_directory()

    if str(directory) != baseline["directory"]:
        print("[ERROR] Directory does not match selected baseline.")
        return

    files, errors, skipped, duration = scan_directory(
        directory
    )

    display_scan_summary(
        files,
        errors,
        skipped,
        duration
    )

    if errors:
        print("[WARNING] Scan incomplete.")
        print("[INFO] Comparison cancelled to avoid false findings.")
        return

    if skipped or baseline.get("skipped_paths"):
        print("[WARNING] Symbolic links or special files excluded.")

    results = compare_files(
        baseline["files"],
        files
    )

    display_integrity_results(results)
    display_security_findings(results)

    report = create_report(
        directory,
        baseline,
        filepath,
        verification,
        results,
        files,
        skipped,
        duration
    )

    export_reports(report)


def verification_workflow():
    filepath = select_baseline()

    if filepath is None:
        return

    try:
        status = verify_baseline_checksum(filepath)

        print()
        print(f"Baseline: {filepath.name}")
        print(f"Checksum status: {status}")

        if status == "VERIFIED":
            print("[SUCCESS] Baseline matches stored checksum.")

        elif status == "MISSING":
            print("[WARNING] No checksum exists for this baseline.")

        else:
            print("[WARNING] Baseline verification failed.")
            print("[INFO] Investigate before using this baseline.")

    except OSError as error:
        print(f"[ERROR] Verification failed: {error}")


def main():
    display_banner()

    while True:
        print()
        print("MAIN MENU")
        print("-" * 40)
        print("1. Create a new file integrity baseline")
        print("2. Perform a file integrity scan")
        print("3. Verify baseline checksum")
        print("4. Exit")
        print()

        choice = input("Select an option: ").strip()

        if choice == "1":
            baseline_workflow()

        elif choice == "2":
            integrity_workflow()

        elif choice == "3":
            verification_workflow()

        elif choice == "4":
            print("[INFO] FileSentinel terminated.")
            break

        else:
            print("[ERROR] Invalid menu selection.")


if __name__ == "__main__":
    try:
        main()
    except (KeyboardInterrupt, EOFError):
        print("\n[INFO] FileSentinel terminated by user.")
