
# FileSentinel
# Author: Jennifer Kinsey
# Version: 0.3.0
# Description: File Integrity Monitoring and Tamper Detection Tool

import hashlib
import json
import os
import stat
import re
from pathlib import Path
from datetime import datetime, timezone

VERSION = "0.3.0"
BASELINE_DIR = Path(__file__).resolve().parent / "baselines"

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


def display_banner():
    print("=" * 60)
    print(f"FILESENTINEL v{VERSION}".center(60))
    print("File Integrity Monitoring Tool".center(60))
    print("Developed by Jennifer Kinsey".center(60))
    print("=" * 60)
    print("For authorized security monitoring only.")
    print()


def get_directory():
    while True:
        user_input = input("Enter the directory to monitor: ").strip()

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

            storage = BASELINE_DIR.resolve()

            if (
                directory == storage
                or directory in storage.parents
                or storage in directory.parents
            ):
                print("[ERROR] Select a directory separate from baseline storage.")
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


def collect_file_metadata(file_path, directory):
    before = file_path.stat(follow_symlinks=False)

    if not stat.S_ISREG(before.st_mode):
        raise OSError("Not a regular file.")

    file_hash = calculate_hash(file_path)
    after = file_path.stat(follow_symlinks=False)

    if (
        before.st_size != after.st_size
        or before.st_mtime_ns != after.st_mtime_ns
        or before.st_ino != after.st_ino
        or before.st_ctime_ns != after.st_ctime_ns
        or before.st_dev != after.st_dev
    ):
        raise OSError("File changed during scanning.")

    return {
        "relative_path": file_path.relative_to(directory).as_posix(),
        "size_bytes": after.st_size,
        "modified_utc": datetime.fromtimestamp(
            after.st_mtime,
            tz=timezone.utc
        ).isoformat(),
        "sha256": file_hash
    }


def scan_directory(directory):
    files = {}
    errors = []
    skipped = []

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
                skipped.append(path.relative_to(directory).as_posix())
                directories.remove(name)

        directories.sort()

        for name in sorted(filenames):
            file_path = root_path / name
            relative_path = file_path.relative_to(directory).as_posix()

            try:
                if file_path.is_symlink():
                    skipped.append(relative_path)
                    print(f"[SKIPPED] {relative_path}")
                    continue

                if not stat.S_ISREG(file_path.lstat().st_mode):
                    skipped.append(relative_path)
                    print(f"[SKIPPED] {relative_path}")
                    continue

                metadata = collect_file_metadata(file_path, directory)
                files[relative_path] = metadata

                print(f"[HASHED] {relative_path}")

            except OSError as error:
                errors.append({
                    "path": relative_path,
                    "error": str(error)
                })

                print(f"[ERROR] {relative_path}: {error}")

    return files, errors, skipped


def create_baseline(directory, files, skipped):
    return {
        "tool": "FileSentinel",
        "version": VERSION,
        "author": "Jennifer Kinsey",
        "created_utc": datetime.now(timezone.utc).isoformat(),
        "directory": str(directory),
        "hash_algorithm": "SHA-256",
        "total_files": len(files),
        "total_size_bytes": sum(
            file["size_bytes"] for file in files.values()
        ),
        "skipped_paths": skipped,
        "files": files
    }


def save_baseline(baseline):
    BASELINE_DIR.mkdir(parents=True, exist_ok=True)

    timestamp = datetime.now(timezone.utc).strftime(
        "%Y%m%d_%H%M%S_%f"
    )

    filepath = BASELINE_DIR / f"baseline_{timestamp}.json"

    with filepath.open("x", encoding="utf-8") as file:
        json.dump(baseline, file, indent=4)

    return filepath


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

    if not isinstance(baseline.get("directory"), str):
        raise ValueError("Missing directory information.")

    files = baseline.get("files")

    if not isinstance(files, dict):
        raise ValueError("Invalid file records.")

    if baseline.get("total_files") != len(files):
        raise ValueError("Baseline file count does not match records.")

    for path, metadata in files.items():
        if not isinstance(metadata, dict):
            raise ValueError(f"Invalid metadata: {path}")

        if metadata.get("relative_path") != path:
            raise ValueError(f"Invalid relative path: {path}")

        file_hash = metadata.get("sha256")

        if not isinstance(file_hash, str) or not re.fullmatch(
            r"[a-fA-F0-9]{64}", file_hash
        ):
            raise ValueError(f"Invalid SHA-256 hash: {path}")

        size = metadata.get("size_bytes")

        if type(size) is not int or size < 0:
            raise ValueError(f"Invalid file size: {path}")

        timestamp = metadata.get("modified_utc")

        if not isinstance(timestamp, str):
            raise ValueError(f"Invalid modification timestamp: {path}")

        datetime.fromisoformat(timestamp)

    return True


def load_baseline(filepath):
    with filepath.open("r", encoding="utf-8") as file:
        baseline = json.load(file)

    validate_baseline(baseline)

    return baseline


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

        assessment = SECURITY_RULES[status]

        results.append({
            "relative_path": path,
            "status": status,
            "original": original,
            "current": current,
            "assessment": assessment.copy()
        })

    return results


def display_scan_summary(files, errors, skipped):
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
    print("=" * 60)


def display_integrity_results(results):
    counts = {
        "UNCHANGED": 0,
        "MODIFIED": 0,
        "DELETED": 0,
        "NEW": 0,
        "METADATA CHANGED": 0
    }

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

        counts[status] += 1

        print(f"{status:<20}{priority:<12}{path}")

    print("-" * 70)
    print()
    print("INTEGRITY SUMMARY")
    print("-" * 40)

    for status, count in counts.items():
        print(f"{status:<20}: {count}")

    changes = len(results) - counts["UNCHANGED"]

    print(f"{'TOTAL CHANGES':<20}: {changes}")

    if changes == 0:
        print()
        print("[SUCCESS] No recorded changes detected.")
    else:
        print()
        print("[WARNING] File integrity changes detected.")

    return counts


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
    print("Review priorities do not establish malicious activity.")
    print("All detected changes should be independently verified.")


def baseline_workflow():
    directory = get_directory()

    print(f"[SUCCESS] Valid directory: {directory}")

    files, errors, skipped = scan_directory(directory)

    display_scan_summary(files, errors, skipped)

    if errors:
        print("[WARNING] Scan incomplete. No baseline created.")
        return

    if not files:
        print("[WARNING] No regular files found.")
        return

    baseline = create_baseline(directory, files, skipped)

    try:
        filepath = save_baseline(baseline)

        print()
        print("[SUCCESS] Baseline created successfully.")
        print(f"[INFO] Baseline saved to: {filepath}")

    except OSError as error:
        print(f"[ERROR] Unable to save baseline: {error}")


def integrity_workflow():
    filepath = select_baseline()

    if filepath is None:
        return

    try:
        baseline = load_baseline(filepath)

    except (OSError, ValueError, TypeError) as error:
        print(f"[ERROR] Unable to load baseline: {error}")
        return

    print()
    print("[SUCCESS] Baseline loaded.")
    print(f"Original directory: {baseline['directory']}")
    print(f"Baseline files: {baseline['total_files']}")
    print(f"Created: {baseline.get('created_utc', 'Unknown')}")

    directory = get_directory()

    if str(directory) != baseline["directory"]:
        print("[ERROR] Directory does not match the selected baseline.")
        return

    files, errors, skipped = scan_directory(directory)

    display_scan_summary(files, errors, skipped)

    if errors:
        print("[WARNING] Scan incomplete.")
        print("[INFO] Comparison cancelled to avoid false findings.")
        return

    if skipped or baseline.get("skipped_paths"):
        print("[WARNING] Symbolic links or special files were excluded.")

    results = compare_files(baseline["files"], files)

    display_integrity_results(results)
    display_security_findings(results)


def main():
    display_banner()

    while True:
        print()
        print("MAIN MENU")
        print("-" * 40)
        print("1. Create a new file integrity baseline")
        print("2. Perform a file integrity scan")
        print("3. Exit")
        print()

        choice = input("Select an option: ").strip()

        if choice == "1":
            baseline_workflow()

        elif choice == "2":
            integrity_workflow()

        elif choice == "3":
            print("[INFO] FileSentinel terminated.")
            break

        else:
            print("[ERROR] Invalid menu selection.")


if __name__ == "__main__":
    try:
        main()
    except (KeyboardInterrupt, EOFError):
        print("\n[INFO] FileSentinel terminated by user.")
