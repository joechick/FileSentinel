
# FileSentinel
# Author: Jennifer Kinsey
# Version: 0.2.0
# Description: File Integrity Monitoring and Tamper Detection Tool

import hashlib
import json
import os
import stat
from pathlib import Path
from datetime import datetime, timezone

VERSION = "0.2.0"
BASELINE_DIR = Path(__file__).resolve().parent / "baselines"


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

            if (
                directory == BASELINE_DIR
                or directory in BASELINE_DIR.parents
                or BASELINE_DIR in directory.parents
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
    baseline = {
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

    return baseline


def save_baseline(baseline):
    BASELINE_DIR.mkdir(parents=True, exist_ok=True)

    timestamp = datetime.now(timezone.utc).strftime(
        "%Y%m%d_%H%M%S_%f"
    )

    filename = f"baseline_{timestamp}.json"
    filepath = BASELINE_DIR / filename

    with filepath.open("x", encoding="utf-8") as file:
        json.dump(baseline, file, indent=4)

    return filepath


def display_summary(files, errors, skipped):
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


def main():
    display_banner()

    directory = get_directory()

    print(f"[SUCCESS] Valid directory: {directory}")

    files, errors, skipped = scan_directory(directory)

    display_summary(files, errors, skipped)

    if errors:
        print()
        print("[WARNING] The directory scan was incomplete.")
        print("[INFO] No baseline was created.")
        return

    if not files:
        print()
        print("[WARNING] No regular files were found.")
        print("[INFO] No baseline was created.")
        return

    baseline = create_baseline(directory, files, skipped)

    try:
        filepath = save_baseline(baseline)

        print()
        print("[SUCCESS] Baseline created successfully.")
        print(f"[INFO] Baseline saved to: {filepath}")

    except OSError as error:
        print(f"[ERROR] Unable to save baseline: {error}")


if __name__ == "__main__":
    try:
        main()
    except (KeyboardInterrupt, EOFError):
        print("\n[INFO] FileSentinel terminated by user.")
