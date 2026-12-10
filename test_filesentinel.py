
# FileSentinel Automated Test Suite
# Author: Jennifer Kinsey
# Unit and Integration Testing

import csv
import hashlib
import json
import os
import tempfile
import unittest

from pathlib import Path
from unittest.mock import patch

import filesentinel as fs


class TestFileSentinel(unittest.TestCase):

    def setUp(self):
        self.temp_directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp_directory.cleanup)

        self.root = Path(self.temp_directory.name)

        self.monitor = self.root / "monitor"
        self.monitor.mkdir()

        self.baselines = self.root / "baselines"
        self.reports = self.root / "reports"

        self.baseline_patch = patch.object(
            fs, "BASELINE_DIR", self.baselines
        )

        self.report_patch = patch.object(
            fs, "REPORT_DIR", self.reports
        )

        self.baseline_patch.start()
        self.report_patch.start()

        self.addCleanup(self.baseline_patch.stop)
        self.addCleanup(self.report_patch.stop)

    def create_file(self, name, content):
        filepath = self.monitor / name
        filepath.parent.mkdir(parents=True, exist_ok=True)
        filepath.write_text(content, encoding="utf-8")
        return filepath

    def scan(self):
        files, errors, skipped, duration = fs.scan_directory(
            self.monitor
        )

        self.assertEqual(errors, [])

        return files, skipped, duration

    def create_baseline(self):
        files, skipped, duration = self.scan()

        return fs.create_baseline(
            self.monitor, files, skipped
        )

    def create_report(self):
        self.create_file("config.txt", "Original settings")

        baseline = self.create_baseline()
        filepath = fs.save_baseline(baseline)

        self.create_file("config.txt", "Modified settings")

        files, skipped, duration = self.scan()

        results = fs.compare_files(
            baseline["files"], files
        )

        return fs.create_report(
            self.monitor,
            baseline,
            filepath,
            "VERIFIED",
            results,
            files,
            skipped,
            duration
        )

    # SHA-256 HASHING TESTS

    def test_01_known_sha256_hash(self):
        filepath = self.create_file("hello.txt", "hello")

        expected = (
            "2cf24dba5fb0a30e26e83b2ac5b9e29e1"
            "b161e5c1fa7425e73043362938b9824"
        )

        self.assertEqual(
            fs.calculate_hash(filepath), expected
        )

    def test_02_empty_file_hash(self):
        filepath = self.create_file("empty.txt", "")

        expected = hashlib.sha256(b"").hexdigest()

        self.assertEqual(
            fs.calculate_hash(filepath), expected
        )

    def test_03_hash_changes_with_content(self):
        filepath = self.create_file("test.txt", "hello")

        original = fs.calculate_hash(filepath)

        filepath.write_text("Hello", encoding="utf-8")

        modified = fs.calculate_hash(filepath)

        self.assertNotEqual(original, modified)

    def test_04_large_file_hash(self):
        filepath = self.monitor / "large.bin"
        content = b"A" * 200000

        filepath.write_bytes(content)

        self.assertEqual(
            fs.calculate_hash(filepath),
            hashlib.sha256(content).hexdigest()
        )

    # FILE DISCOVERY AND METADATA TESTS

    def test_05_file_metadata(self):
        filepath = self.create_file("test.txt", "hello")

        metadata = fs.collect_file_metadata(
            filepath, self.monitor
        )

        self.assertEqual(
            metadata["relative_path"], "test.txt"
        )

        self.assertEqual(metadata["size_bytes"], 5)
        self.assertEqual(len(metadata["sha256"]), 64)

        self.assertIn("modified_utc", metadata)

    def test_06_recursive_file_discovery(self):
        self.create_file("config.txt", "settings")
        self.create_file("logs/access.log", "event")
        self.create_file("logs/security/alert.log", "alert")

        files, skipped, duration = self.scan()

        self.assertEqual(len(files), 3)

        self.assertIn("config.txt", files)
        self.assertIn("logs/access.log", files)
        self.assertIn("logs/security/alert.log", files)

    def test_07_empty_directory(self):
        files, skipped, duration = self.scan()

        self.assertEqual(files, {})
        self.assertEqual(skipped, [])

    def test_08_symbolic_link_exclusion(self):
        original = self.create_file("original.txt", "data")
        link = self.monitor / "link.txt"

        try:
            link.symlink_to(original)
        except (OSError, NotImplementedError):
            self.skipTest("Symbolic links unavailable.")

        files, skipped, duration = self.scan()

        self.assertIn("original.txt", files)
        self.assertNotIn("link.txt", files)
        self.assertIn("link.txt", skipped)

    def test_09_directory_symlink_exclusion(self):
        outside = self.root / "outside"
        outside.mkdir()

        (outside / "secret.txt").write_text(
            "External file", encoding="utf-8"
        )

        link = self.monitor / "external"

        try:
            link.symlink_to(outside, target_is_directory=True)
        except (OSError, NotImplementedError):
            self.skipTest("Symbolic links unavailable.")

        files, skipped, duration = self.scan()

        self.assertNotIn("external/secret.txt", files)
        self.assertIn("external", skipped)

    # BASELINE TESTS

    def test_10_baseline_creation(self):
        self.create_file("config.txt", "hello")

        baseline = self.create_baseline()

        self.assertEqual(baseline["tool"], "FileSentinel")
        self.assertEqual(baseline["hash_algorithm"], "SHA-256")
        self.assertEqual(baseline["total_files"], 1)
        self.assertEqual(baseline["total_size_bytes"], 5)

    def test_11_baseline_save_and_load(self):
        self.create_file("config.txt", "settings")

        baseline = self.create_baseline()
        filepath = fs.save_baseline(baseline)

        loaded, verification = fs.load_baseline(filepath)

        self.assertEqual(loaded, baseline)
        self.assertEqual(verification, "VERIFIED")

    def test_12_checksum_file_creation(self):
        self.create_file("config.txt", "settings")

        filepath = fs.save_baseline(
            self.create_baseline()
        )

        checksum = fs.checksum_path(filepath)

        self.assertTrue(checksum.exists())

        self.assertEqual(
            len(checksum.read_text().strip()), 64
        )

    def test_13_valid_baseline_checksum(self):
        self.create_file("config.txt", "settings")

        filepath = fs.save_baseline(
            self.create_baseline()
        )

        self.assertEqual(
            fs.verify_baseline_checksum(filepath),
            "VERIFIED"
        )

    def test_14_modified_baseline_detection(self):
        self.create_file("config.txt", "settings")

        filepath = fs.save_baseline(
            self.create_baseline()
        )

        baseline = json.loads(filepath.read_text())
        baseline["author"] = "Unauthorized User"

        filepath.write_text(
            json.dumps(baseline), encoding="utf-8"
        )

        self.assertEqual(
            fs.verify_baseline_checksum(filepath),
            "MISMATCH"
        )

        with self.assertRaises(ValueError):
            fs.load_baseline(filepath)

    def test_15_missing_checksum_detection(self):
        self.create_file("config.txt", "settings")

        filepath = fs.save_baseline(
            self.create_baseline()
        )

        fs.checksum_path(filepath).unlink()

        self.assertEqual(
            fs.verify_baseline_checksum(filepath),
            "MISSING"
        )

    def test_16_invalid_checksum_detection(self):
        self.create_file("config.txt", "settings")

        filepath = fs.save_baseline(
            self.create_baseline()
        )

        fs.checksum_path(filepath).write_text(
            "invalid checksum", encoding="utf-8"
        )

        self.assertEqual(
            fs.verify_baseline_checksum(filepath),
            "INVALID"
        )

    def test_17_invalid_baseline_structure(self):
        with self.assertRaises(ValueError):
            fs.validate_baseline({"tool": "Invalid"})

    def test_18_invalid_baseline_file_count(self):
        self.create_file("config.txt", "settings")

        baseline = self.create_baseline()
        baseline["total_files"] = 999

        with self.assertRaises(ValueError):
            fs.validate_baseline(baseline)

    def test_19_invalid_baseline_hash(self):
        self.create_file("config.txt", "settings")

        baseline = self.create_baseline()

        baseline["files"]["config.txt"]["sha256"] = "invalid"

        with self.assertRaises(ValueError):
            fs.validate_baseline(baseline)

    # FILE INTEGRITY COMPARISON TESTS

    def test_20_unchanged_file_detection(self):
        self.create_file("config.txt", "settings")

        baseline = self.create_baseline()
        current, skipped, duration = self.scan()

        results = fs.compare_files(
            baseline["files"], current
        )

        self.assertEqual(results[0]["status"], "UNCHANGED")

    def test_21_modified_file_detection(self):
        self.create_file("config.txt", "original")

        baseline = self.create_baseline()

        self.create_file("config.txt", "modified")

        current, skipped, duration = self.scan()

        results = fs.compare_files(
            baseline["files"], current
        )

        self.assertEqual(results[0]["status"], "MODIFIED")

        self.assertEqual(
            results[0]["assessment"]["priority"], "HIGH"
        )

    def test_22_deleted_file_detection(self):
        filepath = self.create_file("config.txt", "settings")

        baseline = self.create_baseline()

        filepath.unlink()

        current, skipped, duration = self.scan()

        results = fs.compare_files(
            baseline["files"], current
        )

        self.assertEqual(results[0]["status"], "DELETED")

        self.assertEqual(
            results[0]["assessment"]["priority"], "HIGH"
        )

    def test_23_new_file_detection(self):
        self.create_file("original.txt", "settings")

        baseline = self.create_baseline()

        self.create_file("new.txt", "new file")

        current, skipped, duration = self.scan()

        results = fs.compare_files(
            baseline["files"], current
        )

        statuses = {
            result["relative_path"]: result["status"]
            for result in results
        }

        self.assertEqual(statuses["new.txt"], "NEW")

    def test_24_metadata_change_detection(self):
        filepath = self.create_file("config.txt", "settings")

        baseline = self.create_baseline()

        metadata = filepath.stat()

        os.utime(
            filepath,
            ns=(
                metadata.st_atime_ns,
                metadata.st_mtime_ns + 10000000000
            )
        )

        current, skipped, duration = self.scan()

        results = fs.compare_files(
            baseline["files"], current
        )

        self.assertEqual(
            results[0]["status"], "METADATA CHANGED"
        )

        self.assertEqual(
            results[0]["assessment"]["priority"], "LOW"
        )

    # REPORTING TESTS

    def test_25_report_summary(self):
        report = self.create_report()

        self.assertEqual(
            report["summary"]["total_changes"], 1
        )

        self.assertEqual(
            report["summary"]["status_counts"]["MODIFIED"], 1
        )

        self.assertEqual(
            report["summary"]["review_priorities"]["HIGH"], 1
        )

    def test_26_json_report_export(self):
        report = self.create_report()

        filepath = self.root / "report.json"

        fs.export_json(report, filepath)

        loaded = json.loads(filepath.read_text())

        self.assertEqual(loaded, report)

    def test_27_csv_report_export(self):
        report = self.create_report()

        filepath = self.root / "report.csv"

        fs.export_csv(report, filepath)

        with filepath.open(
            newline="", encoding="utf-8"
        ) as file:
            rows = list(csv.DictReader(file))

        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["status"], "MODIFIED")
        self.assertEqual(rows[0]["review_priority"], "HIGH")

        self.assertNotEqual(
            rows[0]["original_sha256"],
            rows[0]["current_sha256"]
        )

    def test_28_csv_formula_protection(self):
        self.assertEqual(
            fs.safe_csv_value("=1+1"), "'=1+1"
        )

        self.assertEqual(
            fs.safe_csv_value("+123"), "'+123"
        )

        self.assertEqual(
            fs.safe_csv_value("@example"), "'@example"
        )

        self.assertEqual(
            fs.safe_csv_value("normal.txt"), "normal.txt"
        )

    # FULL INTEGRATION TEST

    def test_29_complete_integrity_workflow(self):
        self.create_file("modified.txt", "original")
        deleted = self.create_file("deleted.txt", "original")
        self.create_file("unchanged.txt", "original")

        metadata_file = self.create_file(
            "metadata.txt", "original"
        )

        baseline = self.create_baseline()

        baseline_file = fs.save_baseline(baseline)

        self.create_file("modified.txt", "changed")
        deleted.unlink()
        self.create_file("new.txt", "new file")

        metadata = metadata_file.stat()

        os.utime(
            metadata_file,
            ns=(
                metadata.st_atime_ns,
                metadata.st_mtime_ns + 10000000000
            )
        )

        loaded, verification = fs.load_baseline(
            baseline_file
        )

        self.assertEqual(verification, "VERIFIED")

        current, skipped, duration = self.scan()

        results = fs.compare_files(
            loaded["files"], current
        )

        summary = fs.summarize_results(results)

        self.assertEqual(summary["total_changes"], 4)

        for status in (
            "MODIFIED",
            "DELETED",
            "NEW",
            "METADATA CHANGED",
            "UNCHANGED"
        ):
            self.assertEqual(
                summary["status_counts"][status], 1
            )

        report = fs.create_report(
            self.monitor,
            loaded,
            baseline_file,
            verification,
            results,
            current,
            skipped,
            duration
        )

        json_file = self.root / "integration_report.json"
        csv_file = self.root / "integration_report.csv"

        fs.export_json(report, json_file)
        fs.export_csv(report, csv_file)

        self.assertTrue(json_file.exists())
        self.assertTrue(csv_file.exists())

        saved_report = json.loads(json_file.read_text())

        self.assertEqual(
            saved_report["summary"]["total_changes"], 4
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)
