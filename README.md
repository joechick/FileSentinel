
# FileSentinel

A Python-based file integrity monitoring and tamper detection tool designed for defensive cybersecurity, digital forensics, and security auditing.

**Author:** Jennifer Kinsey  
**Current Version:** 1.0.0  
**Language:** Python  
**Dependencies:** Python Standard Library  
**License:** MIT

## Project Overview

FileSentinel detects unexpected changes to files and directories by comparing current file attributes and SHA-256 cryptographic hashes against a previously established baseline.

The application identifies modified, deleted, newly created, and unchanged files, as well as changes to file modification timestamps. Detected changes are assigned security review priorities and accompanied by defensive security recommendations.

The project demonstrates practical applications of cryptographic hashing, file integrity monitoring, digital forensics, security assessment, automated reporting, and software testing.

## Features

- Directory path validation
- Recursive directory scanning
- SHA-256 cryptographic hashing
- Chunk-based file hashing
- File size and modification timestamp collection
- JSON baseline creation and storage
- Baseline checksum generation
- Baseline checksum verification
- Baseline structure validation
- File integrity comparison
- Modified file detection
- Deleted file detection
- New file detection
- Modification timestamp change detection
- Security review priorities
- Defensive security recommendations
- CSV and JSON report generation
- CSV formula injection mitigation
- Scan duration statistics
- Symbolic link and special file exclusion
- File modification checks during scanning
- Exception handling
- Automated unit and integration testing

## Requirements

- Python 3.10 or later
- Terminal or command-line environment

No third-party Python packages are required.

The application was developed and tested in GitHub Codespaces.

## Usage

Run the application from the project directory:

    python filesentinel.py

The application provides four menu options:

    1. Create a new file integrity baseline
    2. Perform a file integrity scan
    3. Verify baseline checksum
    4. Exit

### Creating a Baseline

1. Select option 1.
2. Enter the directory to monitor.
3. Allow FileSentinel to scan and hash the files.
4. Review the scan summary.

The application generates a JSON baseline and an accompanying SHA-256 checksum file.

Baselines are stored in the baselines directory.

### Performing an Integrity Scan

1. Select option 2.
2. Select an existing baseline.
3. Enter the original monitored directory.
4. Review the integrity scan results.
5. Select a report export format.

### Verifying a Baseline

1. Select option 3.
2. Select an existing baseline.
3. Review the checksum verification result.

The application reports one of the following checksum statuses:

- VERIFIED
- MISMATCH
- MISSING
- INVALID

## File Integrity Classifications

| Status | Description | Review Priority |
| --- | --- | --- |
| MODIFIED | File contents differ from the original baseline | HIGH |
| DELETED | A previously recorded file is missing | HIGH |
| NEW | A file was added after baseline creation | MEDIUM |
| METADATA CHANGED | Modification timestamp changed but contents remain identical | LOW |
| UNCHANGED | No recorded changes detected | NONE |

Review priorities indicate changes that warrant investigation and do not establish malicious activity.

## Controlled Testing Example

Create a directory containing synthetic test files:

    mkdir -p test_files
    echo "Original settings" > test_files/config.txt
    echo "Authorized users" > test_files/users.txt
    echo "Security settings" > test_files/security.txt

Run FileSentinel and create a baseline for test_files.

After baseline creation, simulate file changes:

    echo "Unexpected change" >> test_files/config.txt
    rm test_files/users.txt
    echo "New file" > test_files/unknown.txt
    touch test_files/security.txt

Run an integrity scan using the original baseline.

These commands are intended only for the synthetic testing directory.

## Example Integrity Results

    STATUS              PRIORITY    FILE
    --------------------------------------------------
    MODIFIED            HIGH        config.txt
    UNCHANGED           NONE        logs/access.log
    UNCHANGED           NONE        logs/security.log
    METADATA CHANGED    LOW         security.txt
    NEW                 MEDIUM      unknown.txt
    DELETED             HIGH        users.txt

    INTEGRITY SUMMARY
    --------------------------------------------------
    Unchanged:          2
    Modified:           1
    Deleted:            1
    New:                1
    Metadata changed:   1
    Total changes:      4

## Cryptographic Hashing

FileSentinel uses SHA-256 to generate cryptographic fingerprints of file contents.

Files are processed in 65,536-byte chunks to avoid loading entire files into memory.

Changes to file contents produce different cryptographic hashes, allowing FileSentinel to identify modifications even when the file size remains unchanged.

## Baseline Integrity Verification

Each newly generated baseline includes a separate SHA-256 checksum file.

Before loading a baseline, FileSentinel compares the baseline's current checksum against its stored checksum.

Baselines with mismatched or invalid checksums are rejected.

Older baselines without checksum files require explicit user confirmation before use.

This mechanism detects baseline corruption and modifications but does not provide cryptographic authentication if both the baseline and its checksum are replaced.

## Security Reporting

FileSentinel supports CSV and JSON report generation.

Reports include:

- Scan timestamp
- Monitored directory
- Baseline information
- Baseline checksum status
- Scan duration
- File integrity classifications
- Original and current SHA-256 hashes
- Original and current file sizes
- Original and current modification timestamps
- Security review priorities
- Security concerns
- Defensive recommendations
- Scan statistics

Automatically generated reports are stored in the reports directory.

## Sample Reports and Testing Evidence

The following files demonstrate FileSentinel's functionality using synthetic test data:

- [Sample CSV Report](examples/sample_report.csv)
- [Sample JSON Report](examples/sample_report.json)
- [Automated Test Results](examples/test_results.txt)

## Automated Testing

FileSentinel includes 29 automated unit and integration tests.

| Test Category | Number of Tests |
| --- | --- |
| SHA-256 cryptographic hashing | 4 |
| File discovery and metadata | 5 |
| Baseline creation and verification | 10 |
| File integrity comparison | 5 |
| Security reporting | 4 |
| Complete integration workflow | 1 |
| Total | 29 |

Run the complete test suite:

    python -m unittest discover -v

The automated tests use temporary directories and synthetic files to avoid modifying existing monitored files, baselines, or reports.

## Project Structure

    FileSentinel/
    |-- filesentinel.py
    |-- test_filesentinel.py
    |-- README.md
    |-- LICENSE
    |-- .gitignore
    |-- examples/
    |   |-- sample_report.csv
    |   |-- sample_report.json
    |   |-- test_results.txt
    |-- baselines/
    |-- reports/
    |-- test_files/

The baselines, reports, and test_files directories are generated or created locally and excluded from version control.

## Technical Concepts

This project demonstrates:

- File integrity monitoring
- Cryptographic hashing
- Digital forensics
- Filesystem analysis
- Tamper detection
- Baseline verification
- Security auditing
- Defensive security assessments
- Python filesystem operations
- Data serialization
- Exception handling
- Automated security reporting
- Unit and integration testing
- Version control

## Current Limitations

- FileSentinel performs on-demand scans rather than continuous monitoring.
- Symbolic links and special files are excluded.
- File metadata comparison is limited to recorded attributes.
- File renaming may appear as a deletion and creation.
- Files that change and are restored between scans may not be detected.
- Baseline checksums do not provide cryptographic authentication.
- Scan results do not establish whether changes were authorized.
- Filesystem scanning is not an atomic snapshot.
- The application is not intended to replace enterprise-grade file integrity monitoring or forensic acquisition software.

## Potential Future Enhancements

- Continuous file integrity monitoring
- Digitally signed baselines
- Configurable monitoring policies
- File permission and ownership tracking
- Email notifications
- Historical integrity comparisons
- HTML report generation
- Graphical user interface
- Scheduled integrity scans
- Expanded automated testing

## Ethical Use

FileSentinel is intended for authorized defensive cybersecurity, digital forensics, educational purposes, and security auditing.

Users should only monitor files and directories they own or have permission to examine.

Generated baselines and reports may contain sensitive filesystem information and should be stored securely.

## Author

Jennifer Kinsey

## License

FileSentinel is licensed under the MIT License.

See the [LICENSE](LICENSE) file for details.
