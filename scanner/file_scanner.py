# scanner/file_scanner.py
# Job: find the files worth scanning and read them line by line.

import os
import config


def is_supported_file(file_path):
    """Return True if the file type is one we want to scan."""
    file_name = os.path.basename(file_path)          # "C:\a\b\main.py" -> "main.py"
    _, extension = os.path.splitext(file_name)       # "main.py" -> ("main", ".py")
    extension = extension.lower()                    # ".PY" -> ".py"

    if extension in config.SUPPORTED_EXTENSIONS:
        return True
    if file_name in config.SUPPORTED_FILENAMES:
        return True
    if file_name.startswith(".env"):
        return True
    return False


def is_binary_file(file_path):
    """Return True if the file looks binary (contains a null byte)."""
    with open(file_path, "rb") as file:              # "rb" = read raw bytes
        first_chunk = file.read(config.BINARY_CHECK_BYTES)
    return b"\x00" in first_chunk


def check_file(file_path):
    """
    Decide whether a file should be scanned.
    Returns (True, "") if yes, or (False, "reason") if no.
    """
    if not is_supported_file(file_path):
        return False, "unsupported file type"

    try:
        file_size = os.path.getsize(file_path)
        if file_size == 0:
            return False, "empty file"
        if file_size > config.MAX_FILE_SIZE_BYTES:
            return False, f"file too large ({file_size} bytes)"
        if is_binary_file(file_path):
            return False, "binary file"
    except PermissionError:
        return False, "permission denied"
    except OSError as error:
        return False, f"cannot access file ({error})"

    return True, ""


def collect_files(target_path):
    """
    Given a file or folder, return two lists:
      files_to_scan -> full paths of files that passed all checks
      skipped       -> (path, reason) pairs for everything we skipped
    """
    files_to_scan = []
    skipped = []

    target_path = os.path.abspath(target_path)

    if not os.path.exists(target_path):
        raise FileNotFoundError(f"Path does not exist: {target_path}")

    # Case 1: the user gave us a single file.
    if os.path.isfile(target_path):
        is_ok, reason = check_file(target_path)
        if is_ok:
            files_to_scan.append(target_path)
        else:
            skipped.append((target_path, reason))
        return files_to_scan, skipped

    # Case 2: the user gave us a folder -> walk through it recursively.
    for current_folder, subfolders, file_names in os.walk(target_path):

        # Remove excluded folders from the list so os.walk will not enter them.
        kept_folders = []
        for folder in subfolders:
            if folder in config.SKIP_DIRECTORIES:
                skipped.append((os.path.join(current_folder, folder), "excluded folder"))
            else:
                kept_folders.append(folder)
        subfolders[:] = kept_folders

        for file_name in file_names:
            full_path = os.path.join(current_folder, file_name)

            if os.path.islink(full_path):            # shortcuts could point outside the project
                skipped.append((full_path, "symbolic link"))
                continue

            is_ok, reason = check_file(full_path)
            if is_ok:
                files_to_scan.append(full_path)
            else:
                skipped.append((full_path, reason))

    return files_to_scan, skipped


def read_file_lines(file_path):
    """
    Read a text file and return (lines, error).
    lines is a list of (line_number, line_text) pairs.
    error is None if everything worked, otherwise a message.
    """
    lines = []
    try:
        with open(file_path, "r", encoding="utf-8", errors="replace") as file:
            for line_number, line_text in enumerate(file, start=1):
                lines.append((line_number, line_text.rstrip("\r\n")))
    except OSError as error:
        return [], f"cannot read file ({error})"
    return lines, None


def scan_target(target_path):
    """
    Main entry point of this module.
    Returns a dictionary:
      {"files":   [{"path": ..., "lines": [(1, "text"), ...]}, ...],
       "skipped": [(path, reason), ...]}
    """
    files_to_scan, skipped = collect_files(target_path)

    scanned_files = []
    for file_path in files_to_scan:
        lines, error = read_file_lines(file_path)
        if error:
            skipped.append((file_path, error))
        else:
            scanned_files.append({"path": file_path, "lines": lines})

    return {"files": scanned_files, "skipped": skipped}
