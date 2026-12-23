# config.py
# Central place for all project settings.
# If we want to change a rule later, we change it here only.

# Files bigger than this (in bytes) are skipped. 1_000_000 = about 1 MB.
MAX_FILE_SIZE_BYTES = 1_000_000

# How many bytes we read to decide whether a file is binary.
BINARY_CHECK_BYTES = 1024

# Only files with these extensions are scanned.
SUPPORTED_EXTENSIONS = {
    ".py", ".js", ".ts", ".jsx", ".tsx", ".java", ".php", ".rb", ".go",
    ".cs", ".c", ".cpp", ".sh", ".bat", ".ps1",
    ".json", ".yaml", ".yml", ".xml", ".ini", ".cfg", ".conf", ".toml",
    ".properties", ".sql", ".html", ".txt", ".md",
}

# Special file names that often contain secrets but have no normal extension.
# (Any file whose name starts with ".env" is also accepted, e.g. ".env.local")
SUPPORTED_FILENAMES = {".npmrc", ".pypirc", "id_rsa", "id_dsa", "credentials"}

# Folders we never enter.
SKIP_DIRECTORIES = {
    ".git", "node_modules", "venv", ".venv", "__pycache__",
    ".idea", ".vscode", "dist", "build", "site-packages",
}
