# Accidental Secret Exposure Detector

A Python tool that finds passwords, API keys, tokens and private keys left in source code, and can block a Git commit that contains them.

## Features

- Scans supported text files and skips binary, empty, oversized (over 1 MB) and excluded files and folders
- Detects secrets with regex rules and entropy analysis, then filters likely placeholders
- Rates each finding by severity and masks the value
- Web interface with scan history and JSON/CSV reports
- Git pre-commit hook that scans staged changes

## Setup (Windows PowerShell)

Requires Python and Git.

```powershell
python -m venv venv
.\venv\Scripts\Activate.ps1
pip install flask
```

## Web interface

```powershell
python app.py
```

Open http://127.0.0.1:5000 and choose files to scan (up to 20 files, 10 MB in total). For local use only.

## Git pre-commit hook

Turn it on once in each clone, then check that it prints `git_hooks`:

```powershell
git config core.hooksPath git_hooks
git config --get core.hooksPath
```

Findings rated High or above block the commit.

- Reviewed false alarm: add `# secretscan:ignore` to the line
- Block only Critical: `git config secretscan.blockLevel Critical`
- Skip one check (use with care): `git commit --no-verify`

If a real secret was exposed, revoke or rotate it. Deleting the line does not remove it from Git history.

## Testing

```powershell
python -m unittest discover -s tests -v
python evaluate.py
```

All 8 unit tests passed. On a small hand-made set of 16 lines, precision was 1.00, recall 0.75 and F1 0.86. This does not represent performance on real repositories.

## Limitations

- Misses secrets written in ordinary comments
- Misses a password assigned to a variable named `pass`
- Can raise false alarms, such as on f-string placeholders and test password fragments
- Skips very long lines
- The hook is local and can be bypassed

## Future improvements

- Treat `{name}` placeholders as safe
- Add a narrow rule for `pass`
- Run the scan in CI
- Evaluate on a larger, independent test set
