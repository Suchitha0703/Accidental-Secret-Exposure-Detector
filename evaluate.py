import os
import tempfile

from scanner.scan_engine import scan_path

PW = "Tr0ub4" + "dor&9x"
AWS = "AKIA" + "IOSFODNN7EXAMPLE"
GH = "ghp_" + "a1B2c3D4e5F6" * 3
DB = "postgres://admin:" + PW + "@db.local/app"

# (line, is it really a secret?)
CASES = [
    (f'aws_key = "{AWS}"', True),
    (f'token = "{GH}"', True),
    (f'db_password = "{PW}"', True),  # secretscan:ignore
    (f"DB_PASSWORD={PW}", True),
    (f'url = "{DB}"', True),
    ("-----BEGIN " + "PRIVATE KEY-----", True),
    (f"# the admin login is {PW}", True),
    (f'pass = "{PW}"', True),
    ('password = "changeme"', False),
    ('password = os.getenv("DB_PASSWORD")', False),
    ('api_key = "your_api_key_here"', False),
    ("total = price * quantity", False),
    ('url = "https://example.com/docs/page"', False),
    ('commit = "9fceb02d0ae598e95dc970b74767f19372d61af8"', False),
    ('user_id = "550e8400-e29b-41d4-a716-446655440000"', False),
    ("password = input()", False),
]

tp = fp = fn = tn = 0
for number, (line, expected) in enumerate(CASES, start=1):
    with tempfile.TemporaryDirectory() as folder:
        with open(os.path.join(folder, "sample.py"), "w", encoding="utf-8") as file:
            file.write(line + "\n")
        flagged = bool(scan_path(folder)["findings"])

    if flagged and expected:
        tp += 1
    elif flagged:
        fp += 1
        print(f"False alarm: case {number}")
    elif expected:
        fn += 1
        print(f"Missed: case {number}")
    else:
        tn += 1

precision = tp / (tp + fp) if tp + fp else 0
recall = tp / (tp + fn) if tp + fn else 0
f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0

print(f"TP={tp} FP={fp} FN={fn} TN={tn}")
print(f"Precision={precision:.2f} Recall={recall:.2f} F1={f1:.2f}")
