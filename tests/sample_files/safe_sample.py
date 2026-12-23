# tests/sample_files/safe_sample.py
# A normal, safe file: secrets are read from environment variables.
import os


def get_database_password():
    return os.environ.get("DB_PASSWORD")


def connect(host, username):
    password = get_database_password()
    print("Connecting to", host, "as", username)
    return password is not None


api_key = os.environ["API_KEY"]
APP_NAME = "Accidental Secret Exposure Detector"
MAX_RETRIES = 3
