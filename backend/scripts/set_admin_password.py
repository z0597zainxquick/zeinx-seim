"""
set_admin_password.py — one-time utility to set a real, hashed password for
the 'admin' seed user (the schema shipped with a placeholder hash that can't
be logged in with). Run this once after the API code is in place:

    venv/bin/python scripts/set_admin_password.py

It will prompt for a new password (hidden input) and store its bcrypt hash.
Never pass the password as a CLI argument — it would be visible in shell
history and `ps`.
"""

import getpass
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "app"))

from db import get_cursor
from auth import hash_password


def main():
    username = input("Username to update [admin]: ").strip() or "admin"
    password = getpass.getpass("New password: ")
    confirm = getpass.getpass("Confirm password: ")

    if password != confirm:
        print("Passwords don't match — nothing changed.")
        return
    if len(password) < 8:
        print("Password too short (8+ chars) — nothing changed.")
        return

    password_hash = hash_password(password)
    with get_cursor() as cur:
        cur.execute(
            "UPDATE users SET password_hash = %s WHERE username = %s RETURNING id",
            (password_hash, username),
        )
        row = cur.fetchone()

    if row:
        print(f"Password updated for user '{username}'.")
    else:
        print(f"No user named '{username}' found — nothing changed.")


if __name__ == "__main__":
    main()
