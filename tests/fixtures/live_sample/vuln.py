import sqlite3
import subprocess


def get_user(conn: sqlite3.Connection, user_id: str) -> object:
    cursor = conn.cursor()
    # Intentional SQL injection for live Semgrep + LLM triage test
    query = f"SELECT * FROM users WHERE id = '{user_id}'"
    return cursor.execute(query).fetchall()


def run_ping(host: str) -> str:
    # Intentional command injection for live Semgrep + LLM triage test
    return subprocess.check_output(f"ping -c 1 {host}", shell=True, text=True)
