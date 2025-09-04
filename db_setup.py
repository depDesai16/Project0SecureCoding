# db_setup.py
import sqlite3
import bcrypt

# Connect to SQLite (creates file if it doesn’t exist)
conn = sqlite3.connect("users.db")
cursor = conn.cursor()

# Create a table for users
cursor.execute("""
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL
)
""")

# I'm not the greatest when it comes to creating usernames and passwords
username = "admin"
password = "password321"

# Hash the password
password_hash = bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt())

try:
    cursor.execute("INSERT INTO users (username, password_hash) VALUES (?, ?)", (username, password_hash))
    conn.commit()
except sqlite3.IntegrityError:
    print("User already exists")

conn.close()
