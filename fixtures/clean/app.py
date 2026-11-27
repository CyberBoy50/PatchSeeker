"""Clean sample app — secure equivalents of the vulnerable fixture.

PatchSeeker's SAST rules must NOT fire on this file. It is only
scanned as text; it is never imported or executed.
"""
import hashlib
import json
import os
import sqlite3

import jwt
import requests
from flask import Flask, escape, render_template, request

app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY")


def get_user(user_id):
    conn = sqlite3.connect("app.db")
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM users WHERE id = ?", (user_id,))
    return cursor.fetchone()


def current_user_can_access(user_id):
    """Ownership check: the logged-in user may only see their own record."""
    return str(current_user_id()) == str(user_id)


def current_user_id():
    return "1"


@app.route("/profile")
def profile():
    user_id = request.args.get("id")
    if not current_user_can_access(user_id):
        return "Forbidden", 403
    user = User.query.get(user_id)
    return str(user)


@app.route("/hello")
def hello():
    name = request.args.get("name", "Guest")
    return render_template("hello.html", name=name)


@app.route("/search")
def search():
    query = request.args.get("q", "")
    return "<h1>Results for " + escape(query) + "</h1>"


@app.route("/run")
def run():
    return "Command execution is not exposed", 405


@app.route("/fetch")
def fetch():
    return requests.get("https://api.example.com/data", timeout=5).text


@app.route("/load")
def load():
    data = request.args.get("data", "")
    return json.loads(data)


@app.route("/token")
def token():
    password = request.args.get("password", "")
    digest = hashlib.sha256(password.encode()).hexdigest()
    return digest


@app.route("/auth")
def auth():
    token = request.args.get("token", "")
    payload = jwt.decode(token, os.environ.get("JWT_SECRET"), algorithms=["HS256"])
    return str(payload)


@app.route("/calc")
def calc():
    return "Calculator disabled", 405


@app.route("/file")
def read_file():
    filename = request.args.get("file", "")
    safe_path = os.path.join("uploads", os.path.basename(filename))
    with open(safe_path) as f:
        return f.read()


if __name__ == "__main__":
    app.run(debug=False)
