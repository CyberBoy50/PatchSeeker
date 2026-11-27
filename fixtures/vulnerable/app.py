"""Vulnerable sample app — for PatchSeeker SAST testing ONLY.

DO NOT deploy this file. Every function below is intentionally
insecure so that PatchSeeker's rules have something to find.
It is never imported or executed; it is only scanned as text.
"""
import hashlib
import os
import pickle
import sqlite3
import subprocess

import jwt
import requests
from django.utils.safestring import mark_safe
from flask import Flask, request, render_template_string

app = Flask(__name__)
app.config["SECRET_KEY"] = "hardcoded-dev-secret-123"


def get_user(user_id):
    conn = sqlite3.connect("app.db")
    cursor = conn.cursor()
    cursor.execute(f"SELECT * FROM users WHERE id = {user_id}")
    return cursor.fetchone()


@app.route("/profile")
def profile():
    user_id = request.args.get("id")
    user = User.query.get(user_id)
    return str(user)


@app.route("/hello")
def hello():
    name = request.args.get("name", "Guest")
    return render_template_string(f"Hello {name}!")


@app.route("/search")
def search():
    query = request.args.get("q", "")
    return f"<h1>Results for {query}</h1>"


@app.route("/raw")
def raw():
    query = request.args.get("q", "")
    return mark_safe(query)


@app.route("/run")
def run():
    cmd = request.args.get("cmd", "")
    os.system(cmd)
    subprocess.run(cmd, shell=True)


@app.route("/fetch")
def fetch():
    url = request.args.get("url", "")
    return requests.get(url).text


@app.route("/load")
def load():
    data = request.args.get("data", "")
    return pickle.loads(data.encode())


@app.route("/token")
def token():
    password = request.args.get("password", "")
    digest = hashlib.md5(password.encode()).hexdigest()
    return digest


@app.route("/auth")
def auth():
    token = request.args.get("token", "")
    payload = jwt.decode(token, options={"verify_signature": False})
    return str(payload)


@app.route("/calc")
def calc():
    expr = request.args.get("expr", "")
    return str(eval(expr))


@app.route("/file")
def read_file():
    filename = request.args.get("file", "")
    with open(filename) as f:
        return f.read()


@app.route("/external")
def external():
    return requests.get("https://api.example.com/data", verify=False).text


if __name__ == "__main__":
    app.run(debug=True)
