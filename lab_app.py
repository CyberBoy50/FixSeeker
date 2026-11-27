"""Deliberately vulnerable lab app — scan ONLY this file (it is yours)."""
import hashlib
import os
import pickle
import sqlite3
import subprocess

import requests
from flask import Flask, request

app = Flask(__name__)
app.config["DEBUG"] = True

API_KEY = "AKIAIOSFODNN7EXAMPLE"
DB_PASSWORD = "Sup3rSecretPassw0rd!"

conn = sqlite3.connect("app.db")


@app.route("/user")
def get_user():
    user_id = request.args.get("id")
    cur = conn.cursor()
    cur.execute("SELECT * FROM users WHERE id = " + user_id)  # SQLi
    return str(cur.fetchall())


@app.route("/page")
def page():
    name = request.args.get("name", "")
    return "<h1>Hello " + name + "</h1>"  # reflected XSS


@app.route("/run")
def run():
    cmd = request.args.get("cmd")
    return os.system(cmd)  # command injection


@app.route("/file")
def read_file():
    path = request.args.get("path")
    with open("/data/" + path) as fh:  # path traversal
        return fh.read()


@app.route("/fetch")
def fetch():
    url = request.args.get("url")
    return requests.get(url, verify=False).text  # SSRF + TLS off


@app.route("/token")
def token():
    data = request.args.get("data")
    return str(pickle.loads(data.encode()))  # unsafe deserialization


def hash_pw(pw):
    return hashlib.md5(pw.encode()).hexdigest()  # weak crypto


def ping(host):
    subprocess.run("ping -c 1 " + host, shell=True)  # shell=True
