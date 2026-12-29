import pickle
import sqlite3
import subprocess

import requests
import yaml
from flask import Flask, redirect, render_template_string, request

app = Flask(__name__)


@app.route("/report/<name>")
def report(name):
    with open("/var/reports/" + name) as fh:
        return fh.read()


@app.route("/search")
def search():
    term = request.args.get("q")
    db = sqlite3.connect("app.db")
    cursor = db.cursor()
    cursor.execute(f"SELECT * FROM items WHERE title LIKE '%{term}%'")
    cursor.execute("SELECT * FROM items WHERE owner = ?", (request.args.get("owner"),))
    return str(cursor.fetchall())


@app.route("/convert", methods=["POST"])
def convert():
    filename = request.form["filename"]
    subprocess.run("convert " + filename + " out.png", shell=True)
    return "ok"


@app.route("/fetch")
def fetch():
    return requests.get(request.args["url"]).text


@app.route("/load", methods=["POST"])
def load():
    session = pickle.loads(request.data)
    config = yaml.load(request.data, Loader=yaml.SafeLoader)
    return str((session, config))


@app.route("/hello")
def hello():
    return render_template_string("<p>Hi " + request.args.get("name", "") + "</p>")


if __name__ == "__main__":
    app.run(host="0.0.0.0", debug=True)
