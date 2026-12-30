from flask import Flask, render_template_string, request

import helpers

app = Flask(__name__)


@app.route("/ping")
def ping():
    helpers.ping(request.args.get("host"))
    helpers.calculate(request.form["expr"])
    helpers.fetch(request.json["url"])
    return render_template_string("<p>" + request.args.get("name") + "</p>")


@app.route("/safe")
def safe():
    helpers.ping_safely(request.args.get("host"))
    helpers.read_safely(request.args.get("file"))
    return "ok"
