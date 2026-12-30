"""A tiny loopback application for trying the middleware (standard library only)."""

import os
import sqlite3
import urllib.parse
from wsgiref.simple_server import make_server

from argus_iast import ArgusIAST

db = sqlite3.connect(":memory:", check_same_thread=False)
db.execute("create table users (name text)")


# the query is concatenated into SQL on purpose: it gives Argus a finding to correlate
class Request:
    def __init__(self, environ):
        self.args = dict(urllib.parse.parse_qsl(environ.get("QUERY_STRING", "")))


def app(environ, start_response):
    request = Request(environ)
    name = request.args.get("name", "")
    cursor = db.cursor()
    cursor.execute("select name from users where name = '" + name + "'")
    start_response("200 OK", [("Content-Type", "text/plain")])
    return [str(len(cursor.fetchall())).encode()]


if __name__ == "__main__":
    port = int(os.environ.get("PORT", "8000"))
    make_server("127.0.0.1", port, ArgusIAST(app)).serve_forever()
