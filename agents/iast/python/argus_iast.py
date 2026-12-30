"""Argus IAST middleware for WSGI applications (Flask, Django, wsgiref).

For local and staging test environments only. It reports which sinks a request
reached: the location, the call stack and parameter *names*. Parameter values,
SQL text, command lines and file paths are never sent.

    app.wsgi_app = ArgusIAST(app.wsgi_app)   # Flask
    application = ArgusIAST(application)     # any WSGI application

Configured by ARGUS_URL, ARGUS_SCAN_ID and optionally ARGUS_SERVICE,
ARGUS_APP_ROOT (defaults to the working directory) and ARGUS_COOKIE (the
session cookie, when Argus has sign-in enabled).
"""

import io
import json
import os
import queue
import re
import sys
import threading
import time
import urllib.parse
import urllib.request

MAX_BODY = 64 * 1024
_request = threading.local()

# interpreter audit events that mean a sink was reached
_AUDITED = {
    "subprocess.Popen": "command",
    "os.system": "command",
    "open": "file",
    "urllib.Request": "http",
    "pickle.find_class": "deserialize",
}


def _observe(kind):
    """Records the application frame through which a sink was reached."""
    state = getattr(_request, "state", None)
    if state is None or state["busy"]:
        return
    state["busy"] = True
    try:
        root = state["root"]
        stack = []
        frame = sys._getframe(1)
        while frame is not None:
            path = frame.f_code.co_filename
            if path.startswith(root) and path != __file__ and "site-packages" not in path:
                name = path[len(root):].replace(os.sep, "/")
                stack.append((name, frame.f_lineno, frame.f_code.co_name))
            frame = frame.f_back
        if stack:
            state["sinks"].setdefault((kind,) + stack[0][:2], stack[:20])
    finally:
        state["busy"] = False


def _audit(event, args):
    kind = _AUDITED.get(event)
    # imports open files too
    if kind and not (event == "open" and str(args[0]).endswith((".py", ".pyc"))):
        _observe(kind)


def _profile(frame, event, arg):
    # database drivers written in C raise no audit event for a query
    if event == "c_call" and arg.__name__ in ("execute", "executemany", "executescript"):
        _observe("sql")


def _param_names(environ):
    query = environ.get("QUERY_STRING", "")
    names = [k for k, _ in urllib.parse.parse_qsl(query, keep_blank_values=True)]
    kind = environ.get("CONTENT_TYPE", "").split(";")[0].strip().lower()
    try:
        length = int(environ.get("CONTENT_LENGTH") or 0)
    except ValueError:
        length = 0
    if 0 < length <= MAX_BODY and kind in ("application/json", "application/x-www-form-urlencoded"):
        body = environ["wsgi.input"].read(length)
        environ["wsgi.input"] = io.BytesIO(body)
        try:
            if kind == "application/json":
                data = json.loads(body)
                names += list(data) if isinstance(data, dict) else []
            else:
                pairs = urllib.parse.parse_qsl(body.decode(), keep_blank_values=True)
                names += [k for k, _ in pairs]
        except ValueError:
            pass
    return sorted(set(names))[:50]


def _route(environ):
    rule = getattr(getattr(environ.get("werkzeug.request"), "url_rule", None), "rule", None)
    if rule:
        return rule
    # identifiers and tokens in the path are values: leave them out
    path = environ.get("PATH_INFO", "/")
    return "/".join(
        "{id}" if re.fullmatch(r"\d+|[0-9a-fA-F-]{16,}|[\w.~-]{24,}", part) else part
        for part in path.split("/")
    )


class ArgusIAST:
    _hooked = False

    def __init__(self, app, argus_url=None, scan_id=None, service_name=None, app_root=None):
        self.app = app
        url = argus_url or os.environ.get("ARGUS_URL", "http://127.0.0.1:7878")
        scan = scan_id or os.environ["ARGUS_SCAN_ID"]
        self.endpoint = "%s/api/scans/%s/iast/events" % (url.rstrip("/"), scan)
        self.service = service_name or os.environ.get("ARGUS_SERVICE", "python-app")
        root = app_root or os.environ.get("ARGUS_APP_ROOT") or os.getcwd()
        self.root = os.path.join(os.path.abspath(root), "")
        self.queue = queue.Queue(maxsize=1000)
        threading.Thread(target=self._send, daemon=True).start()
        if not ArgusIAST._hooked:
            sys.addaudithook(_audit)
            ArgusIAST._hooked = True

    def __call__(self, environ, start_response):
        names = _param_names(environ)
        state = {"root": self.root, "sinks": {}, "busy": False}
        previous = sys.getprofile()
        _request.state = state
        sys.setprofile(_profile)
        try:
            # sinks reached while a streamed response is consumed are not seen
            return self.app(environ, start_response)
        finally:
            sys.setprofile(previous)
            _request.state = None
            self._report(environ, names, state["sinks"])

    def _report(self, environ, names, sinks):
        events = [
            {
                "route": _route(environ),
                "method": environ.get("REQUEST_METHOD", "GET"),
                "sink_kind": kind,
                "file": file,
                "line": line,
                "stack_trace": ["%s:%d in %s" % frame for frame in stack],
                "param_names": names,
                "observed_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                "service_name": self.service,
            }
            for (kind, file, line), stack in sinks.items()
        ]
        if events:
            try:
                self.queue.put_nowait(events[:100])
            except queue.Full:
                pass

    def _send(self):
        headers = {"Content-Type": "application/json", "X-Argus": "1"}
        if os.environ.get("ARGUS_COOKIE"):
            headers["Cookie"] = os.environ["ARGUS_COOKIE"]
        # never through a proxy: telemetry stays on the local network
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        while True:
            body = json.dumps({"events": self.queue.get()}).encode()
            try:
                opener.open(urllib.request.Request(self.endpoint, body, headers), timeout=5).close()
            except OSError as error:
                print("argus-iast: cannot report: %s" % error, file=sys.stderr)
