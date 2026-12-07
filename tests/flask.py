import os

from flask import Flask
from flask import request

app = Flask(__name__)

@app.route("/")
def hello_world():
    return "hello"


@app.route("/allow")
def allow():
    return "forward auth allowed"


@app.route("/forward")
def forward_auth():
    checks = {
        "X-Forwarded-Method": "GET",
        "X-Forwarded-Proto": "http",
        "X-Forwarded-Host": os.environ["EXPECTED_FORWARD_HOST"],
        "X-Openrun-User": "admin",
        "X-Openrun-User-Stripped": "admin",
        "X-Openrun-Rbac-Enabled": "true",
    }
    for header, expected in checks.items():
        got = request.headers.get(header, "")
        if got != expected:
            return f"{header}: got {got}, want {expected}", 403

    if "X-Openrun-Perms" not in request.headers:
        return "missing X-Openrun-Perms", 403
    # The Basic credentials that authenticated the request to OpenRun are
    # OpenRun's own (the admin password here) and must not reach the forward
    # auth service; the X-Openrun-* headers carry the identity instead
    if "Authorization" in request.headers:
        return "unexpected Authorization", 403

    forwarded_uri = request.headers.get("X-Forwarded-Uri", "")
    forwarded_for = request.headers.get("X-Forwarded-For", "")
    real_ip = request.headers.get("X-Real-Ip", "")
    if not forwarded_for:
        return "missing X-Forwarded-For", 403
    if real_ip != forwarded_for:
        return f"X-Real-IP: got {real_ip}, want {forwarded_for}", 403

    # /forwardtarget is the app of test_containers.yaml, /idleauth that of
    # container_idle_auth.yaml
    if forwarded_uri in ("/forwardtarget/allow", "/idleauth/allow"):
        return "", 204
    if forwarded_uri in ("/forwardtarget/disallow", "/idleauth/disallow"):
        return "forward auth denied", 403
    return f"unexpected X-Forwarded-Uri: {forwarded_uri}", 403
