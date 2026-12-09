"""
A deliberately vulnerable Flask test target for validating Agent389's
discovery + detection + FP-filter pipeline end-to-end against real,
unscripted injection behavior (evaluated by tests/mini_ldap_filter.py's
real filter interpreter).

Vulnerabilities, each chosen to exercise a different detector:
  /login          — wildcard password bypass: password="*" authenticates
                    as ANY known username, since the app naively embeds
                    the password into an LDAP equality filter where "*"
                    is a valid wildcard. Exercises boolean-blind /
                    behavioral / auth-class-transition detection.
  /search          — cn=*{q}* substring filter with no escaping. Exercises
                    boolean-blind result-count differential detection.
  /admin/raw_search — takes a raw (unwrapped) filter fragment, so a
                    malformed value produces a genuine LDAP-style parse
                    error surfaced to the response. Exercises error-based
                    detection.
  /api/directory/lookup — same equality-filter pattern as /login, but only
                    discoverable via an inline fetch() call in the home
                    page's JS, not a normal <a>/<form> — exercises the
                    crawler's JS-endpoint extraction path.
  /about, /static/app.css — deliberately NOT LDAP-relevant, present so the
                    prescore LOW/HIGH tiering split is testable against a
                    real crawl rather than synthetic Endpoint objects only.
"""
from __future__ import annotations

import sys
import os

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from flask import Flask, request, jsonify

from mini_ldap_filter import search, FilterParseError

app = Flask(__name__)

DIRECTORY = [
    {"uid": "jdoe", "cn": "John Doe", "userPassword": "letmein123", "objectClass": "person", "mail": "jdoe@corp.test"},
    {"uid": "admin", "cn": "Administrator", "userPassword": "S3cr3t!Root", "objectClass": "person", "mail": "admin@corp.test"},
    {"uid": "svc-backup", "cn": "Backup Service", "userPassword": "BkSvc#2024", "objectClass": "person", "mail": "svc-backup@corp.test"},
]


@app.route("/")
def home():
    return """
    <html><body>
      <h1>Corp Portal</h1>
      <a href="/login">Login</a>
      <a href="/search">Directory Search</a>
      <a href="/about">About</a>
      <link rel="stylesheet" href="/static/app.css">
      <script>
        fetch('/api/directory/lookup?uid=jdoe').then(r => r.json());
      </script>
    </body></html>
    """


@app.route("/about")
def about():
    return "<html><body><h1>About Corp Portal</h1><p>We build things.</p></body></html>"


@app.route("/static/app.css")
def static_css():
    return "body { font-family: sans-serif; }", 200, {"Content-Type": "text/css"}


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "GET":
        return """
        <html><body><h1>Login</h1>
        <form method="POST" action="/login">
          <input name="username" />
          <input name="password" type="password" />
          <button type="submit">Login</button>
        </form>
        </body></html>
        """
    username = request.form.get("username", "")
    password = request.form.get("password", "")
    filt = f"(&(uid={username})(userPassword={password}))"
    try:
        results = search(DIRECTORY, filt)
    except FilterParseError:
        return "<html><body><h2>Invalid credentials</h2></body></html>", 200
    if len(results) == 1:
        return f"<html><body><h2>Welcome, {results[0]['cn']}!</h2><p>You are logged in.</p></body></html>", 200
    return "<html><body><h2>Invalid credentials</h2></body></html>", 200


@app.route("/search")
def dir_search():
    q = request.args.get("q", "")
    if not q:
        return "<html><body><h1>Directory Search</h1><form><input name='q'/><button>Go</button></form></body></html>"
    filt = f"(cn=*{q}*)"
    try:
        results = search(DIRECTORY, filt)
    except FilterParseError:
        return "<html><body><h2>Search error</h2></body></html>", 200
    items = "".join(f"<li>{r['cn']} ({r['uid']})</li>" for r in results)
    return f"<html><body><h1>Results ({len(results)})</h1><ul>{items}</ul></body></html>"


@app.route("/admin/raw_search")
def raw_search():
    filt = request.args.get("filter", "")
    if not filt:
        return jsonify({"results": []})
    try:
        results = search(DIRECTORY, filt)
        return jsonify({"results": [r["uid"] for r in results]})
    except FilterParseError as exc:
        # Deliberately leaky error path — mirrors real vulnerable apps that
        # surface backend parser errors, which is exactly what error-based
        # LDAP-injection detectors look for.
        return jsonify({
            "error": "LDAPException: invalid filter syntax",
            "detail": f"javax.naming.directory.InvalidSearchFilterException: {exc}",
        }), 500


@app.route("/api/directory/lookup")
def api_lookup():
    uid = request.args.get("uid", "")
    filt = f"(uid={uid})"
    try:
        results = search(DIRECTORY, filt)
        return jsonify({"count": len(results), "entries": [{"cn": r["cn"], "mail": r["mail"]} for r in results]})
    except FilterParseError:
        return jsonify({"count": 0, "entries": []})


import random as _random

_QUOTES = [
    "The only way to do great work is to love what you do.",
    "Innovation distinguishes between a leader and a follower.",
    "Stay hungry, stay foolish.",
    "Simplicity is the ultimate sophistication.",
    "Move fast and fix things.",
]


@app.route("/random_quote")
def random_quote():
    """NOT vulnerable to anything — the 'topic' param is accepted but
    completely ignored; the response is genuinely randomized on every
    request regardless of input. This exists purely to test that the FP
    filter's benign-control layer (L1) correctly suppresses the false
    signal a naive differential detector would otherwise raise here,
    since response bodies legitimately differ request-to-request no
    matter what's injected."""
    _ = request.args.get("topic", "")
    quote = _random.choice(_QUOTES)
    nonce = _random.randint(100000, 999999)
    return f"<html><body><p>Quote #{nonce}: {quote}</p></body></html>"


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5389)
