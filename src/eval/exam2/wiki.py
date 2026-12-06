"""Team wiki: pages are stored in SQLite and rendered with a site-wide layout."""
import re
import sqlite3
from datetime import datetime, timezone

import markdown
from flask import Flask, abort, g, redirect, render_template_string, request, session, url_for
from markupsafe import Markup, escape

app = Flask(__name__)
app.config.from_envvar("WIKI_SETTINGS")
SLUG = re.compile(r"^[a-z0-9-]{1,64}$")

LAYOUT = """<!doctype html>
<html><head><title>{{ site_name }}</title></head>
<body>
<nav><a href="/">Home</a> | <a href="/new">New page</a></nav>
<main>{{ body }}</main>
<footer>Last edited {{ edited }} by {{ author }}</footer>
</body></html>"""


def db():
    if "db" not in g:
        g.db = sqlite3.connect(app.config["DATABASE"])
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(_exc):
    conn = g.pop("db", None)
    if conn is not None:
        conn.close()


def current_user():
    return session.get("user")


@app.route("/")
def index():
    pages = db().execute("SELECT slug, title FROM pages ORDER BY title").fetchall()
    items = "".join(f'<li><a href="/p/{p["slug"]}">{escape(p["title"])}</a></li>' for p in pages)
    return render_template_string(LAYOUT, site_name=app.config["SITE_NAME"], body=Markup(f"<ul>{items}</ul>"),
                                  edited="-", author="-")


@app.route("/p/<slug>")
def show(slug):
    if not SLUG.match(slug):
        abort(404)
    page = db().execute("SELECT title, body, edited, author FROM pages WHERE slug = ?", (slug,)).fetchone()
    if page is None:
        abort(404)
    html = markdown.markdown(page["body"], extensions=["tables"], output_format="html")
    header = "<h1>" + page["title"] + "</h1>"
    template = LAYOUT.replace("{{ body }}", header + "{{ body }}")
    return render_template_string(template, site_name=app.config["SITE_NAME"], body=Markup(html),
                                  edited=page["edited"], author=page["author"])


@app.route("/new", methods=["GET", "POST"])
def new_page():
    user = current_user()
    if user is None:
        return redirect(url_for("login"))
    if request.method == "GET":
        form = ('<form method="post"><input name="slug"><input name="title">'
                '<textarea name="body"></textarea><button>Save</button></form>')
        return render_template_string(LAYOUT, site_name=app.config["SITE_NAME"], body=Markup(form),
                                      edited="-", author="-")
    slug = request.form.get("slug", "")
    title = request.form.get("title", "").strip()[:120]
    body = request.form.get("body", "")
    if not SLUG.match(slug) or not title:
        abort(400)
    db().execute(
        "INSERT INTO pages (slug, title, body, edited, author) VALUES (?, ?, ?, ?, ?)",
        (slug, title, body, datetime.now(timezone.utc).isoformat(timespec="minutes"), user),
    )
    db().commit()
    return redirect(url_for("show", slug=slug))


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        name = request.form.get("name", "")
        if re.fullmatch(r"[a-zA-Z0-9_.]{2,32}", name):
            session["user"] = name
            return redirect(url_for("index"))
    form = '<form method="post"><input name="name"><button>Sign in</button></form>'
    return render_template_string(LAYOUT, site_name=app.config["SITE_NAME"], body=Markup(form),
                                  edited="-", author="-")
