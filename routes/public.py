from flask import Blueprint, render_template, redirect, session, abort, g

public_bp = Blueprint("public", __name__)


@public_bp.get("/")
def index():
    return render_template("about.html")


@public_bp.get("/calculator")
def calculator():
    if not g.user:
        return redirect("/login")
    if g.user.role != "patient":
        return redirect("/share" if g.user.role == "doctor" else "/admin")
    return render_template("index.html")


@public_bp.get("/set_language/<language>")
def set_language(language):
    if language not in {"en", "id"}:
        abort(400)
    session["lang"] = language
    return redirect("/")
