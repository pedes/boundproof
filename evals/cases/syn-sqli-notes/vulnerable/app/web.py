import os

from flask import Flask, g, jsonify, request

from .auth import require_user
from .store import NoteStore

app = Flask(__name__)
app.secret_key = os.environ["NOTES_SECRET_KEY"]
store = NoteStore("notes.db")


@app.get("/notes/search")
@require_user
def search_notes():
    term = request.args.get("q", "")
    return jsonify(store.search(g.user.id, term))


@app.post("/notes")
@require_user
def add_note():
    data = request.get_json(force=True)
    store.add(g.user.id, data["title"], data.get("body", ""))
    return "", 201
