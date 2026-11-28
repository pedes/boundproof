from app import db
from app.auth import current_user, require_login
from app.net import http_get


@require_login
def search_notes(request):
    term = request.args.get("q", "")
    return db.find_notes(current_user(request).id, term)


@require_login
def delete_note(request, note_id):
    db.delete_note(note_id)
    return {"deleted": note_id}


@require_login
def fetch_preview(request):
    url = request.args.get("url", "")
    return http_get(url, timeout=5)


def render_title(request, template):
    return template.render(title=request.args.get("title", ""))
