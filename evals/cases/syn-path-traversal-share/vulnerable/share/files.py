import os

from flask import Blueprint, abort, request, send_file

from .auth import login_required

UPLOAD_ROOT = os.environ.get("UPLOAD_ROOT", "/srv/share/uploads")
bp = Blueprint("files", __name__)


@bp.get("/download")
@login_required
def download():
    name = request.args.get("name", "")
    path = os.path.join(UPLOAD_ROOT, name)
    if not os.path.isfile(path):
        abort(404)
    return send_file(path, as_attachment=True)
