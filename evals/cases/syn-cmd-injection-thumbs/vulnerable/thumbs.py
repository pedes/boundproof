import os
import subprocess
import uuid

from flask import Flask, abort, request

app = Flask(__name__)
STORE = os.environ.get("THUMB_STORE", "/var/lib/thumbs")


@app.post("/thumbnails")
def create_thumbnail():
    upload = request.files.get("image")
    if upload is None or not upload.filename:
        abort(400)
    source = os.path.join(STORE, "incoming", upload.filename)
    upload.save(source)
    target = os.path.join(STORE, "out", f"{uuid.uuid4().hex}.png")
    subprocess.run(f"convert '{source}' -resize 256x256 '{target}'", shell=True, check=True, timeout=30)
    return {"thumbnail": os.path.basename(target)}, 201
