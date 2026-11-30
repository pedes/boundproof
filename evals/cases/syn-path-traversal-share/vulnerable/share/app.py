import os

from flask import Flask

from .files import bp

app = Flask(__name__)
app.secret_key = os.environ["SHARE_SECRET_KEY"]
app.register_blueprint(bp)
