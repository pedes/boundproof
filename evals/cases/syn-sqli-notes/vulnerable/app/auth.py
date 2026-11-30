from functools import wraps

from flask import abort, g, session

from .users import load_user


def require_user(view):
    @wraps(view)
    def wrapper(*args, **kwargs):
        user = load_user(session.get("user_id"))
        if user is None:
            abort(401)
        g.user = user
        return view(*args, **kwargs)
    return wrapper
