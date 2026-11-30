from dataclasses import dataclass


@dataclass
class User:
    id: int
    name: str


_USERS = {1: User(1, "alice"), 2: User(2, "bob")}


def load_user(user_id):
    if user_id is None:
        return None
    return _USERS.get(int(user_id))
