import sqlite3


class NoteStore:
    def __init__(self, path):
        self.db = sqlite3.connect(path, check_same_thread=False)

    def search(self, owner_id, term):
        sql = "SELECT id, title FROM notes WHERE owner_id = ? AND title LIKE ?"
        return self.db.execute(sql, (int(owner_id), f"%{term}%")).fetchall()

    def add(self, owner_id, title, body):
        self.db.execute("INSERT INTO notes (owner_id, title, body) VALUES (?, ?, ?)", (owner_id, title, body))
        self.db.commit()
