import sqlite3

CONN = sqlite3.connect("notes.db")


def find_notes(owner_id, term):
    query = "SELECT id, body FROM notes WHERE owner_id = %d AND body LIKE '%%%s%%'" % (owner_id, term)
    return CONN.execute(query).fetchall()


def delete_note(note_id):
    CONN.execute("DELETE FROM notes WHERE id = ?", (note_id,))
    CONN.commit()
