from sqlalchemy import text


def todos_for(session, owner_id):
    return session.execute(text("SELECT * FROM todos WHERE owner = :owner"), {"owner": owner_id})


def search(cursor, term):
    cursor.execute("SELECT * FROM todos WHERE title LIKE %s", (f"%{term}%",))
    return cursor.fetchall()
