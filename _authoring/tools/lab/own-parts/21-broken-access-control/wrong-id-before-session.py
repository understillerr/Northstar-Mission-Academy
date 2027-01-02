"""Access rules for the field notes: list, read, change a title."""
import re


def may_read(user, note):
    if user['role'] == 'admin':
        return False
    if note['author'] == user['name']:
        return True
    return note['group'] == user['group'] and (user['role'] == 'lead' or note['shared'])


def find(store, user, note_id):
    """The note this ID means, if this user may read it. Otherwise None."""
    if not isinstance(note_id, str) or not re.fullmatch('[0-9]{1,9}', note_id):
        return None
    for note in store['notes']:
        if note['id'] == int(note_id) and may_read(user, note):
            return note
    return None


def list_notes(store, session):
    user = store['sessions'].get(session)
    if user is None:
        return 401, {'error': 'sign in'}
    return 200, {'notes': sorted(n['id'] for n in store['notes'] if may_read(user, n))}


def read_note(store, session, note_id):
    user = store['sessions'].get(session)
    if user is None:
        return 401, {'error': 'sign in'}
    note = find(store, user, note_id)
    if note is None:
        return 404, {'error': 'not found'}
    return 200, {'id': note['id'], 'title': note['title']}


def change_title(store, session, note_id, title):
    if not isinstance(note_id, str) or not re.fullmatch('[0-9]{1,9}', note_id):
        return 404, {'error': 'not found'}
    user = store['sessions'].get(session)
    if user is None:
        return 401, {'error': 'sign in'}
    note = find(store, user, note_id)
    if note is None:
        return 404, {'error': 'not found'}
    if note['author'] != user['name']:
        return 403, {'error': 'forbidden'}
    note['title'] = title
    return 200, {'id': note['id'], 'title': note['title']}
