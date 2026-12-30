import pickle

from django.db import connection
from django.db.models.expressions import RawSQL


def find_user(name):
    cursor = connection.cursor()
    cursor.execute("SELECT * FROM users WHERE name = '%s'" % name)
    return RawSQL("SELECT id FROM users WHERE name = '" + name + "'", [])


def restore(blob):
    return pickle.loads(blob)
