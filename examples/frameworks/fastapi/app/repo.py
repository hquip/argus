import subprocess

from app.db import cursor


def session():
    return cursor


def search(term):
    cursor.execute(f"SELECT * FROM items WHERE name LIKE '%{term}%'")


def run(name):
    subprocess.check_output(f"ls {name}", shell=True)


def search_safely(term):
    cursor.execute("SELECT * FROM items WHERE name LIKE %s", (term,))


def page(limit):
    cursor.execute(f"SELECT * FROM items LIMIT {limit}")
