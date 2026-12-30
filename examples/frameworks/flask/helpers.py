import os
import shlex
import subprocess

import requests

BASE = "/srv/reports/"


def ping(host):
    os.system("ping -c 1 " + host)


def calculate(expression):
    return eval(expression)


def fetch(url):
    return requests.get(url)


def ping_safely(host):
    subprocess.run("ping -c 1 " + shlex.quote(host), shell=True)


def read_safely(name):
    path = os.path.realpath(os.path.join(BASE, name))
    if not path.startswith(BASE):
        raise ValueError("outside report directory")
    return open(path).read()
