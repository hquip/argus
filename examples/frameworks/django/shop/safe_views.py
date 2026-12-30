import shlex
import subprocess

import bleach
from django.utils.safestring import mark_safe

from shop.models import User


def search(request):
    name = request.GET.get("name")
    User.objects.filter(name=name)
    return mark_safe(bleach.clean(name))


def lookup(request):
    subprocess.run("nslookup " + shlex.quote(request.GET["host"]), shell=True)
