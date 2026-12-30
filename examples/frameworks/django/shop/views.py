from django.utils.safestring import mark_safe

from shop import services


def search(request):
    services.find_user(request.GET.get("name"))
    return mark_safe("<b>" + request.GET.get("name") + "</b>")


def load(request):
    services.restore(request.POST["blob"])
