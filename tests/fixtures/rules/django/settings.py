# Semgrep rule test targets for the Django settings rules in rules/python-security.yml.
# The rules only apply to files named `settings.py` (or inside a `settings/` package).
import os

# ruleid: aegis.python.django.hardcoded-secret-key
SECRET_KEY = "django-insecure-0123456789abcdefghijklmnopqrstuvwxyz"

# ok: aegis.python.django.hardcoded-secret-key
SECRET_KEY = os.environ["DJANGO_SECRET_KEY"]

# ok: aegis.python.django.hardcoded-secret-key
SECRET_KEY = os.environ.get("DJANGO_SECRET_KEY", "")

# A non-empty literal fallback is the key whenever the variable is unset.
# ruleid: aegis.python.django.hardcoded-secret-key
SECRET_KEY = os.environ.get("DJANGO_SECRET_KEY", "django-insecure-fallback-value")

# ruleid: aegis.python.django.hardcoded-secret-key
SECRET_KEY = os.getenv("DJANGO_SECRET_KEY", "django-insecure-fallback-value")

# ok: aegis.python.django.hardcoded-secret-key
SECRET_KEY = os.getenv("DJANGO_SECRET_KEY")

# ruleid: aegis.python.django.hardcoded-secret-key
SECRET_KEY = os.getenv("DJANGO_SECRET_KEY", default="django-insecure-fallback-value")

# ruleid: aegis.python.django.hardcoded-secret-key
SECRET_KEY = os.environ.get("DJANGO_SECRET_KEY", default="django-insecure-fallback-value")

# ok: aegis.python.django.hardcoded-secret-key
SECRET_KEY = os.getenv("DJANGO_SECRET_KEY", default="")

# ruleid: aegis.python.django.debug-enabled
DEBUG = True

# ok: aegis.python.django.debug-enabled
DEBUG = False

# ok: aegis.python.django.debug-enabled
DEBUG = os.environ.get("DJANGO_DEBUG") == "1"
