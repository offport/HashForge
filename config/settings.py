"""HashForge settings — a standalone, loopback-only local tool.

Deliberately single-file and minimal. HashForge processes sensitive recovered credential material,
so it is bound to localhost and never meant to be exposed to a network (see README §Security).
"""
import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = BASE_DIR / "data"
DATA_DIR.mkdir(exist_ok=True)

# Directories scanned for wordlists (§4.3). Drop rockyou.txt etc. into data/wordlists/, or point
# HASHFORGE_WORDLIST_DIRS at your existing collection (os.pathsep-separated).
WORDLIST_DIRS = [
    Path(p) for p in os.environ.get("HASHFORGE_WORDLIST_DIRS", str(DATA_DIR / "wordlists")).split(os.pathsep) if p
]

# INSECURE dev default, same posture as a fresh Django project. Set HASHFORGE_SECRET_KEY for
# anything that outlives a throwaway local run.
SECRET_KEY = os.environ.get("HASHFORGE_SECRET_KEY", "dev-insecure-change-me-hashforge")
DEBUG = os.environ.get("HASHFORGE_DEBUG", "1") == "1"

# Loopback only. Add a Tailscale/LAN name here explicitly if you ever (deliberately) widen it.
ALLOWED_HOSTS = ["127.0.0.1", "localhost"]

# First-login bootstrap: while zero users exist, the login page shows these as a hint and accepts
# them once to create the first account. Override for anything real; change/delete it immediately
# after first login regardless (see README §User management).
BOOTSTRAP_USERNAME = os.environ.get("HASHFORGE_BOOTSTRAP_USERNAME", "admin")
BOOTSTRAP_PASSWORD = os.environ.get("HASHFORGE_BOOTSTRAP_PASSWORD", "hashforge")

INSTALLED_APPS = [
    "django.contrib.auth",
    "django.contrib.contenttypes",
    "django.contrib.sessions",
    "django.contrib.staticfiles",
    "forge",
]

MIDDLEWARE = [
    "django.middleware.security.SecurityMiddleware",
    "django.contrib.sessions.middleware.SessionMiddleware",
    "django.middleware.common.CommonMiddleware",
    "django.middleware.csrf.CsrfViewMiddleware",
    "django.contrib.auth.middleware.AuthenticationMiddleware",
    # Everything requires login by default; public views opt out with @login_not_required.
    "django.contrib.auth.middleware.LoginRequiredMiddleware",
    "django.middleware.clickjacking.XFrameOptionsMiddleware",
]

ROOT_URLCONF = "config.urls"

TEMPLATES = [
    {
        "BACKEND": "django.template.backends.django.DjangoTemplates",
        "DIRS": [],
        "APP_DIRS": True,
        "OPTIONS": {"context_processors": [
            "django.template.context_processors.request",
            "django.template.context_processors.csrf",
            "django.contrib.auth.context_processors.auth",
        ]},
    },
]

AUTH_PASSWORD_VALIDATORS = [
    {"NAME": "django.contrib.auth.password_validation.MinimumLengthValidator", "OPTIONS": {"min_length": 8}},
]

LOGIN_URL = "login"
LOGIN_REDIRECT_URL = "index"
LOGOUT_REDIRECT_URL = "login"

# Distinct cookie names -- this machine also runs red/blue-utility-belt and PatchProof, each its
# own Django app on 127.0.0.1. Cookies are scoped by (domain, path), not port, so Django's default
# "sessionid"/"csrftoken" names would have every app on this host sharing one cookie slot --
# whichever app you signed into most recently would silently log the others out.
SESSION_COOKIE_NAME = "hashforge_sessionid"
CSRF_COOKIE_NAME = "hashforge_csrftoken"
SESSION_COOKIE_HTTPONLY = True
SESSION_COOKIE_SAMESITE = "Lax"
SESSION_EXPIRE_AT_BROWSER_CLOSE = False

WSGI_APPLICATION = "config.wsgi.application"

DATABASES = {
    "default": {"ENGINE": "django.db.backends.sqlite3", "NAME": DATA_DIR / "hashforge.db"},
}

STATIC_URL = "static/"

CSRF_COOKIE_HTTPONLY = False  # the SPA reads the token from the cookie-backed <body data-csrf>
X_FRAME_OPTIONS = "DENY"
SECURE_CONTENT_TYPE_NOSNIFF = True

DEFAULT_AUTO_FIELD = "django.db.models.BigAutoField"
