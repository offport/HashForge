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

INSTALLED_APPS = [
    "django.contrib.contenttypes",
    "django.contrib.staticfiles",
    "forge",
]

MIDDLEWARE = [
    "django.middleware.security.SecurityMiddleware",
    "django.middleware.common.CommonMiddleware",
    "django.middleware.csrf.CsrfViewMiddleware",
    "django.middleware.clickjacking.XFrameOptionsMiddleware",
]

ROOT_URLCONF = "config.urls"

TEMPLATES = [
    {
        "BACKEND": "django.template.backends.django.DjangoTemplates",
        "DIRS": [],
        "APP_DIRS": True,
        "OPTIONS": {"context_processors": ["django.template.context_processors.csrf"]},
    },
]

WSGI_APPLICATION = "config.wsgi.application"

DATABASES = {
    "default": {"ENGINE": "django.db.backends.sqlite3", "NAME": DATA_DIR / "hashforge.db"},
}

STATIC_URL = "static/"

CSRF_COOKIE_HTTPONLY = False  # the SPA reads the token from the cookie-backed <body data-csrf>
X_FRAME_OPTIONS = "DENY"
SECURE_CONTENT_TYPE_NOSNIFF = True

DEFAULT_AUTO_FIELD = "django.db.models.BigAutoField"
