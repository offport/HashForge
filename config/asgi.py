import os

from django.core.asgi import get_asgi_application

# Plain ASGI for now. When live cracking lands (build-order step 6) this grows a Channels
# ProtocolTypeRouter so the crack-progress WebSocket sits alongside the HTTP app.
os.environ.setdefault("DJANGO_SETTINGS_MODULE", "config.settings")
application = get_asgi_application()
