import os
import sys

from django.apps import AppConfig


class ForgeConfig(AppConfig):
    default_auto_field = "django.db.models.BigAutoField"
    name = "forge"

    def ready(self):
        # Warm the compute-device cache when actually serving, so the first profile request doesn't
        # eat the ~30s `hashcat -I` GPU init. Skipped for migrate/test/etc. (would add 30s to every
        # management command and shell out to hashcat during tests), and only in runserver's worker
        # process (RUN_MAIN=true), not the autoreload parent.
        argv = sys.argv
        is_runserver = len(argv) > 1 and argv[1] == "runserver"
        if not is_runserver:
            return
        if "--noreload" in argv or os.environ.get("RUN_MAIN") == "true":
            from . import engine
            engine.warm_devices()
