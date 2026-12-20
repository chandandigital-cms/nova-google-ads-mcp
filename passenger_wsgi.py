"""Passenger entry point (CloudLinux Setup Python App). Runs from the application root, so .env is read from here."""
import os
import sys

ROOT = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, ROOT)
os.chdir(ROOT)

from nova_ads.asgi import wsgi_application  # noqa: E402

application = wsgi_application()
