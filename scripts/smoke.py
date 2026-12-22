"""Start the installed `aivault` program and check that it serves its web page over trusted HTTPS."""
import json
import os
import shutil
import ssl
import subprocess
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path

PORT = 7599
URL = f"https://localhost:{PORT}"

program = shutil.which("aivault")
assert program, "aivault is not on PATH"
with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as home:
    server = subprocess.Popen([program, "serve", "--port", str(PORT)], env={**os.environ, "AIVAULT_HOME": home})
    try:
        for attempt in range(60):
            assert server.poll() is None, "the server stopped"
            try:
                context = ssl.create_default_context(cafile=str(Path(home) / "tls/ca.pem"))
                page = urllib.request.urlopen(URL, context=context)
                break
            except (FileNotFoundError, urllib.error.URLError):
                time.sleep(0.5)
        else:
            raise SystemExit("the server did not answer in 30 seconds")
        html = page.read().decode()
        assert "/_nuxt/" in html, "the web page is missing from the package"
        assert "'sha256-" in page.headers["Content-Security-Policy"]
        status = json.load(urllib.request.urlopen(f"{URL}/api/status", context=context))
        assert status == {"initialized": False, "unlocked": False}
        print("ok")
    finally:
        server.terminate()
        server.wait(10)
