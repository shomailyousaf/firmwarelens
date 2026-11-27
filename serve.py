"""Serve the frontend for local viewing:   python serve.py

Use this instead of "python -m http.server". It does three things for you:
  - always serves the frontend folder, whichever folder you run it from
  - tells the browser not to cache, so a normal refresh always shows your latest files
  - listens on this computer only (127.0.0.1), not on the Wi-Fi network

This is only for looking at the pages in preview mode. Once the backend exists,
it serves the frontend itself and this file is no longer needed.
"""
import sys
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

FRONTEND = Path(__file__).resolve().parent / "frontend"
PORT = int(sys.argv[1]) if len(sys.argv) > 1 else 5500


class NoCacheHandler(SimpleHTTPRequestHandler):
    def end_headers(self):
        self.send_header("Cache-Control", "no-store")
        super().end_headers()


if __name__ == "__main__":
    server = ThreadingHTTPServer(("127.0.0.1", PORT), partial(NoCacheHandler, directory=str(FRONTEND)))
    print(f"FirmwareLens frontend: http://localhost:{PORT}   (Ctrl+C to stop)")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopped.")
