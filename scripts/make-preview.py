"""Build a desktop preview of the webOS app with a dev IPC token.

The production bundle never contains a token: the app reads it from the TV
through Homebrew Channel. For local visual checks this script makes a copy of
the UI with window.LGVPN_TOKEN pre-set and points nothing else.
"""
import os
import shutil
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SRC = os.path.join(ROOT, "app")
OUT = os.path.join(ROOT, "build", "preview")
TOKEN = "0123456789abcdef0123456789abcdef0123456789abcdef"

def main():
    if os.path.isdir(OUT):
        shutil.rmtree(OUT)
    shutil.copytree(SRC, OUT)
    index = os.path.join(OUT, "index.html")
    with open(index, encoding="utf-8") as f:
        html = f.read()
    inject = '<script>window.LGVPN_TOKEN="%s";</script>\n<script src="js/bridge.js"></script>' % TOKEN
    html = html.replace('<script src="js/bridge.js"></script>', inject, 1)
    with open(index, "w", encoding="utf-8", newline="\n") as f:
        f.write(html)
    print("preview:", OUT)

if __name__ == "__main__":
    main()
