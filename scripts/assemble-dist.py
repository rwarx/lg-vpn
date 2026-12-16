"""Assemble the dist/ directory: IPK, service binaries, scripts, checksums.

Steps:
  1. Build the webOS IPK from app/ with ares-package (or an explicit path via
     ARES_PACKAGE). Falls back to scripts/make-ipk.py if ares is unavailable.
  2. Copy the ARMv7 binaries built by scripts/build-binaries.ps1 from
     build/artifacts into dist/ next to install.sh.
  3. Copy installer scripts.
  4. Write SHA256SUMS (paths relative to dist/, so `sha256sum -c` works there
     and the updater, which matches by basename, accepts the release assets).
"""

import hashlib
import json
import os
import shutil
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DIST = os.path.join(ROOT, "dist")
ART = os.path.join(ROOT, "build", "artifacts")
IPK_OUT = os.path.join(ROOT, "build", "ipk")

SCRIPTS = [
    ("installer/install.sh", "install.sh"),
    ("installer/uninstall.sh", "uninstall.sh"),
    ("installer/rollback.sh", "rollback.sh"),
    ("installer/init.d-lgvpn", "init.d-lgvpn"),
    ("installer/lgvpnctl", "bin/lgvpnctl"),
    ("installer/lgvpn-supervisor", "bin/lgvpn-supervisor"),
]

BINARIES = [
    ("lgvpnd-armv7", "bin/lgvpnd", 0o755),
    ("sing-box-armv7", "bin/sing-box", 0o755),
    ("lgvpncfg-armv7", "tools/lgvpncfg", 0o755),
]


def app_version():
    with open(os.path.join(ROOT, "app", "appinfo.json"), encoding="utf-8") as f:
        return json.load(f)["version"]


def find_ares():
    env = os.environ.get("ARES_PACKAGE")
    if env and os.path.exists(env):
        return env
    candidates = [
        r"C:\Temp\ares\node_modules\.bin\ares-package.cmd",
        shutil.which("ares-package"),
        shutil.which("ares-package.cmd"),
    ]
    for c in candidates:
        if c and os.path.exists(c):
            return c
    return None


def build_ipk(version):
    os.makedirs(IPK_OUT, exist_ok=True)
    app_dir = os.path.join(ROOT, "app")
    ares = find_ares()
    if ares:
        cmd = [ares, app_dir, "-o", IPK_OUT]
        print("running:", " ".join(cmd))
        res = subprocess.run(cmd, cwd=ROOT, shell=(os.name == "nt"))
        if res.returncode != 0:
            sys.exit("ares-package failed with code %d" % res.returncode)
    else:
        print("ares-package not found; using scripts/make-ipk.py")
        res = subprocess.run([sys.executable, os.path.join(ROOT, "scripts", "make-ipk.py")])
        if res.returncode != 0:
            sys.exit("make-ipk.py failed with code %d" % res.returncode)
    ipk = os.path.join(IPK_OUT, "com.lgvpn.app_%s_all.ipk" % version)
    if not os.path.exists(ipk):
        sys.exit("missing built IPK: " + ipk)
    return ipk


def copy(src, rel, mode=None):
    if not os.path.exists(src):
        sys.exit("missing: " + src)
    dst = os.path.join(DIST, rel.replace("/", os.sep))
    os.makedirs(os.path.dirname(dst), exist_ok=True)
    shutil.copyfile(src, dst)
    if mode is not None:
        try:
            os.chmod(dst, mode)
        except OSError:
            pass
    return dst


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def main():
    version = app_version()
    ipk = build_ipk(version)

    if os.path.isdir(DIST):
        shutil.rmtree(DIST)
    os.makedirs(DIST, exist_ok=True)

    for src, rel in SCRIPTS:
        copy(os.path.join(ROOT, src), rel, 0o755)
    for name, rel, mode in BINARIES:
        copy(os.path.join(ART, name), rel, mode)
    copy(ipk, "LG-VPN.ipk")

    rels = [rel for _src, rel in SCRIPTS] + [rel for _name, rel, _mode in BINARIES] + ["LG-VPN.ipk"]
    lines = []
    total = 0
    for rel in sorted(rels):
        full = os.path.join(DIST, rel.replace("/", os.sep))
        total += os.path.getsize(full)
        lines.append("%s  %s\n" % (sha256(full), rel))
    with open(os.path.join(DIST, "SHA256SUMS"), "w", encoding="ascii", newline="\n") as f:
        f.writelines(lines)

    print("version:", version)
    print("dist assembled: %.1f MiB, %d files (+SHA256SUMS)" % (total / 1048576.0, len(rels)))


if __name__ == "__main__":
    main()
