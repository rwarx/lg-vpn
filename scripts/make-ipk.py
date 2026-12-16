"""Build a webOS IPK from app/ without ares-cli.

Produces the same layout ares-package creates:
  ar archive with debian-binary, control.tar.gz, data.tar.gz
data.tar.gz contains usr/palm/applications/<id>/...
"""
import io
import json
import os
import shutil
import sys
import tarfile
import time


def add_bytes(ar, name, data):
    header = "{:<16}{:<12}{:<6}{:<6}{:<8}{:<10}`\n".format(
        name, int(time.time()), 0, 0, "100644", len(data)
    )
    ar.write(header.encode("ascii"))
    ar.write(data)
    if len(data) % 2:
        ar.write(b"\n")


def tar_dir(src, arc_prefix):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz", format=tarfile.GNU_FORMAT) as tf:
        for base, dirs, files in os.walk(src):
            dirs.sort()
            for name in sorted(files):
                path = os.path.join(base, name)
                rel = os.path.relpath(path, src).replace("\\", "/")
                info = tarfile.TarInfo(arc_prefix + "/" + rel)
                info.size = os.path.getsize(path)
                info.mode = 0o644
                info.mtime = int(time.time())
                info.uid = info.gid = 0
                info.uname = info.gname = "root"
                with open(path, "rb") as f:
                    tf.addfile(info, f)
    return buf.getvalue()


def tar_control(fields):
    buf = io.BytesIO()
    body = "".join("%s: %s\n" % (k, v) for k, v in fields).encode()
    with tarfile.open(fileobj=buf, mode="w:gz", format=tarfile.GNU_FORMAT) as tf:
        info = tarfile.TarInfo("control")
        info.size = len(body)
        info.mode = 0o644
        info.mtime = int(time.time())
        tf.addfile(info, io.BytesIO(body))
    return buf.getvalue()


def main():
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    app = os.path.join(root, "app")
    outdir = os.path.join(root, "build", "ipk")
    os.makedirs(outdir, exist_ok=True)

    meta = json.load(open(os.path.join(app, "appinfo.json"), encoding="utf-8"))
    appid = meta["id"]
    version = meta["version"]

    total = 0
    for base, _dirs, files in os.walk(app):
        for f in files:
            total += os.path.getsize(os.path.join(base, f))

    control = [
        ("Package", appid),
        ("Version", version),
        ("Section", "misc"),
        ("Priority", "optional"),
        ("Architecture", "all"),
        ("Installed-Size", total),
        ("Maintainer", "N/A <nobody@example.com>"),
        ("Description", "This is a webOS application."),
        ("webOS-Package-Format-Version", "2"),
        ("webOS-Packager-Version", "x.y.x"),
    ]

    data = tar_dir(app, "usr/palm/applications/" + appid)
    ctrl = tar_control(control)

    target = os.path.join(outdir, "%s_%s_all.ipk" % (appid, version))
    with open(target, "wb") as f:
        f.write(b"!<arch>\n")
        add_bytes(f, "debian-binary", b"2.0\n")
        add_bytes(f, "control.tar.gz", ctrl)
        add_bytes(f, "data.tar.gz", data)

    print("ipk:", target, os.path.getsize(target), "bytes, app", total, "bytes")
    return target


if __name__ == "__main__":
    main()
