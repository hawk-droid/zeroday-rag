"""Installs theme plugins uploaded by site administrators as .zip archives."""
import json
import os
import shutil
import tempfile
import zipfile

PLUGIN_ROOT = "/opt/site/plugins"
MAX_ARCHIVE = 20 * 1024 * 1024
ALLOWED_EXT = {".css", ".js", ".json", ".png", ".svg", ".woff2", ".html"}


class PluginError(Exception):
    pass


def read_manifest(archive: zipfile.ZipFile) -> dict:
    try:
        raw = archive.read("plugin.json")
    except KeyError as exc:
        raise PluginError("plugin.json missing") from exc
    manifest = json.loads(raw.decode("utf-8"))
    name = manifest.get("name", "")
    if not name.isidentifier():
        raise PluginError("invalid plugin name")
    return manifest


def check_members(archive: zipfile.ZipFile) -> None:
    total = 0
    for info in archive.infolist():
        total += info.file_size
        if total > 5 * MAX_ARCHIVE:
            raise PluginError("archive too large when extracted")
        ext = os.path.splitext(info.filename)[1].lower()
        if not info.is_dir() and ext not in ALLOWED_EXT:
            raise PluginError(f"file type not allowed: {info.filename}")


def extract(archive: zipfile.ZipFile, target: str) -> None:
    for info in archive.infolist():
        dest = os.path.join(target, info.filename)
        if info.is_dir():
            os.makedirs(dest, exist_ok=True)
            continue
        os.makedirs(os.path.dirname(dest), exist_ok=True)
        with archive.open(info) as src, open(dest, "wb") as out:
            shutil.copyfileobj(src, out)


def install_plugin(upload_path: str) -> str:
    if os.path.getsize(upload_path) > MAX_ARCHIVE:
        raise PluginError("archive too large")
    with zipfile.ZipFile(upload_path) as archive:
        manifest = read_manifest(archive)
        check_members(archive)
        target = os.path.join(PLUGIN_ROOT, manifest["name"])
        staging = tempfile.mkdtemp(prefix="plugin-")
        try:
            extract(archive, staging)
            if os.path.exists(target):
                shutil.rmtree(target)
            shutil.move(staging, target)
        except Exception:
            shutil.rmtree(staging, ignore_errors=True)
            raise
    return manifest["name"]
