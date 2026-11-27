from __future__ import annotations

import hashlib
import shutil
import stat
import uuid
import zipfile
import zlib
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import BinaryIO

from . import settings

MB = 1024 * 1024
CHUNK = 64 * 1024


class Rejected(Exception):
    def __init__(self, code: str, message: str, status: int = 422):
        super().__init__(message)
        self.code = code
        self.message = message
        self.status = status


@dataclass
class Limits:
    max_upload_bytes: int
    max_files: int
    max_unpacked_bytes: int
    max_file_bytes: int
    max_ratio: int

    @classmethod
    def from_config(cls, config: dict) -> "Limits":
        lim = {k: min(int(config["limits"][k]), settings.CEILINGS[k]) for k in settings.CEILINGS}
        return cls(lim["max_upload_mb"] * MB, lim["max_files"], lim["max_unpacked_mb"] * MB,
                   lim["max_file_mb"] * MB, lim["max_ratio"])


@dataclass
class SavedUpload:
    path: Path
    sha256: str | None
    size: int


def save(source: BinaryIO, tmp_dir: Path, limits: Limits) -> SavedUpload:
    path = tmp_dir / f"upload-{uuid.uuid4().hex}.zip"
    digest = hashlib.sha256()
    size = 0
    with open(path, "xb") as out:
        while chunk := source.read(CHUNK):
            size += len(chunk)
            if size > limits.max_upload_bytes:
                out.close()
                path.unlink(missing_ok=True)
                raise Rejected("FL-UPL-001",
                               f"The file is larger than the {limits.max_upload_bytes // MB} MB limit, "
                               "so it was not analysed.", status=413)
            digest.update(chunk)
            out.write(chunk)
    return SavedUpload(path, digest.hexdigest(), size)


def safe_relative_path(name: str) -> str:
    unsafe = Rejected("FL-UPL-003", "The archive was rejected because its structure is unsafe. "
                                    "A file path points outside the snapshot.")
    if not name or "\x00" in name or "\\" in name or len(name) > settings.MAX_PATH:
        raise unsafe
    if name.startswith("/") or (len(name) > 1 and name[1] == ":"):
        raise unsafe
    parts = [part for part in PurePosixPath(name).parts if part not in ("", ".")]
    if not parts or any(part == ".." for part in parts) or any(len(part) > 255 for part in parts):
        raise unsafe
    return "/".join(parts)


MAX_SKIPPED_LISTED = 500


@dataclass
class Checked:
    files: list[tuple[zipfile.ZipInfo, str]]
    skipped: list[dict]


def _strip_common_folder(paths: list[str]) -> str:
    first = {path.split("/", 1)[0] for path in paths}
    if len(first) == 1 and all("/" in path for path in paths):
        return first.pop() + "/"
    return ""


def inspect(zip_path: Path, limits: Limits, archive_size: int) -> Checked:
    try:
        archive = zipfile.ZipFile(zip_path)
    except (zipfile.BadZipFile, OSError, ValueError, NotImplementedError):
        raise Rejected("FL-UPL-002", "The file is not a readable .zip archive.")
    with archive:
        entries = archive.infolist()
        if len(entries) > limits.max_files:
            raise Rejected("FL-UPL-004", f"The archive has {len(entries)} entries. The limit is {limits.max_files}.")

        files: list[tuple[zipfile.ZipInfo, str]] = []
        skipped: list[dict] = []
        seen: set[str] = set()
        declared = 0
        for entry in entries:
            if entry.flag_bits & 0x1:
                raise Rejected("FL-UPL-006", "The archive is password-protected. Upload an unencrypted .zip.")
            # any path that could leave the snapshot folder rejects the whole zip
            path = safe_relative_path(entry.filename)
            kind = stat.S_IFMT(entry.external_attr >> 16)
            if entry.is_dir() or kind == stat.S_IFDIR:
                continue
            # links and device files are listed but never written to disk
            if kind == stat.S_IFLNK:
                skipped.append({"path": path, "reason": "symbolic link, not unpacked or followed"})
                continue
            if kind and kind != stat.S_IFREG:
                skipped.append({"path": path, "reason": "device or other special file, not unpacked"})
                continue
            if path.split("/", 1)[0] == "__MACOSX" or path.rsplit("/", 1)[-1] == ".DS_Store":
                skipped.append({"path": path, "reason": "macOS metadata added when zipping, not part of the firmware"})
                continue
            key = path.lower()  # mac and windows ignore upper or lower case in names
            if key in seen:
                raise Rejected("FL-UPL-003", "The archive was rejected because its structure is unsafe. "
                                             "Two entries have the same path.")
            seen.add(key)
            if entry.file_size > limits.max_file_bytes:
                raise Rejected("FL-UPL-005", f"A file in the archive is larger than the "
                                             f"{limits.max_file_bytes // MB} MB per-file limit.")
            declared += entry.file_size
            files.append((entry, path))

        if not files:
            raise Rejected("FL-UPL-002", "The archive contains no files to analyse.")
        parents = {"/".join(path.lower().split("/")[:i]) for _, path in files for i in range(1, path.count("/") + 1)}
        if parents & seen:
            raise Rejected("FL-UPL-003", "The archive was rejected because its structure is unsafe. "
                                         "A file and a folder have the same path.")
        if declared > limits.max_unpacked_bytes:
            raise Rejected("FL-UPL-005", f"The archive would unpack to more than "
                                         f"{limits.max_unpacked_bytes // MB} MB, so it was not unpacked.")
        if declared > MB and declared / max(archive_size, 1) > limits.max_ratio:
            raise Rejected("FL-UPL-005", "The archive is compressed far more than real firmware "
                                         "(a possible zip bomb), so it was not unpacked.")

        # zipping a folder puts everything under its name so drop that part
        prefix = _strip_common_folder([path for _, path in files])
        if prefix:
            files = [(entry, path[len(prefix):]) for entry, path in files]
            for item in skipped:
                item["path"] = item["path"].removeprefix(prefix)
        if len(skipped) > MAX_SKIPPED_LISTED:
            extra = len(skipped) - MAX_SKIPPED_LISTED
            skipped = skipped[:MAX_SKIPPED_LISTED] + [{"path": "...", "reason": f"and {extra} more entries skipped"}]
        return Checked(files, skipped)


def extract(zip_path: Path, files: list[tuple[zipfile.ZipInfo, str]], dest: Path, limits: Limits) -> None:
    dest.mkdir()
    root = dest.resolve()
    total = 0
    try:
        with zipfile.ZipFile(zip_path) as archive:
            for entry, rel in files:
                target = root.joinpath(*rel.split("/"))
                target.parent.mkdir(parents=True, exist_ok=True)
                if not target.parent.resolve().is_relative_to(root):
                    raise Rejected("FL-UPL-003", "The archive was rejected because its structure is unsafe. "
                                                 "A file path points outside the snapshot.")
                # count the real bytes because zip headers can lie
                written = 0
                with archive.open(entry) as src, open(target, "xb") as out:
                    while chunk := src.read(CHUNK):
                        written += len(chunk)
                        total += len(chunk)
                        if written > limits.max_file_bytes or total > limits.max_unpacked_bytes:
                            raise Rejected("FL-UPL-005", "The archive unpacks to more data than its headers say "
                                                         "(a possible zip bomb), so unpacking was stopped.")
                        out.write(chunk)
    except Rejected:
        raise
    except (zipfile.BadZipFile, zlib.error, EOFError, OSError, NotImplementedError, RuntimeError):
        raise Rejected("FL-UPL-002", "The archive is damaged or uses an unsupported format.")


def remove(path: Path | None) -> None:
    if path is None:
        return
    if path.is_dir():
        shutil.rmtree(path, ignore_errors=True)
    else:
        path.unlink(missing_ok=True)
