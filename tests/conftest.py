from __future__ import annotations

import io
import json
import stat
import zipfile
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

from backend import settings
from backend.main import create_app


class Client:
    def __init__(self, http: TestClient, app):
        self.http = http
        self.app = app
        self.csrf = None

    def login(self, username: str, password: str | None = None):
        password = password if password is not None else self.app.state.initial_passwords[username]
        response = self.http.post("/api/auth/login", json={"username": username, "password": password})
        if response.status_code == 200:
            self.csrf = response.json()["csrf_token"]
        return response

    def _headers(self, csrf):
        token = self.csrf if csrf is True else csrf
        return {"X-CSRF-Token": token} if token else {}

    def get(self, url, **kw):
        return self.http.get(url, **kw)

    def post(self, url, csrf=True, **kw):
        return self.http.post(url, headers=self._headers(csrf), **kw)

    def put(self, url, csrf=True, **kw):
        return self.http.put(url, headers=self._headers(csrf), **kw)

    def patch(self, url, csrf=True, **kw):
        return self.http.patch(url, headers=self._headers(csrf), **kw)

    def delete(self, url, csrf=True, **kw):
        return self.http.delete(url, headers=self._headers(csrf), **kw)

    def upload(self, data: bytes, name: str = "snapshot.zip", label: str = "", csrf=True):
        return self.post("/api/scans", csrf=csrf, files={"file": (name, data, "application/zip")}, data={"label": label})


@pytest.fixture(autouse=True)
def no_real_files(tmp_path, monkeypatch):
    # tests never touch the real data folder or the real keys file
    monkeypatch.setattr(settings, "DEFAULT_DATA_DIR", tmp_path / "default-data")
    monkeypatch.setattr(settings, "DEFAULT_KEY_FILE", tmp_path / "default-keys" / "keys.json")


@pytest.fixture
def server(tmp_path, monkeypatch):
    monkeypatch.setenv("FL_ENGINE", "standin")
    app = create_app(tmp_path / "data", key_file=tmp_path / "keys" / "keys.json", bcrypt_rounds=4)
    with TestClient(app) as http:
        yield SimpleNamespace(app=app, http=http, data=tmp_path / "data", key_file=tmp_path / "keys" / "keys.json",
                              client=lambda: Client(TestClient(app), app))


@pytest.fixture
def analyst(server):
    c = server.client()
    assert c.login("analyst").status_code == 200
    return c


@pytest.fixture
def admin(server):
    c = server.client()
    assert c.login("admin").status_code == 200
    return c


@pytest.fixture
def viewer(server):
    c = server.client()
    assert c.login("viewer").status_code == 200
    return c


CLEAN_FILES = {
    "manifest.json": json.dumps({"name": "TestRouter", "vendor": "Example", "version": "1.0", "files": []}),
    "etc/passwd": "root:x:0:0:root:/root:/bin/sh\n",
    "etc/init.d/rcS": "#!/bin/sh\nmount -a\n",
    "bin/busybox": b"\x7fELF" + b"\x01\x02\x03\x04" * 300,
}


def make_zip(files: dict | None = None, entries: list | None = None, method=zipfile.ZIP_DEFLATED) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", method) as archive:
        for path, content in (files if files is not None else CLEAN_FILES).items():
            archive.writestr(path, content)
        for info, content in entries or []:
            archive.writestr(info, content)
    return buf.getvalue()


def symlink_entry(name: str, target: str):
    info = zipfile.ZipInfo(name)
    info.external_attr = (stat.S_IFLNK | 0o777) << 16
    return info, target
