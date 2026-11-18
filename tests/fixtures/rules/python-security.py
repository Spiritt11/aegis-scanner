# Semgrep rule test targets for rules/python-security.yml (run via `semgrep --test`).
# Never imported or executed; annotations mark the lines each rule must (not) match.
import os
import shutil

from flask import request
from werkzeug.utils import secure_filename

UPLOAD = "uploads"


def upload_direct():
    file = request.files["image"]
    path = os.path.join(UPLOAD, file.filename)
    # ruleid: aegis.python.flask.upload-filename-path-traversal
    with open(path, "wb") as f:
        f.write(file.read())


def upload_save():
    file = request.files.get("doc")
    # ruleid: aegis.python.flask.upload-filename-path-traversal
    file.save(os.path.join(UPLOAD, file.filename))


def upload_many():
    for item in request.files.getlist("docs"):
        # ruleid: aegis.python.flask.upload-filename-path-traversal
        item.save(UPLOAD + "/" + item.filename)


def upload_keyword_open():
    file = request.files["image"]
    path = os.path.join(UPLOAD, file.filename)
    # ruleid: aegis.python.flask.upload-filename-path-traversal
    with open(file=path, mode="wb") as f:
        f.write(file.read())


def upload_keyword_save():
    file = request.files["image"]
    # ruleid: aegis.python.flask.upload-filename-path-traversal
    file.save(dst=os.path.join(UPLOAD, file.filename))


def upload_aliased_collection():
    files = request.files
    upload = files["image"]
    # ruleid: aegis.python.flask.upload-filename-path-traversal
    upload.save(os.path.join(UPLOAD, upload.filename))


def upload_indexed_getlist():
    first = request.files.getlist("docs")[0]
    name = first.filename
    # ruleid: aegis.python.flask.upload-filename-path-traversal
    shutil.copyfile("/tmp/staged", dst=os.path.join(UPLOAD, name))


def upload_sanitized_keyword():
    file = request.files["image"]
    # ok: aegis.python.flask.upload-filename-path-traversal
    file.save(dst=os.path.join(UPLOAD, secure_filename(file.filename)))


def upload_sanitized():
    file = request.files["image"]
    # ok: aegis.python.flask.upload-filename-path-traversal
    file.save(os.path.join(UPLOAD, secure_filename(file.filename)))


def upload_server_name():
    file = request.files["image"]
    # ok: aegis.python.flask.upload-filename-path-traversal
    file.save(os.path.join(UPLOAD, "avatar.png"))


def read_content_only():
    data = request.files["image"].read()
    # ok: aegis.python.flask.upload-filename-path-traversal
    with open(os.path.join(UPLOAD, "latest.bin"), "wb") as f:
        f.write(data)
