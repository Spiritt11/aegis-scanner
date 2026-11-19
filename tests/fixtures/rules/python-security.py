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


# --- aegis.python.flask.request-controlled-getattr -------------------------------------------
from pathlib import Path  # noqa: E402

import flask  # noqa: E402
from flask import Flask  # noqa: E402

app = Flask(__name__)
ROOT = Path("/srv/app")


class Service:
    def run_command(self, cmd):
        return cmd


service = Service()
ACTIONS = {"status": service.run_command}


@app.post("/api/<action>")
def dispatch_by_path(action):
    # ruleid: aegis.python.flask.request-controlled-getattr
    method = getattr(service, action, None)
    return method(*request.get_json()["args"])


@app.route("/call")
def dispatch_by_query():
    name = request.args.get("m")
    # ruleid: aegis.python.flask.request-controlled-getattr
    return getattr(service, name)()


@app.post("/safe/<action>")
def dispatch_by_allowlist(action):
    # ok: aegis.python.flask.request-controlled-getattr
    return ACTIONS[action]("x")


def internal_dispatch(name):
    # ok: aegis.python.flask.request-controlled-getattr
    return getattr(service, name)()


# --- aegis.python.flask.request-data-file-path ------------------------------------------------
@app.post("/avatar")
def read_avatar():
    name = request.get_json()["image"]
    target = ROOT / name.lstrip("/")
    # ruleid: aegis.python.flask.request-data-file-path
    return target.read_bytes()


@app.get("/files/<name>")
def write_named(name):
    folder = os.path.join(UPLOAD, name)
    # ruleid: aegis.python.flask.request-data-file-path
    os.makedirs(folder, exist_ok=True)
    # ruleid: aegis.python.flask.request-data-file-path
    with open(file=os.path.join(folder, "a.txt"), mode="w") as f:
        f.write("x")


@app.post("/move")
def move_model():
    label = request.form["label"]
    # ruleid: aegis.python.flask.request-data-file-path
    shutil.move("model.pth", ROOT / f"{label}.pth")


@app.get("/safe-file/<name>")
def read_sanitized(name):
    # ok: aegis.python.flask.request-data-file-path
    return (ROOT / secure_filename(name)).read_bytes()


@app.get("/page")
def read_by_number():
    page = int(request.args["page"])
    # ok: aegis.python.flask.request-data-file-path
    return open(os.path.join(UPLOAD, f"{page}.txt")).read()


@app.get("/static-ok/<name>")
def exists_only(name):
    # ok: aegis.python.flask.request-data-file-path
    return (ROOT / name).is_file()


# --- Qodo PR #6: static routes, async views, keyword sinks -----------------------------------
@app.get("/health")
def health(action="status"):
    # ok: aegis.python.flask.request-controlled-getattr
    return getattr(service, action)()


@app.get("/health-file")
def health_file(name="health.txt"):
    # ok: aegis.python.flask.request-data-file-path
    return (ROOT / name).read_bytes()


@app.get("/items/<name>")
def item_with_default(name="index"):
    # ruleid: aegis.python.flask.request-data-file-path
    return (ROOT / name).read_text()


@app.post("/async/<action>")
async def dispatch_async(action):
    # ruleid: aegis.python.flask.request-controlled-getattr
    return getattr(service, action)()


@app.get("/async-file/<name>")
async def read_async(name):
    # ruleid: aegis.python.flask.request-data-file-path
    return open(os.path.join(UPLOAD, name)).read()


@app.get("/download")
def download():
    # ruleid: aegis.python.flask.request-data-file-path
    return flask.send_file(path_or_file=request.args["name"])


# --- Qodo PR #6 round 2: `rule=` routes, unrelated defaulted parameters -----------------------
@app.get(rule="/kw/<action>")
def dispatch_keyword_route(action="status"):
    # ruleid: aegis.python.flask.request-controlled-getattr
    return getattr(service, action)()


@app.route(rule="/kw-file/<name>")
def read_keyword_route(name="index"):
    # ruleid: aegis.python.flask.request-data-file-path
    return (ROOT / name).read_text()


@app.get("/records/<record>")
def unrelated_default(record, mode="summary"):
    # ok: aegis.python.flask.request-controlled-getattr
    handler = getattr(service, mode)
    # ok: aegis.python.flask.request-data-file-path
    return (ROOT / mode).read_text(), handler


# --- aegis.python.security.os-system-non-literal / subprocess-shell-true -----------------------
import subprocess  # noqa: E402
import sys  # noqa: E402
from os import popen as os_popen  # noqa: E402
from os import system  # noqa: E402

PLAYER = "mpg123"


def play_user_file():
    name = input("file: ")
    # ruleid: aegis.python.security.os-system-non-literal
    os.system("mpg123 " + name)


def play_argv():
    # ruleid: aegis.python.security.os-system-non-literal
    os.system(f"mpg123 {sys.argv[1]}")


def play_param(path):
    # ruleid: aegis.python.security.os-system-non-literal
    system("mpg123 %s" % path)


def play_keyword(path):
    # ruleid: aegis.python.security.os-system-non-literal
    os.system(command="mpg123 " + path)


def list_dir(path):
    # ruleid: aegis.python.security.os-system-non-literal
    os.popen("ls " + path).read()
    # ruleid: aegis.python.security.os-system-non-literal
    os_popen(cmd="ls " + path)
    # ruleid: aegis.python.security.os-system-non-literal
    return subprocess.getoutput("ls " + path)


def play_fixed():
    speech_file = "speech.mp3"
    # ok: aegis.python.security.os-system-non-literal
    os.system("mpg123 " + speech_file)
    # ok: aegis.python.security.os-system-non-literal
    os.system(PLAYER + " speech.mp3")
    # ok: aegis.python.security.os-system-non-literal
    os.system("clear")


def run_list(path):
    # ok: aegis.python.security.os-system-non-literal
    subprocess.run(["mpg123", path], check=True)


def check_output_shell(cmd):
    # ruleid: aegis.python.security.subprocess-shell-true
    subprocess.check_output(cmd, shell=True)
    # ruleid: aegis.python.security.subprocess-shell-true
    subprocess.check_call(cmd, shell=True)


def report_status(cmd):
    # ruleid: aegis.python.security.os-system-non-literal
    print("exit code:", os.system(cmd))


# --- aegis.python.xml.external-entities-enabled -----------------------------------------------
import xml.sax  # noqa: E402
from xml.dom.pulldom import parseString  # noqa: E402
from xml.sax.handler import feature_external_ges, feature_external_pes  # noqa: E402

from lxml import etree  # noqa: E402


@app.post("/xml")
def parse_xml():
    parser = xml.sax.make_parser()
    # ruleid: aegis.python.xml.external-entities-enabled
    parser.setFeature(feature_external_ges, True)
    # ruleid: aegis.python.xml.external-entities-enabled
    parser.setFeature(xml.sax.handler.feature_external_pes, True)
    # ruleid: aegis.python.xml.external-entities-enabled
    parser.setFeature(feature_external_pes, 1)
    # ok: aegis.python.xml.external-entities-enabled
    parser.setFeature(feature_external_ges, False)
    return parseString(request.data.decode(), parser=parser)


def lxml_parsers(data):
    # ruleid: aegis.python.xml.external-entities-enabled
    unsafe = etree.XMLParser(resolve_entities=True)
    # ruleid: aegis.python.xml.external-entities-enabled
    networked = etree.XMLParser(no_network=False)
    # ok: aegis.python.xml.external-entities-enabled
    safe = etree.XMLParser(resolve_entities=False, no_network=True)
    return etree.fromstring(data, unsafe), networked, safe


# --- aegis.python.pil.imagemath-eval-non-literal ----------------------------------------------
from PIL import Image, ImageMath  # noqa: E402


@app.post("/image")
def image_math():
    expression = request.form.get("expression", "")
    img = Image.open(request.files["image"])
    # ruleid: aegis.python.pil.imagemath-eval-non-literal
    out = ImageMath.eval(expression, a=img)
    # ruleid: aegis.python.pil.imagemath-eval-non-literal
    out2 = ImageMath.unsafe_eval(expression, a=img)
    # ok: aegis.python.pil.imagemath-eval-non-literal
    out3 = ImageMath.eval("convert(a, 'L')", a=img)
    # ruleid: aegis.python.pil.imagemath-eval-non-literal
    out4 = ImageMath.eval(expression=expression, a=img)
    # ok: aegis.python.pil.imagemath-eval-non-literal
    out5 = ImageMath.eval(expression="convert(a, 'L')", a=img)
    # ok: aegis.python.pil.imagemath-eval-non-literal
    out6 = ImageMath.unsafe_eval(expression="a + 1", a=img)
    return out, out2, out3, out4, out5, out6


# --- aegis.python.flask.request-template-injection ---------------------------------------------
import jinja2  # noqa: E402
from flask import render_template_string  # noqa: E402


@app.get("/greet")
def greet():
    name = request.args.get("name", "")
    # ruleid: aegis.python.flask.request-template-injection
    return render_template_string("Hello " + name)


@app.get("/page/<template>")
def page(template):
    # ruleid: aegis.python.flask.request-template-injection
    return jinja2.Template(template).render()


@app.post("/env")
def env_template():
    env = jinja2.Environment(autoescape=True)
    source = request.get_json()["tpl"]
    # ruleid: aegis.python.flask.request-template-injection
    return env.from_string(source).render()


@app.get("/greet-safe")
def greet_safe():
    name = request.args.get("name", "")
    # ok: aegis.python.flask.request-template-injection
    return render_template_string("Hello {{ name }}", name=name)


# --- aegis.python.security.weak-hash-token ----------------------------------------------------
import hashlib  # noqa: E402
import secrets  # noqa: E402
import time  # noqa: E402


def make_tokens(email):
    # ruleid: aegis.python.security.weak-hash-token
    reset_token = hashlib.md5(f"{email}:{time.time()}".encode()).hexdigest()
    # ruleid: aegis.python.security.weak-hash-token
    session_id = hashlib.sha1(email.encode()).hexdigest()
    # ok: aegis.python.security.weak-hash-token
    etag = hashlib.md5(email.encode()).hexdigest()
    # ok: aegis.python.security.weak-hash-token
    api_token = secrets.token_hex(32)
    # ruleid: aegis.python.security.weak-hash-token
    sessionId = hashlib.md5(email.encode()).hexdigest()
    # ruleid: aegis.python.security.weak-hash-token
    passwordResetToken = hashlib.sha1(email.encode()).hexdigest()
    # ruleid: aegis.python.security.weak-hash-token
    CSRF_SECRET = hashlib.md5(email.encode()).hexdigest()
    # ruleid: aegis.python.security.weak-hash-token
    session_token = hashlib.new("md5", email.encode()).digest()
    # ruleid: aegis.python.security.weak-hash-token
    userAPIKey = hashlib.md5(email.encode()).hexdigest()
    # ruleid: aegis.python.security.weak-hash-token
    userOTP = hashlib.sha1(email.encode()).hexdigest()
    # ruleid: aegis.python.security.weak-hash-token
    CSRFToken = hashlib.md5(email.encode()).hexdigest()
    # ruleid: aegis.python.security.weak-hash-token
    token2 = hashlib.md5(email.encode()).hexdigest()
    # ruleid: aegis.python.security.weak-hash-token
    userAPIKey2 = hashlib.md5(email.encode()).hexdigest()
    # ruleid: aegis.python.security.weak-hash-token
    session2_id = hashlib.sha1(email.encode()).hexdigest()
    # ruleid: aegis.python.security.weak-hash-token
    resetToken2 = hashlib.md5(email.encode()).hexdigest()
    return (
        reset_token,
        session_id,
        etag,
        api_token,
        sessionId,
        passwordResetToken,
        CSRF_SECRET,
        session_token,
        userAPIKey,
        userOTP,
        CSRFToken,
        token2,
        userAPIKey2,
        session2_id,
        resetToken2,
    )


def cache_keys(data):
    # Look-alikes: the keywords appear only inside other words (Qodo-style review of PR #9).
    # ok: aegis.python.security.weak-hash-token
    inside_digest = hashlib.md5(data).hexdigest()
    # ok: aegis.python.security.weak-hash-token
    footprint = hashlib.md5(data).hexdigest()
    # ok: aegis.python.security.weak-hash-token
    considered = hashlib.sha1(data).hexdigest()
    # ok: aegis.python.security.weak-hash-token
    presets_hash = hashlib.md5(data).hexdigest()
    # ok: aegis.python.security.weak-hash-token
    tokenizer_cache = hashlib.md5(data).hexdigest()
    return inside_digest, footprint, considered, presets_hash, tokenizer_cache


# --- aiohttp (DVPWA benchmark gaps) ------------------------------------------------------------
import aiohttp_jinja2  # noqa: E402
import jinja2  # noqa: E402,F811
from aiohttp import web  # noqa: E402
from aiohttp_session import SimpleCookieStorage  # noqa: E402
from aiohttp_session.cookie_storage import EncryptedCookieStorage  # noqa: E402
from aiohttp_session.redis_storage import RedisStorage  # noqa: E402


def make_aiohttp_app(redis, key, loader):
    # ruleid: aegis.python.aiohttp.debug-enabled
    app = web.Application(debug=True, middlewares=[])
    # ruleid: aegis.python.aiohttp.debug-enabled
    numeric = web.Application(debug=1)
    # ok: aegis.python.aiohttp.debug-enabled
    prod = web.Application(debug=False)
    # ok: aegis.python.aiohttp.debug-enabled
    plain = web.Application()
    # ruleid: aegis.python.aiohttp.jinja2-autoescape-disabled
    aiohttp_jinja2.setup(app, loader=loader, autoescape=False)
    # ok: aegis.python.aiohttp.jinja2-autoescape-disabled
    aiohttp_jinja2.setup(prod, loader=loader)
    # ok: aegis.python.aiohttp.jinja2-autoescape-disabled
    aiohttp_jinja2.setup(plain, loader=jinja2.FileSystemLoader("t"), autoescape=True)
    # ruleid: aegis.python.aiohttp.session-cookie-not-httponly
    storage = RedisStorage(redis, httponly=False)
    # ruleid: aegis.python.aiohttp.session-cookie-not-httponly
    cookies = EncryptedCookieStorage(key, max_age=3600, httponly=False)
    # ruleid: aegis.python.aiohttp.session-cookie-not-httponly
    simple = SimpleCookieStorage(httponly=False)
    # ok: aegis.python.aiohttp.session-cookie-not-httponly
    safe_storage = RedisStorage(redis)
    # ok: aegis.python.aiohttp.session-cookie-not-httponly
    explicit = EncryptedCookieStorage(key, httponly=True)
    # ok: aegis.python.aiohttp.session-cookie-not-httponly
    other = make_cookie(httponly=False)
    return app, numeric, prod, plain, storage, cookies, simple, safe_storage, explicit, other


def make_cookie(**kwargs):
    return kwargs
