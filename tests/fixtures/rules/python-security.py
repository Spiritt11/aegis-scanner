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


# --- Vulpy benchmark gaps (Flask/werkzeug, stdlib) ---------------------------------------------
import base64  # noqa: E402
import codecs  # noqa: E402
import heapq  # noqa: E402
import hmac  # noqa: E402
import io  # noqa: E402
import json  # noqa: E402
import logging  # noqa: E402
import random  # noqa: E402,F811
import random as rnd  # noqa: E402
import sqlite3  # noqa: E402
import tempfile  # noqa: E402
from http.cookiejar import CookieJar  # noqa: E402
from pathlib import Path  # noqa: E402
from random import getrandbits, randint  # noqa: E402

import itsdangerous  # noqa: E402
from flask import make_response  # noqa: E402
from itsdangerous import TimestampSigner, URLSafeSerializer  # noqa: E402

log = logging.getLogger(__name__)


def set_session(response, session, opts):
    # The response is a parameter (Vulpy `libsession.create`), not a local make_response().
    # ruleid: aegis.python.flask.insecure-set-cookie
    response.set_cookie("vulpy_session", session)
    # ruleid: aegis.python.flask.insecure-set-cookie
    response.set_cookie("sid", value=session, secure=True)
    # ruleid: aegis.python.flask.insecure-set-cookie
    response.set_cookie(key="sid", value=session, httponly=True, samesite="Lax")
    # ruleid: aegis.python.flask.insecure-set-cookie
    response.set_cookie("sid", session, 3600, None, "/", None, True, False)
    local = make_response("ok")
    # ruleid: aegis.python.flask.insecure-set-cookie
    local.set_cookie("sid", session, secure=False, httponly=True)
    # ok: aegis.python.flask.insecure-set-cookie
    response.set_cookie("sid", session, secure=True, httponly=True)
    # ok: aegis.python.flask.insecure-set-cookie
    response.set_cookie("sid", session, samesite="Strict", httponly=True, secure=True)
    # ok: aegis.python.flask.insecure-set-cookie
    response.set_cookie(key="sid", value=session, httponly=True, secure=True)
    # ok: aegis.python.flask.insecure-set-cookie
    response.set_cookie("sid", session, 3600, None, "/", None, True, True)
    # ok: aegis.python.flask.insecure-set-cookie
    response.set_cookie("sid", session, 3600, None, "/", None, True, httponly=True)
    # ruleid: aegis.python.flask.insecure-set-cookie
    response.set_cookie("sid", session, secure=False, httponly=True)
    # ruleid: aegis.python.flask.insecure-set-cookie
    response.set_cookie("sid", session, secure=True, httponly=0)
    # ruleid: aegis.python.flask.insecure-set-cookie
    response.set_cookie("sid", session, httponly=True, secure=None)
    # A missing flag is reported even when the other one comes from configuration.
    # ruleid: aegis.python.flask.insecure-set-cookie
    response.set_cookie("sid", session, secure=opts["SESSION_COOKIE_SECURE"])
    # Flags from configuration or the request cannot be judged statically.
    # ok: aegis.python.flask.insecure-set-cookie
    response.set_cookie("sid", session, secure=opts["SESSION_COOKIE_SECURE"], httponly=True)
    # ok: aegis.python.flask.insecure-set-cookie
    response.set_cookie("sid", session, secure=request.is_secure, httponly=True)
    # ok: aegis.python.flask.insecure-set-cookie
    response.set_cookie("sid", session, 3600, None, "/", None, request.is_secure, True)
    # Flags passed through **kwargs cannot be judged statically.
    # ok: aegis.python.flask.insecure-set-cookie
    response.set_cookie("sid", session, **opts)
    # Clearing the cookie exposes nothing.
    # ok: aegis.python.flask.insecure-set-cookie
    response.set_cookie("vulpy_session", "", expires=0)
    # ok: aegis.python.flask.insecure-set-cookie
    response.set_cookie("vulpy_session", value="", expires=0)
    # http.cookiejar takes one Cookie object, not key/value flags.
    jar = CookieJar()
    # ok: aegis.python.flask.insecure-set-cookie
    jar.set_cookie(opts)
    return response, local, jar


class Account:
    def reset(self, alphabet):
        # ruleid: aegis.python.security.weak-random-token
        self.reset_token = "".join(random.choice(alphabet) for _ in range(32))
        # ruleid: aegis.python.security.weak-random-token
        self.sessionId = random.getrandbits(128)


def make_token(alphabet):
    # ruleid: aegis.python.security.weak-random-token
    return "".join(random.choices(alphabet, k=32))


def make_otp_code():
    # ruleid: aegis.python.security.weak-random-token
    return str(randint(100000, 999999))


def weak_tokens(alphabet, issue):
    # Vulpy `libapi.keygen`: the random value is hashed, which does not make it unpredictable.
    # ruleid: aegis.python.security.weak-random-token
    key = hashlib.sha256(str(random.getrandbits(2048)).encode()).hexdigest()
    # ruleid: aegis.python.security.weak-random-token
    api_key = "%032x" % getrandbits(128)
    # ruleid: aegis.python.security.weak-random-token
    API_KEY = rnd.randbytes(16).hex()
    # ruleid: aegis.python.security.weak-random-token
    userPassword = "".join(rnd.sample(alphabet, 12))
    # ruleid: aegis.python.security.weak-random-token
    otp2 = random.randint(0, 999999)
    # ruleid: aegis.python.security.weak-random-token
    csrf_token: str = str(random.random())
    # ruleid: aegis.python.security.weak-random-token
    session_id_hex = hex(random.getrandbits(64))
    # ruleid: aegis.python.security.weak-random-token
    issue(user="bob", nonce=random.randint(0, 2**32))
    # ruleid: aegis.python.security.weak-random-token
    pin = random.randint(1000, 9999)
    # ruleid: aegis.python.security.weak-random-token
    card_pin = str(random.randint(0, 9999)).zfill(4)
    # ruleid: aegis.python.security.weak-random-token
    userPIN = random.randrange(10000)
    return (
        key,
        api_key,
        API_KEY,
        userPassword,
        otp2,
        csrf_token,
        session_id_hex,
        pin,
        card_pin,
        userPIN,
    )


def strong_or_unrelated_random(alphabet, mapping, tokens, items):
    # ok: aegis.python.security.weak-random-token
    token = secrets.token_urlsafe(32)
    # ok: aegis.python.security.weak-random-token
    password = "".join(secrets.choice(alphabet) for _ in range(16))
    # ok: aegis.python.security.weak-random-token
    secret_key = "".join(random.SystemRandom().choice(alphabet) for _ in range(32))
    # Picking an existing element is selection, not token generation.
    # ok: aegis.python.security.weak-random-token
    key = random.choice(list(mapping))
    # ok: aegis.python.security.weak-random-token
    sample_tokens = random.sample(tokens, 3)
    # Look-alike names: the secret word is not the last segment, or only part of a word.
    # ok: aegis.python.security.weak-random-token
    key_count = random.randint(1, 5)
    # ok: aegis.python.security.weak-random-token
    session_timeout = random.uniform(10, 20)
    # ok: aegis.python.security.weak-random-token
    tokenizer = random.choice(items)
    # ok: aegis.python.security.weak-random-token
    monkey = random.randint(0, 3)
    # ok: aegis.python.security.weak-random-token
    retry_delay = random.random()
    # ok: aegis.python.security.weak-random-token
    spinner = random.choice(["|", "/"]) + random.choice(["-", "\\"])
    # ok: aegis.python.security.weak-random-token
    pinned_version = random.randint(1, 3)
    # A random sort key is a callable, not a secret.
    # ok: aegis.python.security.weak-random-token
    shuffled = sorted(items, key=lambda _: random.random())
    # ok: aegis.python.security.weak-random-token
    winner = max(items, key=lambda x: random.random())
    # ok: aegis.python.security.weak-random-token
    items.sort(key=lambda _: random.random())
    # ok: aegis.python.security.weak-random-token
    top = heapq.nsmallest(3, items, key=lambda _: random.random())
    return (
        token,
        password,
        secret_key,
        key,
        sample_tokens,
        key_count,
        session_timeout,
        tokenizer,
        monkey,
        retry_delay,
        spinner,
        pinned_version,
        shuffled,
        winner,
        top,
    )


def pick_key(mapping):
    # ok: aegis.python.security.weak-random-token
    return random.choice(list(mapping))


def shuffle_items(items):
    # ok: aegis.python.security.weak-random-token
    return random.sample(items, len(items))


# Vulpy `api_post.py`: the API key is kept in a fixed, world-readable /tmp file. Building the
# Path is harmless by itself; the open below (inside a function) is the finding.
API_KEY_FILE = Path("/tmp/supersecret.txt")


def read_key():
    # ruleid: aegis.python.security.hardcoded-tmp-path
    with API_KEY_FILE.open("w") as fh:
        fh.write("k")


def temp_files(name, df, plot, src, img):
    # ruleid: aegis.python.security.hardcoded-tmp-path
    with open("/tmp/app.lock", "w") as fh:
        fh.write("1")
    # ruleid: aegis.python.security.hardcoded-tmp-path-read
    with open(file="/var/tmp/cache.json") as fh:
        fh.read()
    # ruleid: aegis.python.security.hardcoded-tmp-path
    open(f"/tmp/upload-{name}", "wb")
    # ruleid: aegis.python.security.hardcoded-tmp-path
    open("/tmp/vulpy.apikey.{}".format(name), "w")
    # ruleid: aegis.python.security.hardcoded-tmp-path
    open("/tmp/" + name, "w")
    # ruleid: aegis.python.security.hardcoded-tmp-path
    open(os.path.join("/tmp", name), "w")
    # ruleid: aegis.python.security.hardcoded-tmp-path
    Path("/var/tmp/" + name).write_text("x")
    # ruleid: aegis.python.security.hardcoded-tmp-path
    Path("/tmp", name).touch()
    # ruleid: aegis.python.security.hardcoded-tmp-path
    (Path("/tmp") / name).write_text("x")
    base = Path("/var/tmp")
    # ruleid: aegis.python.security.hardcoded-tmp-path
    base.joinpath(name).write_bytes(b"x")
    # ruleid: aegis.python.security.hardcoded-tmp-path
    Path("/tmp/app").mkdir(exist_ok=True)
    # ruleid: aegis.python.security.hardcoded-tmp-path
    os.makedirs("/tmp/app/cache", exist_ok=True)
    # ruleid: aegis.python.security.hardcoded-tmp-path
    os.makedirs(name="/tmp/app/cache")
    # ruleid: aegis.python.security.hardcoded-tmp-path
    os.mkdir(path="/tmp/app")
    # ruleid: aegis.python.security.hardcoded-tmp-path
    os.open(path="/tmp/app.pid", flags=os.O_CREAT)
    # ruleid: aegis.python.security.hardcoded-tmp-path-read
    io.open(file="/tmp/a.txt")  # noqa: UP020
    # ruleid: aegis.python.security.hardcoded-tmp-path
    codecs.open(filename="/tmp/a.txt", mode="w")
    # ruleid: aegis.python.security.hardcoded-tmp-path
    shutil.copy(src, "/tmp/backup.db")
    # ruleid: aegis.python.security.hardcoded-tmp-path
    shutil.move(src, dst="/tmp/backup.db")
    # ruleid: aegis.python.security.hardcoded-tmp-path
    df.to_csv("/tmp/report.csv")
    # ruleid: aegis.python.security.hardcoded-tmp-path
    df.to_csv(path_or_buf="/tmp/r.csv")
    # ruleid: aegis.python.security.hardcoded-tmp-path
    df.to_pickle(path="/tmp/r.pkl")
    # ruleid: aegis.python.security.hardcoded-tmp-path
    df.to_excel(excel_writer="/tmp/r.xlsx")
    # ruleid: aegis.python.security.hardcoded-tmp-path
    plot.savefig("/tmp/plot.png")
    # ruleid: aegis.python.security.hardcoded-tmp-path
    plot.savefig(fname="/tmp/plot.png")
    # ruleid: aegis.python.security.hardcoded-tmp-path
    img.save(fp="/tmp/a.png")


def racy_temp_files():
    # `mktemp()` only returns a name; another user can create it first (same race as /tmp/x).
    # ruleid: aegis.python.security.hardcoded-tmp-path
    open(tempfile.mktemp(dir="/tmp"), "w")
    # ruleid: aegis.python.security.hardcoded-tmp-path
    open(tempfile.mktemp(), "w")
    name = tempfile.mktemp(suffix=".lock")
    # ruleid: aegis.python.security.hardcoded-tmp-path
    Path(name).write_text("1")
    # `gettempdir()` is just "/tmp": a fixed name below it is predictable.
    # ruleid: aegis.python.security.hardcoded-tmp-path
    open(os.path.join(tempfile.gettempdir(), "app.lock"), "w")


def safe_temp_files(name, df, src):
    # ok: aegis.python.security.hardcoded-tmp-path
    fd, path = tempfile.mkstemp(dir="/tmp")
    # ok: aegis.python.security.hardcoded-tmp-path
    with tempfile.NamedTemporaryFile(dir="/tmp/") as fh:
        fh.write(b"x")
    work = tempfile.mkdtemp(dir="/var/tmp")
    # A file inside a private mkdtemp() directory is not predictable.
    # ok: aegis.python.security.hardcoded-tmp-path
    open(os.path.join(work, "x"), "w")
    # ok: aegis.python.security.hardcoded-tmp-path
    with tempfile.TemporaryFile(dir="/tmp") as fh:
        fh.write(b"x")
    # ok: aegis.python.security.hardcoded-tmp-path
    with tempfile.SpooledTemporaryFile(dir="/tmp") as fh:
        fh.write(b"x")
    with tempfile.TemporaryDirectory(dir="/var/tmp") as tmpdir:
        # ok: aegis.python.security.hardcoded-tmp-path
        Path(tmpdir, "x").write_text("x")
    # Constructing a path is not a file system operation.
    # ok: aegis.python.security.hardcoded-tmp-path
    key_file = Path("/tmp/supersecret.txt")
    # ok: aegis.python.security.hardcoded-tmp-path
    out = Path("/tmp", name)
    # ok: aegis.python.security.hardcoded-tmp-path
    exists = Path("/tmp/x").exists()
    # ok: aegis.python.security.hardcoded-tmp-path
    open("/tmpfiles/data.txt")
    # ok: aegis.python.security.hardcoded-tmp-path
    Path("/tmpfiles/" + name).write_text("x")
    # ok: aegis.python.security.hardcoded-tmp-path
    open("data/tmp/report.txt")
    # Copying *from* /tmp is not a write to a predictable path.
    # ok: aegis.python.security.hardcoded-tmp-path
    shutil.copy("/tmp/in.db", src)
    # ok: aegis.python.security.hardcoded-tmp-path
    df.to_csv(name)
    return fd, path, key_file, out, exists


def traced_connection(counter):
    conn = sqlite3.connect("users.sqlite")
    # ruleid: aegis.python.sqlite.trace-callback-logs-queries
    conn.set_trace_callback(print)
    # ruleid: aegis.python.sqlite.trace-callback-logs-queries
    conn.set_trace_callback(log.debug)
    # ruleid: aegis.python.sqlite.trace-callback-logs-queries
    conn.set_trace_callback(logging.info)
    # ruleid: aegis.python.sqlite.trace-callback-logs-queries
    conn.set_trace_callback(trace_callback=print)
    # ruleid: aegis.python.sqlite.trace-callback-logs-queries
    conn.set_trace_callback(lambda sql: log.info(sql))
    conn.execute("SELECT 1")
    # ok: aegis.python.sqlite.trace-callback-logs-queries
    conn.set_trace_callback(counter.add)
    # ok: aegis.python.sqlite.trace-callback-logs-queries
    conn.set_trace_callback(None)
    # ok: aegis.python.sqlite.trace-callback-logs-queries
    log.debug("trace off")
    return conn


def load_session(request, serializer, config):
    # Vulpy `libsession.load`: the request is a parameter and the cookie is only base64 JSON.
    cookie = request.cookies.get("vulpy_session")
    # ruleid: aegis.python.security.unsigned-cookie-session
    session = json.loads(base64.b64decode(cookie))
    # ruleid: aegis.python.security.unsigned-cookie-session
    prefs = json.loads(base64.urlsafe_b64decode(request.cookies["prefs"]).decode("utf-8"))
    django_cookie = request.COOKIES.get("session")
    # ruleid: aegis.python.security.unsigned-cookie-session
    data = json.loads(base64.b64decode(django_cookie.encode()))
    # A signed serializer verifies the cookie before decoding it.
    # ok: aegis.python.security.unsigned-cookie-session
    signed = serializer.loads(request.cookies.get("session"))
    # Base64 JSON that does not come from a cookie.
    # ok: aegis.python.security.unsigned-cookie-session
    settings = json.loads(base64.b64decode(config["blob"]))
    raw = base64.b64decode(request.cookies["s"])
    # ruleid: aegis.python.security.unsigned-cookie-session
    state = json.loads(raw)
    text = base64.urlsafe_b64decode(cookie).decode()
    # ruleid: aegis.python.security.unsigned-cookie-session
    state2 = json.loads(text)
    return session, prefs, data, signed, settings, state, state2


def verify_cookie(value):
    # Named like a check, but returns its input unchanged.
    return value


SESSION_SIGNER = TimestampSigner("module-secret")


def load_verified_session(request, secret, codec, signer):
    # No signature check is trusted (Qodo PR #13 round 3): whether a signer verifies depends on its
    # key source and on the variable not being reassigned, which a pattern cannot prove. A
    # correct itsdangerous flow is reported too and is an analyst false positive.
    verified = URLSafeSerializer(secret).loads(request.cookies.get("session"))
    # ruleid: aegis.python.security.unsigned-cookie-session
    a = json.loads(base64.b64decode(verified))
    timed = itsdangerous.URLSafeTimedSerializer(secret)
    checked = timed.loads(request.cookies["session"], max_age=3600)
    # ruleid: aegis.python.security.unsigned-cookie-session
    b = json.loads(base64.b64decode(checked))
    unsigned = SESSION_SIGNER.unsign(request.cookies["session"])
    # ruleid: aegis.python.security.unsigned-cookie-session
    c = json.loads(base64.b64decode(unsigned))
    # The raw cookie is still untrusted next to a verified one.
    # ruleid: aegis.python.security.unsigned-cookie-session
    d = json.loads(base64.b64decode(request.cookies["other"]))
    # Names prove nothing: an identity "verify" function, an unknown codec or signer.
    payload = verify_cookie(request.cookies["session"])
    # ruleid: aegis.python.security.unsigned-cookie-session
    e = json.loads(base64.b64decode(payload))
    raw = request.cookies["session"]
    # ruleid: aegis.python.security.unsigned-cookie-session
    f = json.loads(base64.b64decode(codec.loads(raw)))
    # ruleid: aegis.python.security.unsigned-cookie-session
    g = json.loads(base64.b64decode(signer.unsign(raw)))
    # `loads_unsafe()` returns the payload even when the signature is wrong.
    _, unsafe = URLSafeSerializer(secret).loads_unsafe(raw)
    # ruleid: aegis.python.security.unsigned-cookie-session
    h = json.loads(base64.b64decode(unsafe))
    return a, b, c, d, e, f, g, h


# Manual HMAC checks are not modelled (the comparison cannot be tied to the payload): all of
# these are reported, and a correct one is an analyst false positive.
def load_hmac_session(request, key):
    body, _, sig = request.cookies["session"].rpartition(".")
    expected = hmac.new(key, body.encode(), "sha256").hexdigest()
    if not hmac.compare_digest(sig, expected):
        return {}
    # ruleid: aegis.python.security.unsigned-cookie-session
    return json.loads(base64.b64decode(body))


def load_hmac_session_inline(request, key):
    body, _, sig = request.cookies["session"].rpartition(".")
    if hmac.compare_digest(sig, hmac.new(key, body.encode(), "sha256").hexdigest()):
        # ruleid: aegis.python.security.unsigned-cookie-session
        return json.loads(base64.b64decode(body))
    return {}


def load_unchecked_hmac_session(request, key):
    body, _, sig = request.cookies["session"].rpartition(".")
    expected = hmac.new(key, body.encode(), "sha256").hexdigest()
    # Comparing with == and ignoring the result is no verification.
    # ruleid: aegis.python.security.unsigned-cookie-session
    return json.loads(base64.b64decode(body)), sig == expected


def load_hmac_session_else(request, key, expected):
    body, _, sig = request.cookies["session"].rpartition(".")
    if hmac.compare_digest(sig, expected):
        return {}
    else:
        # ruleid: aegis.python.security.unsigned-cookie-session
        return json.loads(base64.b64decode(body))


def load_session_reassigned_signer(request, secret, passthrough):
    # Qodo PR #13 round 3: the constructed serializer is replaced before use.
    signer = URLSafeSerializer(secret)
    signer = passthrough
    payload = signer.loads(request.cookies["session"])
    # ruleid: aegis.python.security.unsigned-cookie-session
    return json.loads(base64.b64decode(payload))


def load_session_client_chosen_key(request):
    # Qodo PR #13 round 3: the signing key comes from the client, so it can sign its own session.
    signer = URLSafeSerializer(request.cookies["key"])
    payload = signer.loads(request.cookies["session"])
    # ruleid: aegis.python.security.unsigned-cookie-session
    return json.loads(base64.b64decode(payload))


def load_session_after_unrelated_check(request, key, expected):
    # The comparison checks a header; the cookie is parsed unverified.
    if not hmac.compare_digest(request.headers["X-Sig"], expected):
        return {}
    # ruleid: aegis.python.security.unsigned-cookie-session
    return json.loads(base64.b64decode(request.cookies["session"]))


def read_and_write_tmp(name, mode, flags):
    # Qodo PR #15: reading a predictable /tmp file is a separate rule without flagged-line exposure.
    # ruleid: aegis.python.security.hardcoded-tmp-path-read
    data = open("/tmp/public.txt").read()
    # ruleid: aegis.python.security.hardcoded-tmp-path-read
    raw = open("/tmp/public.bin", "rb").read()
    # ruleid: aegis.python.security.hardcoded-tmp-path-read
    text = Path("/tmp/public.txt").read_text()
    # ruleid: aegis.python.security.hardcoded-tmp-path-read
    blob = Path("/tmp/public.bin").read_bytes()
    # ruleid: aegis.python.security.hardcoded-tmp-path-read
    with Path("/tmp/public.txt").open() as fh:
        fh.read()
    # ruleid: aegis.python.security.hardcoded-tmp-path-read
    fd = os.open("/tmp/public.txt", os.O_RDONLY)
    # ruleid: aegis.python.security.hardcoded-tmp-path
    open("/tmp/out.txt", mode="a")
    # ruleid: aegis.python.security.hardcoded-tmp-path
    open("/tmp/out.txt", mode)  # unknown mode counts as a write
    # ruleid: aegis.python.security.hardcoded-tmp-path
    open("/tmp/out.txt", "r+")
    # ruleid: aegis.python.security.hardcoded-tmp-path
    Path("/tmp/out.txt").open(mode="w")
    # ruleid: aegis.python.security.hardcoded-tmp-path
    os.open("/tmp/out.pid", os.O_WRONLY | os.O_CREAT)
    # ruleid: aegis.python.security.hardcoded-tmp-path
    os.open("/tmp/out.pid", flags)  # unknown flags count as a write
    # ruleid: aegis.python.security.hardcoded-tmp-path
    os.open("/tmp/out.pid", flags=os.O_CREAT)
    # ruleid: aegis.python.security.hardcoded-tmp-path
    os.open("/tmp/out.pid", os.O_RDONLY | os.O_CREAT)
    # ruleid: aegis.python.security.hardcoded-tmp-path-read
    fd2 = os.open("/tmp/input", os.O_RDONLY, dir_fd=3)
    # ruleid: aegis.python.security.hardcoded-tmp-path-read
    fd3 = os.open("/tmp/input", os.O_RDONLY | os.O_CLOEXEC)
    # ruleid: aegis.python.security.hardcoded-tmp-path-read
    fd4 = os.open("/tmp/input", flags=os.O_RDONLY)
    # ruleid: aegis.python.security.hardcoded-tmp-path
    os.open("/tmp/out", os.O_RDONLY | flags)  # flags may add O_CREAT at runtime (Qodo PR #15)
    # ruleid: aegis.python.security.hardcoded-tmp-path-read
    fd5 = os.open("/tmp/input", os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    # ruleid: aegis.python.security.hardcoded-tmp-path-read
    with Path("/tmp/input").open(encoding="utf-8") as fh:
        fh.read()
    return data, raw, text, blob, fd, fd2, fd3, fd4, fd5


def install_then_disable_trace(conn):
    # A callback removed by the next statement.
    # Still reported (Qodo PR #15 round 2 settled it the other way): the rule has no flagged-line
    # exposure, so confirming it needs evidence of what is logged, not a removal special case.
    # ruleid: aegis.python.sqlite.trace-callback-logs-queries
    conn.set_trace_callback(print)
    conn.set_trace_callback(None)
    return conn
