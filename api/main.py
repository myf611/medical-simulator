import base64
import hashlib
import hmac
import json
import logging
import os
import re
import secrets
import time
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from uuid import UUID

import httpx
from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.errors import RateLimitExceeded
from slowapi.util import get_remote_address
from starlette.concurrency import run_in_threadpool

from cases import CASES, DEFAULT_CASE_ID

log = logging.getLogger("simulator")

# ── CONFIG ──────────────────────────────────────────
GROQ_KEY = os.environ.get("GROQ_API_KEY")
SUPABASE_URL = os.environ.get("SUPABASE_URL")
SUPABASE_KEY = os.environ.get("SUPABASE_SERVICE_KEY")
GROQ_URL = "https://api.groq.com/openai/v1/chat/completions"
CHAT_MODEL = "openai/gpt-oss-120b"

TELEGRAM_BOT_TOKEN = os.environ.get("TELEGRAM_BOT_TOKEN")
TELEGRAM_API = f"https://api.telegram.org/bot{TELEGRAM_BOT_TOKEN}"

# Регистрация преподавателей закрыта, пока владелец явно не откроет её
# переменной окружения ALLOW_ADMIN_REGISTRATION=1 (и не закроет после).
ALLOW_ADMIN_REGISTRATION = os.environ.get("ALLOW_ADMIN_REGISTRATION") == "1"
ADMIN_ALLOWED_PHONES = {"+998900060611", "+998909111752", "+998933814560"}

UZ_PHONE_REGEX = re.compile(r"^\+998(90|91|93|94|95|97|98|99)\d{7}$")
ORG_SLUG_REGEX = re.compile(r"^[a-z0-9-]{1,64}$")
CODE_REGEX = re.compile(r"^\d{6}$")
DEFAULT_ORG_SLUG = "tashkent-endo"

STUDENT_SESSION_TTL = 12 * 3600
ADMIN_SESSION_TTL = timedelta(days=30)
PBKDF2_ITERATIONS = 100_000  # совпадает с уже сохранёнными хешами

MAX_FIELD_LEN = 100
MAX_CHAT_MESSAGES = 80
MAX_CHAT_MESSAGE_LEN = 2000
MAX_FEEDBACK_LEN = 2000
MAX_BODY_BYTES = 200_000


def _b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def _derive_key(secret: str, label: str) -> bytes:
    return hmac.new(secret.encode(), label.encode(), hashlib.sha256).digest()


# Ключ подписи студенческих сессий. Можно задать отдельно (SESSION_SECRET);
# иначе он выводится из сервисного ключа Supabase, который и так хранится только на сервере.
if os.environ.get("SESSION_SECRET"):
    SESSION_KEY = _derive_key(os.environ["SESSION_SECRET"], "student-session-v1")
elif SUPABASE_KEY:
    SESSION_KEY = _derive_key(SUPABASE_KEY, "student-session-v1")
else:
    SESSION_KEY = secrets.token_bytes(32)  # локальный запуск без настроек

# Секрет, который Telegram присылает в заголовке каждого вызова вебхука.
TELEGRAM_WEBHOOK_SECRET = (
    _b64(_derive_key(TELEGRAM_BOT_TOKEN, "telegram-webhook-v1")) if TELEGRAM_BOT_TOKEN else None
)


async def register_telegram_webhook_secret():
    """Перерегистрирует уже настроенный вебхук с secret_token, не меняя его адрес."""
    if not TELEGRAM_BOT_TOKEN:
        return
    try:
        async with httpx.AsyncClient(timeout=10) as client:
            info = (await client.get(f"{TELEGRAM_API}/getWebhookInfo")).json().get("result") or {}
            url = info.get("url") or ""
            if "/api/telegram-webhook" not in url:
                log.warning("Telegram webhook is not pointed at this service; secret not registered")
                return
            resp = await client.post(
                f"{TELEGRAM_API}/setWebhook",
                json={"url": url, "secret_token": TELEGRAM_WEBHOOK_SECRET},
            )
            log.warning("Telegram webhook secret registration: %s", resp.json().get("ok"))
    except Exception as exc:  # бот не должен ронять запуск API
        log.warning("Telegram webhook secret registration failed: %s", type(exc).__name__)


@asynccontextmanager
async def lifespan(_app):
    await register_telegram_webhook_secret()
    yield


app = FastAPI(lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)

limiter = Limiter(key_func=get_remote_address)
app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)

app.add_middleware(
    CORSMiddleware,
    # Сайт на GitHub Pages: старый адрес и адрес после переноса репозитория на fayymar
    allow_origins=["https://myf611.github.io", "https://fayymar.github.io"],
    allow_methods=["GET", "POST", "PUT", "HEAD", "OPTIONS"],
    allow_headers=["Content-Type", "Authorization"],
)


@app.middleware("http")
async def add_security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Strict-Transport-Security"] = "max-age=63072000; includeSubDomains"
    if request.url.path.startswith("/api/"):
        response.headers["Cache-Control"] = "no-store"
    return response


# ── HELPERS ─────────────────────────────────────────
def sb(table: str) -> str:
    return f"{SUPABASE_URL}/rest/v1/{table}"


def supabase_headers(**extra):
    headers = {
        "Authorization": f"Bearer {SUPABASE_KEY}",
        "apikey": SUPABASE_KEY,
        "Content-Type": "application/json",
        "Prefer": "return=representation",
    }
    headers.update(extra)
    return headers


def normalize_phone_str(raw) -> str:
    raw = (raw if isinstance(raw, str) else "").strip()
    return "+" + raw.replace("+", "").replace(" ", "").replace("-", "")


def clean_str(value, max_len: int = MAX_FIELD_LEN) -> str:
    if not isinstance(value, str):
        return ""
    return value.strip()[:max_len]


async def read_json(request: Request) -> dict:
    body = await request.body()
    if len(body) > MAX_BODY_BYTES:
        raise HTTPException(413, "Слишком большой запрос")
    try:
        data = json.loads(body or b"{}")
    except ValueError:
        raise HTTPException(400, "Некорректный JSON")
    if not isinstance(data, dict):
        raise HTTPException(400, "Некорректный JSON")
    return data


def as_dict(value) -> dict:
    return value if isinstance(value, dict) else {}


def as_list(value) -> list:
    return value if isinstance(value, list) else []


def get_case(case_id, lang) -> dict:
    case = CASES.get(case_id if isinstance(case_id, str) else DEFAULT_CASE_ID) or CASES[DEFAULT_CASE_ID]
    return case["en"] if lang == "en" else case["ru"]


def is_uuid(value) -> bool:
    try:
        UUID(str(value))
        return True
    except ValueError:
        return False


# ── PASSWORDS ───────────────────────────────────────
def _pbkdf2(password: str, salt: str) -> str:
    return hashlib.pbkdf2_hmac("sha256", password.encode(), salt.encode(), PBKDF2_ITERATIONS).hex()


async def hash_password(password: str, salt: str = None) -> tuple:
    if salt is None:
        salt = secrets.token_hex(16)
    return await run_in_threadpool(_pbkdf2, password, salt), salt


async def verify_password(password: str, stored_hash, salt) -> bool:
    if not stored_hash or not salt:
        # всё равно тратим время на хеш, чтобы по задержке нельзя было понять, есть ли аккаунт
        await run_in_threadpool(_pbkdf2, password, "0" * 32)
        return False
    calc = await run_in_threadpool(_pbkdf2, password, salt)
    return hmac.compare_digest(calc, stored_hash)


# ── STUDENT SESSIONS ────────────────────────────────
# Токен: s1.<student_id>.<expires_unix>.<hmac>. Подписан ключом сервера, подделать нельзя.
def make_student_token(student_id: str) -> str:
    payload = f"s1.{student_id}.{int(time.time()) + STUDENT_SESSION_TTL}"
    sig = _b64(hmac.new(SESSION_KEY, payload.encode(), hashlib.sha256).digest())
    return f"{payload}.{sig}"


def parse_student_token(token: str):
    parts = token.split(".")
    if len(parts) != 4 or parts[0] != "s1":
        return None
    payload = ".".join(parts[:3])
    expected = _b64(hmac.new(SESSION_KEY, payload.encode(), hashlib.sha256).digest())
    if not hmac.compare_digest(expected, parts[3]):
        return None
    try:
        if int(parts[2]) < time.time():
            return None
    except ValueError:
        return None
    return parts[1] if is_uuid(parts[1]) else None


def bearer_token(request: Request) -> str:
    header = request.headers.get("authorization", "")
    return header[7:].strip() if header.startswith("Bearer ") else ""


async def require_student(request: Request) -> dict:
    """Проверяет студенческий токен и возвращает запись студента."""
    student_id = parse_student_token(bearer_token(request))
    if not student_id:
        raise HTTPException(401, "Войдите заново")
    async with httpx.AsyncClient(timeout=10) as client:
        resp = await client.get(
            sb("students"),
            headers=supabase_headers(),
            params={"id": f"eq.{student_id}", "is_active": "eq.true",
                    "select": "id,organization_id,last_name,first_name,phone"},
        )
    rows = resp.json() if resp.status_code == 200 else []
    if not rows:
        raise HTTPException(401, "Войдите заново")
    return rows[0]


def student_session_response(student: dict, existing: bool) -> dict:
    return {
        "student_id": student["id"],
        "name": f"{student['last_name']} {student['first_name']}",
        "phone": student.get("phone", ""),
        "existing": existing,
        "token": make_student_token(student["id"]),
    }


# ── ADMIN SESSIONS ──────────────────────────────────
# В базе хранится только хеш токена: утечка таблицы не даёт войти в чужую сессию.
def admin_token_hash(token: str) -> str:
    return _b64(hashlib.sha256(token.encode()).digest())


async def require_admin(request: Request) -> dict:
    """Validates the Authorization: Bearer <token> header and returns the admin record.
    Raises 401 if missing/invalid/expired."""
    token = bearer_token(request)
    if not token or token.startswith("s1."):
        raise HTTPException(401, "Требуется вход преподавателя")
    async with httpx.AsyncClient(timeout=10) as client:
        resp = await client.get(
            sb("admins"),
            headers=supabase_headers(),
            params={"session_token": f"eq.{admin_token_hash(token)}", "is_active": "eq.true"},
        )
    admins = resp.json() if resp.status_code == 200 else []
    if not admins:
        raise HTTPException(401, "Сессия недействительна, войдите заново")
    admin = admins[0]
    expires_raw = admin.get("session_expires_at")
    if not expires_raw:
        raise HTTPException(401, "Сессия недействительна, войдите заново")
    expires_at = datetime.fromisoformat(expires_raw.replace("Z", "+00:00"))
    if expires_at.tzinfo is None:
        expires_at = expires_at.replace(tzinfo=timezone.utc)
    if datetime.now(timezone.utc) > expires_at:
        raise HTTPException(401, "Сессия истекла, войдите заново")
    return admin


async def new_admin_session(client: httpx.AsyncClient, admin_id) -> str:
    token = secrets.token_urlsafe(32)
    expires_at = (datetime.now(timezone.utc) + ADMIN_SESSION_TTL).isoformat()
    await client.patch(
        sb("admins"),
        headers=supabase_headers(),
        params={"id": f"eq.{admin_id}"},
        json={"session_token": admin_token_hash(token), "session_expires_at": expires_at},
    )
    return token


# ── HEALTH ──────────────────────────────────────────
@app.get("/")
@app.head("/")
def root():
    return {"status": "ok", "service": "Patient Simulator API"}


@app.get("/health")
@app.head("/health")
def health():
    return {"status": "ok"}


# ── AI CHAT (patient role-play) ─────────────────────
@app.post("/api/chat")
@limiter.limit("30/minute")
async def chat_proxy(request: Request):
    """Отвечает за пациента. Промпт, модель и лимиты задаёт сервер, а не браузер."""
    if not GROQ_KEY:
        raise HTTPException(500, "API key not configured")
    await require_student(request)
    data = await read_json(request)
    case = get_case(data.get("case_id"), data.get("lang"))

    raw_messages = as_list(data.get("messages"))
    if not raw_messages or len(raw_messages) > MAX_CHAT_MESSAGES:
        raise HTTPException(400, "Некорректная история диалога")
    messages = [{"role": "system", "content": case["system_prompt"]}]
    for m in raw_messages:
        m = as_dict(m)
        role, content = m.get("role"), m.get("content")
        if role not in ("user", "assistant") or not isinstance(content, str):
            raise HTTPException(400, "Некорректная история диалога")
        messages.append({"role": role, "content": content[:MAX_CHAT_MESSAGE_LEN]})

    async with httpx.AsyncClient(timeout=30) as client:
        response = await client.post(
            GROQ_URL,
            headers={"Authorization": f"Bearer {GROQ_KEY}", "Content-Type": "application/json"},
            json={
                "model": CHAT_MODEL,
                "messages": messages,
                "temperature": 0.4,
                "max_completion_tokens": 2048,
            },
        )
    if response.status_code != 200:
        raise HTTPException(502, "Сервис ИИ недоступен")
    try:
        reply = response.json()["choices"][0]["message"]["content"]
    except (KeyError, IndexError, TypeError, ValueError):
        raise HTTPException(502, "Сервис ИИ недоступен")
    return {"choices": [{"message": {"role": "assistant", "content": reply}}]}


# ── TELEGRAM VERIFICATION ───────────────────────────
# Неудачные попытки ввода кода по номеру (в памяти процесса; сервис работает в одном экземпляре).
VERIFY_MAX_FAILS = 5
VERIFY_FAIL_WINDOW = 15 * 60
_verify_failures: dict = {}


def _recent_failures(phone: str) -> list:
    now = time.time()
    fails = [t for t in _verify_failures.get(phone, []) if now - t < VERIFY_FAIL_WINDOW]
    _verify_failures[phone] = fails
    return fails


@app.post("/api/telegram-webhook")
async def telegram_webhook(request: Request):
    if not TELEGRAM_BOT_TOKEN:
        return {"ok": True}
    got = request.headers.get("x-telegram-bot-api-secret-token", "")
    if not hmac.compare_digest(got, TELEGRAM_WEBHOOK_SECRET):
        raise HTTPException(403, "Forbidden")
    update = await read_json(request)
    message = as_dict(update.get("message"))
    chat = as_dict(message.get("chat"))
    sender = as_dict(message.get("from"))
    chat_id = chat.get("id")
    username = chat.get("username", "")
    text = message.get("text", "")
    contact = message.get("contact")
    if not chat_id:
        return {"ok": True}

    async with httpx.AsyncClient(timeout=10) as client:
        if contact:
            contact = as_dict(contact)
            # Принимаем только собственный номер отправителя, а не пересланный чужой контакт.
            if not contact.get("user_id") or contact.get("user_id") != sender.get("id"):
                await client.post(
                    f"{TELEGRAM_API}/sendMessage",
                    json={"chat_id": chat_id, "text": "Отправьте, пожалуйста, свой номер кнопкой «📱 Отправить номер телефона»."},
                )
                return {"ok": True}
            phone = normalize_phone_str(contact.get("phone_number", ""))
            await client.post(
                sb("telegram_links"),
                headers=supabase_headers(Prefer="resolution=merge-duplicates"),
                params={"on_conflict": "phone"},
                json={"phone": phone, "chat_id": chat_id, "telegram_username": username},
            )
            await client.post(
                f"{TELEGRAM_API}/sendMessage",
                json={"chat_id": chat_id, "text": "Готово! Номер привязан ✅ Теперь вернитесь на сайт и нажмите «Получить код»."},
            )
        elif text == "/start":
            keyboard = {
                "keyboard": [[{"text": "📱 Отправить номер телефона", "request_contact": True}]],
                "resize_keyboard": True,
                "one_time_keyboard": True,
            }
            await client.post(
                f"{TELEGRAM_API}/sendMessage",
                json={
                    "chat_id": chat_id,
                    "text": "Здравствуйте! Это бот подтверждения номера для «Симулятора пациента».\n\nНажмите кнопку ниже, чтобы поделиться номером телефона.",
                    "reply_markup": keyboard,
                },
            )
        else:
            await client.post(
                f"{TELEGRAM_API}/sendMessage",
                json={"chat_id": chat_id, "text": "Отправьте /start чтобы начать."},
            )
    return {"ok": True}


@app.post("/api/telegram-send-code")
@limiter.limit("3/minute")
async def telegram_send_code(request: Request):
    if not TELEGRAM_BOT_TOKEN:
        raise HTTPException(500, "Telegram бот не настроен")
    data = await read_json(request)
    phone = normalize_phone_str(data.get("phone", ""))
    if not UZ_PHONE_REGEX.match(phone):
        raise HTTPException(400, "Неверный формат номера")

    async with httpx.AsyncClient(timeout=10) as client:
        link_resp = await client.get(
            sb("telegram_links"), headers=supabase_headers(), params={"phone": f"eq.{phone}"}
        )
        links = link_resp.json() if link_resp.status_code == 200 else []
        if not links:
            raise HTTPException(404, "Сначала напишите боту /start и поделитесь номером в Telegram")
        chat_id = links[0]["chat_id"]

        # Действует только последний выданный код.
        await client.delete(
            sb("telegram_verifications"),
            headers=supabase_headers(),
            params={"phone": f"eq.{phone}", "verified": "eq.false"},
        )
        code = f"{secrets.randbelow(10**6):06d}"
        expires_at = (datetime.now(timezone.utc) + timedelta(minutes=10)).isoformat()
        await client.post(
            sb("telegram_verifications"),
            headers=supabase_headers(),
            json={"phone": phone, "code": code, "expires_at": expires_at},
        )
        send_resp = await client.post(
            f"{TELEGRAM_API}/sendMessage",
            json={"chat_id": chat_id, "text": f"Ваш код подтверждения: {code}\n\nДействителен 10 минут."},
        )
        if send_resp.status_code != 200:
            raise HTTPException(502, "Не удалось отправить код в Telegram")

    return {"ok": True}


@app.post("/api/telegram-verify-code")
@limiter.limit("10/minute")
async def telegram_verify_code(request: Request):
    data = await read_json(request)
    phone = normalize_phone_str(data.get("phone", ""))
    code = clean_str(data.get("code"), 6)
    if not UZ_PHONE_REGEX.match(phone):
        raise HTTPException(400, "Неверный формат номера")
    if len(_recent_failures(phone)) >= VERIFY_MAX_FAILS:
        raise HTTPException(429, "Слишком много попыток. Запросите новый код позже")
    if not CODE_REGEX.match(code):
        raise HTTPException(400, "Неверный код")

    async with httpx.AsyncClient(timeout=10) as client:
        resp = await client.get(
            sb("telegram_verifications"),
            headers=supabase_headers(),
            params={"phone": f"eq.{phone}", "verified": "eq.false",
                    "order": "created_at.desc", "limit": "1"},
        )
        rows = resp.json() if resp.status_code == 200 else []
        row = rows[0] if rows else None
        if not row or not hmac.compare_digest(str(row.get("code", "")), code):
            fails = _recent_failures(phone)
            fails.append(time.time())
            if len(fails) >= VERIFY_MAX_FAILS:
                await client.delete(
                    sb("telegram_verifications"),
                    headers=supabase_headers(),
                    params={"phone": f"eq.{phone}", "verified": "eq.false"},
                )
            raise HTTPException(400, "Неверный код")

        expires_at = datetime.fromisoformat(row["expires_at"].replace("Z", "+00:00"))
        if expires_at.tzinfo is None:
            expires_at = expires_at.replace(tzinfo=timezone.utc)
        if expires_at < datetime.now(timezone.utc):
            raise HTTPException(400, "Код истёк, запросите новый")

        await client.patch(
            sb("telegram_verifications"),
            headers=supabase_headers(),
            params={"id": f"eq.{row['id']}"},
            json={"verified": True, "verified_at": datetime.now(timezone.utc).isoformat()},
        )
    _verify_failures.pop(phone, None)
    return {"ok": True}


# ── STUDENT REGISTRATION ────────────────────────────
@app.post("/api/register")
@limiter.limit("5/minute")
async def register(request: Request):
    data = await read_json(request)
    last_name = clean_str(data.get("last_name"))
    first_name = clean_str(data.get("first_name"))
    phone = normalize_phone_str(data.get("phone", ""))
    password = data.get("password") if isinstance(data.get("password"), str) else ""
    workplace = clean_str(data.get("workplace"), 200)
    region = clean_str(data.get("region"))
    city = clean_str(data.get("city"))
    org_slug = clean_str(data.get("org_slug")) or DEFAULT_ORG_SLUG

    # Validate fields
    if not last_name or not first_name:
        raise HTTPException(400, "Введите фамилию и имя")
    if not UZ_PHONE_REGEX.match(phone):
        raise HTTPException(400, "Неверный формат номера. Пример: +998901234567")
    if len(password) < 6:
        raise HTTPException(400, "Пароль минимум 6 символов")
    if len(password) > 200:
        raise HTTPException(400, "Пароль слишком длинный")
    if not ORG_SLUG_REGEX.match(org_slug):
        raise HTTPException(404, "Организация не найдена или неактивна")

    async with httpx.AsyncClient(timeout=10) as client:
        # Get organization
        org_resp = await client.get(
            sb("organizations"),
            headers=supabase_headers(),
            params={"slug": f"eq.{org_slug}", "is_active": "eq.true"},
        )
        orgs = org_resp.json() if org_resp.status_code == 200 else []
        if not orgs:
            raise HTTPException(404, "Организация не найдена или неактивна")
        org = orgs[0]

        # Check subscription
        if org.get("subscription_end"):
            end = datetime.fromisoformat(org["subscription_end"].replace("Z", "+00:00"))
            if end.tzinfo is None:
                end = end.replace(tzinfo=timezone.utc)
            if end < datetime.now(timezone.utc):
                raise HTTPException(403, "Подписка организации истекла")

        # Check student limit
        count_resp = await client.get(
            sb("students"),
            headers=supabase_headers(Prefer="count=exact", Range="0-0"),
            params={"organization_id": f"eq.{org['id']}", "is_active": "eq.true", "select": "id"},
        )
        count = int(count_resp.headers.get("content-range", "0/0").split("/")[-1] or 0)
        max_students = org.get("max_students") or 30
        if count >= max_students:
            raise HTTPException(403, f"Достигнут лимит студентов ({max_students}). Обратитесь к администратору.")

        # Check if phone already registered
        existing = await client.get(
            sb("students"), headers=supabase_headers(), params={"phone": f"eq.{phone}", "select": "id"}
        )
        if existing.status_code != 200 or existing.json():
            raise HTTPException(409, "Этот номер уже зарегистрирован. Войдите вместо регистрации.")

        pwd_hash, salt = await hash_password(password)

        # Create student
        create_resp = await client.post(
            sb("students"),
            headers=supabase_headers(),
            json={
                "organization_id": org["id"],
                "last_name": last_name,
                "first_name": first_name,
                "phone": phone,
                "password_hash": pwd_hash,
                "password_salt": salt,
                "workplace": workplace,
                "region": region,
                "city": city,
            },
        )
        if create_resp.status_code not in (200, 201):
            raise HTTPException(500, "Не удалось создать аккаунт")
        student = create_resp.json()[0]
        return student_session_response(student, existing=False)


# ── LOGIN ────────────────────────────────────────────
@app.post("/api/login")
@limiter.limit("10/minute")
async def login(request: Request):
    data = await read_json(request)
    phone = normalize_phone_str(data.get("phone", ""))
    password = data.get("password") if isinstance(data.get("password"), str) else ""

    if not UZ_PHONE_REGEX.match(phone):
        raise HTTPException(400, "Неверный формат номера")
    if not password or len(password) > 200:
        raise HTTPException(401, "Неверный номер или пароль")

    async with httpx.AsyncClient(timeout=10) as client:
        existing = await client.get(
            sb("students"),
            headers=supabase_headers(),
            params={"phone": f"eq.{phone}", "is_active": "eq.true"},
        )
    students = existing.json() if existing.status_code == 200 else []
    student = students[0] if students else {}

    # Одинаковый ответ для «нет такого номера» и «неверный пароль».
    if not await verify_password(password, student.get("password_hash"), student.get("password_salt")):
        raise HTTPException(401, "Неверный номер или пароль")
    return student_session_response(student, existing=True)


# ── LAB TESTS / WORKPLACE SEARCH ─────────────────────
def search_term(q: str) -> str:
    # убираем символы-шаблоны PostgREST/SQL, чтобы поиск был буквальным
    return re.sub(r"[*%_\\]", "", (q or "").strip())[:MAX_FIELD_LEN]


def clamp_limit(limit: int) -> int:
    return max(1, min(int(limit), 20))


@app.get("/api/lab-search")
@limiter.limit("60/minute")
async def lab_search(request: Request, q: str = "", limit: int = 8):
    term, limit = search_term(q), clamp_limit(limit)
    if len(term) < 2:
        return []
    base = {"is_active": "eq.true", "limit": str(limit),
            "select": "id,name,aliases,category", "order": "name"}
    async with httpx.AsyncClient(timeout=10) as client:
        # Search by name
        resp = await client.get(
            sb("lab_tests"), headers=supabase_headers(), params={**base, "name": f"ilike.*{term}*"}
        )
        results = resp.json() if resp.status_code == 200 else []

        # Also search aliases if not enough results
        if len(results) < limit:
            resp2 = await client.get(
                sb("lab_tests"), headers=supabase_headers(), params={**base, "aliases": f"ilike.*{term}*"}
            )
            aliases_results = resp2.json() if resp2.status_code == 200 else []
            # Merge and deduplicate
            existing_ids = {r["id"] for r in results}
            for r in aliases_results:
                if r["id"] not in existing_ids:
                    results.append(r)
                    existing_ids.add(r["id"])

    return results[:limit]


@app.get("/api/workplace-search")
@limiter.limit("60/minute")
async def workplace_search(request: Request, q: str = "", limit: int = 8):
    term, limit = search_term(q), clamp_limit(limit)
    if len(term) < 2:
        return []
    async with httpx.AsyncClient(timeout=10) as client:
        resp = await client.get(
            sb("workplaces"),
            headers=supabase_headers(),
            params={"is_active": "eq.true", "name": f"ilike.*{term}*", "limit": str(limit),
                    "select": "id,name,region,category", "order": "name"},
        )
        results = resp.json() if resp.status_code == 200 else []
    return results[:limit]


# ── FINISH ATTEMPT: EVALUATE + SAVE (new 5-block exam flow) ─
EVALUATOR_SYSTEMS = {
"ru": """Ты — опытный клинический преподаватель медицинского вуза. Разбираешь работу студента по клиническому кейсу, который прошёл через 5 этапов: сбор анамнеза, физикальный осмотр, предварительный диагноз, назначение анализов, финальный диагноз и план лечения.

ПРАВИЛЬНЫЙ ДИАГНОЗ И ОБОСНОВАНИЕ ты получишь в данных кейса ниже.

Разбери работу студента и верни ТОЛЬКО валидный JSON без каких-либо пояснений до или после, строго в следующем формате:

{
  "positive_points": [<массив строк — что сделано правильно, конкретно, со ссылкой на этап>],
  "negative_points": [<массив строк — что пропущено или сделано неверно, конкретно>]
}

Правила:
- НЕ выставляй никаких баллов, процентов или числовых оценок. Только содержательный разбор.
- positive_points и negative_points должны быть конкретными и объяснять ЗА ЧТО именно (не общими фразами).
- Каждый пункт — отдельная строка, 1 предложение.
- Опирайся ТОЛЬКО на данные этого кейса. Не добавляй общие рекомендации, не относящиеся к нему.
- НЕ оценивай орфографию и грамматику — только клиническое содержание.
- Если этап не пройден студентом (пустой) — упомяни это в negative_points.
- Отвечай на русском языке.""",
"en": """You are an experienced clinical instructor at a medical school. You are reviewing a student's work on a clinical case that went through 5 stages: history taking, physical examination, preliminary diagnosis, ordering labs/investigations, final diagnosis and treatment plan.

You will receive the CORRECT DIAGNOSIS AND RATIONALE in the case data below.

Review the student's work and return ONLY valid JSON with no explanation before or after, strictly in the following format:

{
  "positive_points": [<array of strings — what was done correctly, specific, referencing the stage>],
  "negative_points": [<array of strings — what was missed or done incorrectly, specific>]
}

Rules:
- Do NOT assign any scores, percentages, or numeric grades. Only substantive review.
- positive_points and negative_points must be specific and explain EXACTLY WHY (not generic phrases).
- Each point is a separate string, 1 sentence.
- Base your review ONLY on this case's data. Do not add general recommendations unrelated to it.
- Do NOT evaluate spelling or grammar — only clinical content.
- If a stage was not completed by the student (empty) — mention this in negative_points.
- Respond entirely in English."""
}


@app.post("/api/finish-attempt")
@limiter.limit("6/minute")
async def finish_attempt(request: Request):
    if not GROQ_KEY:
        raise HTTPException(500, "API key not configured")
    student = await require_student(request)
    data = await read_json(request)
    lang = data.get("lang", "ru")
    if lang not in EVALUATOR_SYSTEMS:
        lang = "ru"
    case = get_case(data.get("case_id"), lang)
    # Название и эталон кейса берутся с сервера, а не из запроса.
    case_title = case["title"]
    case_context = case["case_context"]
    blocks = as_dict(data.get("blocks"))
    try:
        duration_seconds = max(0, min(int(data.get("duration_seconds") or 0), 24 * 3600))
    except (TypeError, ValueError):
        duration_seconds = 0

    empty_stage_text = {"ru": "(пусто, студент не успел)", "en": "(empty, student did not complete)"}[lang]
    nothing_selected_text = {"ru": "(ничего не выбрано)", "en": "(nothing selected)"}[lang]
    nothing_ordered_text = {"ru": "(ничего не назначено)", "en": "(nothing ordered)"}[lang]
    not_specified_text = {"ru": "(не указан)", "en": "(not specified)"}[lang]

    def fmt_transcript(block):
        msgs = as_list(as_dict(block).get("transcript"))
        return "\n".join(
            f"{as_dict(m).get('role', '?')}: {as_dict(m).get('text', '')}" for m in msgs
        ) or empty_stage_text

    def fmt_items(block, empty_text):
        items = [str(i) for i in as_list(as_dict(block).get("ordered"))]
        return ", ".join(items) if items else empty_text

    def text_of(block, key):
        value = as_dict(block).get(key)
        return value if isinstance(value, str) and value else not_specified_text

    anamnesis = blocks.get("anamnesis", {})
    exam = blocks.get("exam", {})
    prelim = blocks.get("preliminary_diagnosis", {})
    labs = blocks.get("labs", {})
    final = as_dict(blocks.get("final", {}))

    if lang == "en":
        prompt = f"""CASE DATA:
{case_context}

═══ STAGE 1: HISTORY TAKING ═══
{fmt_transcript(anamnesis)}

═══ STAGE 2: PHYSICAL EXAMINATION (selected items) ═══
{fmt_items(exam, nothing_selected_text)}

═══ STAGE 3: PRELIMINARY DIAGNOSIS ═══
{text_of(prelim, 'text')}

═══ STAGE 4: ORDERED LABS/INVESTIGATIONS ═══
{fmt_items(labs, nothing_ordered_text)}

═══ STAGE 5: FINAL DIAGNOSIS AND TREATMENT PLAN ═══
Diagnosis: {text_of(final, 'diagnosis')}
Treatment plan: {text_of(final, 'treatment_plan')}

Evaluate the student's work across all 5 stages according to the instructions."""
    else:
        prompt = f"""ДАННЫЕ КЕЙСА:
{case_context}

═══ ЭТАП 1: СБОР АНАМНЕЗА ═══
{fmt_transcript(anamnesis)}

═══ ЭТАП 2: ФИЗИКАЛЬНЫЙ ОСМОТР (выбранные пункты осмотра) ═══
{fmt_items(exam, nothing_selected_text)}

═══ ЭТАП 3: ПРЕДВАРИТЕЛЬНЫЙ ДИАГНОЗ ═══
{text_of(prelim, 'text')}

═══ ЭТАП 4: НАЗНАЧЕННЫЕ АНАЛИЗЫ/ИССЛЕДОВАНИЯ ═══
{fmt_items(labs, nothing_ordered_text)}

═══ ЭТАП 5: ФИНАЛЬНЫЙ ДИАГНОЗ И ПЛАН ЛЕЧЕНИЯ ═══
Диагноз: {text_of(final, 'diagnosis')}
План лечения: {text_of(final, 'treatment_plan')}

Оцени работу студента по всем 5 этапам согласно инструкции."""

    async with httpx.AsyncClient(timeout=30) as client:
        groq_resp = await client.post(
            GROQ_URL,
            headers={"Authorization": f"Bearer {GROQ_KEY}", "Content-Type": "application/json"},
            json={
                "model": CHAT_MODEL,
                "messages": [
                    {"role": "system", "content": EVALUATOR_SYSTEMS[lang]},
                    {"role": "user", "content": prompt},
                ],
                "response_format": {"type": "json_object"},
                "temperature": 0.3,
            },
        )

    if groq_resp.status_code != 200:
        raise HTTPException(502, "Ошибка оценки: сервис ИИ недоступен")

    fallback_msg = {"ru": "Не удалось автоматически разобрать попытку.", "en": "Failed to automatically review the attempt."}[lang]
    try:
        raw = json.loads(groq_resp.json()["choices"][0]["message"]["content"])
        evaluation = {
            "positive_points": [str(p) for p in as_list(raw.get("positive_points"))],
            "negative_points": [str(p) for p in as_list(raw.get("negative_points"))],
        }
    except (KeyError, IndexError, TypeError, AttributeError, ValueError):
        evaluation = {"positive_points": [], "negative_points": [fallback_msg]}

    # Save to Supabase
    async with httpx.AsyncClient(timeout=10) as client:
        save_resp = await client.post(
            sb("attempts"),
            headers=supabase_headers(),
            json={
                "student_id": student["id"],
                "organization_id": student["organization_id"],
                "case_title": case_title,
                "finished_at": datetime.now(timezone.utc).isoformat(),
                "diagnosis": final.get("diagnosis") if isinstance(final.get("diagnosis"), str) else None,
                "treatment_plan": final.get("treatment_plan") if isinstance(final.get("treatment_plan"), str) else None,
                "blocks": blocks,
                "evaluation": evaluation,
                "duration_seconds": duration_seconds,
            },
        )
    saved = save_resp.json() if save_resp.status_code in (200, 201) else None
    attempt_id = saved[0]["id"] if saved else None
    return {"evaluation": evaluation, "attempt_id": attempt_id}


# ── ATTEMPT DETAIL: own attempt (student) or same organization (admin) ──
@app.get("/api/attempt-detail")
async def attempt_detail(attempt_id: UUID, request: Request):
    token = bearer_token(request)
    if token.startswith("s1."):
        student = await require_student(request)
        scope = {"student_id": f"eq.{student['id']}"}
    else:
        admin = await require_admin(request)
        scope = {"organization_id": f"eq.{admin['organization_id']}"}
    async with httpx.AsyncClient(timeout=10) as client:
        resp = await client.get(
            sb("attempts"),
            headers=supabase_headers(),
            params={"id": f"eq.{attempt_id}", "select": "*", **scope},
        )
    results = resp.json() if resp.status_code == 200 else []
    if not results:
        raise HTTPException(404, "Попытка не найдена")
    return results[0]


# ── STUDENT: PROFILE ──────────────────────────────────
@app.get("/api/student-profile")
async def get_student_profile(request: Request):
    student = await require_student(request)
    async with httpx.AsyncClient(timeout=10) as client:
        resp = await client.get(
            sb("students"),
            headers=supabase_headers(),
            params={"id": f"eq.{student['id']}",
                    "select": "id,last_name,first_name,phone,region,city,workplace"},
        )
    students = resp.json() if resp.status_code == 200 else []
    if not students:
        raise HTTPException(404, "Студент не найден")
    return students[0]


@app.put("/api/student-profile")
async def update_student_profile(request: Request):
    student = await require_student(request)
    data = await read_json(request)
    update_fields = {}
    for field in ["last_name", "first_name", "region", "city", "workplace"]:
        value = clean_str(data.get(field), 200 if field == "workplace" else MAX_FIELD_LEN)
        if value:
            update_fields[field] = value
    if not update_fields:
        raise HTTPException(400, "Нет данных для обновления")
    async with httpx.AsyncClient(timeout=10) as client:
        resp = await client.patch(
            sb("students"),
            headers=supabase_headers(),
            params={"id": f"eq.{student['id']}"},
            json=update_fields,
        )
    if resp.status_code not in (200, 204):
        raise HTTPException(502, "Не удалось обновить профиль")
    result = resp.json() if resp.text else [update_fields]
    return result[0] if result else update_fields


# ── STUDENT: OWN HISTORY ─────────────────────────────
@app.get("/api/student-history")
async def student_history(request: Request):
    student = await require_student(request)
    async with httpx.AsyncClient(timeout=10) as client:
        resp = await client.get(
            sb("attempts"),
            headers=supabase_headers(),
            params={"student_id": f"eq.{student['id']}", "order": "finished_at.desc",
                    "select": "id,case_title,diagnosis,finished_at,duration_seconds"},
        )
    attempts = resp.json() if resp.status_code == 200 else []
    total_seconds = sum(a.get("duration_seconds") or 0 for a in attempts)
    total_hours = round(total_seconds / 3600, 1) if total_seconds else 0
    return {
        "attempts": attempts,
        "stats": {
            "cases_completed": len(attempts),
            "total_practice_hours": total_hours,
        },
    }


# ── ADMIN / INSTRUCTOR AUTH ───────────────────────────
@app.post("/api/admin-register")
@limiter.limit("5/minute")
async def admin_register(request: Request):
    if not ALLOW_ADMIN_REGISTRATION:
        raise HTTPException(403, "Регистрация преподавателей закрыта. Обратитесь к владельцу системы.")
    data = await read_json(request)
    password = data.get("password") if isinstance(data.get("password"), str) else ""
    full_name = clean_str(data.get("full_name"), 200)
    org_slug = clean_str(data.get("org_slug")) or DEFAULT_ORG_SLUG
    phone = normalize_phone_str(data.get("phone", ""))

    if len(password) < 6 or len(password) > 200:
        raise HTTPException(400, "Пароль минимум 6 символов")
    if not UZ_PHONE_REGEX.match(phone):
        raise HTTPException(400, "Неверный формат номера")
    if phone not in ADMIN_ALLOWED_PHONES:
        raise HTTPException(403, "Регистрация преподавателя недоступна для этого номера")
    if not ORG_SLUG_REGEX.match(org_slug):
        raise HTTPException(404, "Организация не найдена")

    async with httpx.AsyncClient(timeout=10) as client:
        existing = await client.get(
            sb("admins"), headers=supabase_headers(), params={"phone": f"eq.{phone}", "select": "id"}
        )
        if existing.status_code != 200 or existing.json():
            raise HTTPException(409, "Этот номер уже зарегистрирован")

        org_resp = await client.get(
            sb("organizations"),
            headers=supabase_headers(),
            params={"slug": f"eq.{org_slug}", "is_active": "eq.true"},
        )
        orgs = org_resp.json() if org_resp.status_code == 200 else []
        if not orgs:
            raise HTTPException(404, "Организация не найдена")
        organization_id = orgs[0]["id"]

        pwd_hash, salt = await hash_password(password)
        token = secrets.token_urlsafe(32)
        expires_at = (datetime.now(timezone.utc) + ADMIN_SESSION_TTL).isoformat()

        resp = await client.post(
            sb("admins"),
            headers=supabase_headers(),
            json={
                "organization_id": organization_id,
                "username": phone,
                "password_hash": pwd_hash,
                "password_salt": salt,
                "full_name": full_name,
                "phone": phone,
                "session_token": admin_token_hash(token),
                "session_expires_at": expires_at,
            },
        )
    if resp.status_code not in (200, 201):
        raise HTTPException(500, "Не удалось создать аккаунт")

    created = resp.json()[0]
    return {"admin_id": created["id"], "phone": phone, "full_name": full_name, "organization_id": organization_id, "token": token}


@app.post("/api/admin-login")
@limiter.limit("10/minute")
async def admin_login(request: Request):
    data = await read_json(request)
    password = data.get("password") if isinstance(data.get("password"), str) else ""
    phone = normalize_phone_str(data.get("phone", ""))
    if not UZ_PHONE_REGEX.match(phone) or not password or len(password) > 200:
        raise HTTPException(401, "Неверный номер или пароль")

    async with httpx.AsyncClient(timeout=10) as client:
        resp = await client.get(
            sb("admins"),
            headers=supabase_headers(),
            params={"phone": f"eq.{phone}", "is_active": "eq.true"},
        )
        admins = resp.json() if resp.status_code == 200 else []
        admin = admins[0] if admins else {}
        if not await verify_password(password, admin.get("password_hash"), admin.get("password_salt")):
            raise HTTPException(401, "Неверный номер или пароль")
        token = await new_admin_session(client, admin["id"])

    return {
        "admin_id": admin["id"],
        "phone": admin["phone"],
        "full_name": admin.get("full_name", ""),
        "organization_id": admin["organization_id"],
        "token": token,
    }


@app.post("/api/admin-logout")
async def admin_logout(request: Request):
    admin = await require_admin(request)
    async with httpx.AsyncClient(timeout=10) as client:
        await client.patch(
            sb("admins"),
            headers=supabase_headers(),
            params={"id": f"eq.{admin['id']}"},
            json={"session_token": None, "session_expires_at": None},
        )
    return {"ok": True}


@app.get("/api/admin/students")
async def admin_students(request: Request, organization_id: UUID = None):
    admin = await require_admin(request)
    if organization_id and str(admin["organization_id"]) != str(organization_id):
        raise HTTPException(403, "Нет доступа к этой организации")
    org_id = admin["organization_id"]

    async with httpx.AsyncClient(timeout=10) as client:
        students_resp = await client.get(
            sb("students"),
            headers=supabase_headers(),
            params={"organization_id": f"eq.{org_id}",
                    "select": "id,first_name,last_name,phone,workplace", "order": "last_name"},
        )
        students = students_resp.json() if students_resp.status_code == 200 else []

        attempts_resp = await client.get(
            sb("attempts"),
            headers=supabase_headers(),
            params={"organization_id": f"eq.{org_id}", "select": "student_id"},
        )
        attempts = attempts_resp.json() if attempts_resp.status_code == 200 else []

    counts_by_student = {}
    for a in attempts:
        sid = a.get("student_id")
        counts_by_student[sid] = counts_by_student.get(sid, 0) + 1

    return [
        {
            "id": s["id"],
            "name": f"{s.get('last_name', '')} {s.get('first_name', '')}".strip(),
            "phone": s.get("phone"),
            "workplace": s.get("workplace"),
            "cases_completed": counts_by_student.get(s["id"], 0),
        }
        for s in students
    ]


@app.get("/api/admin/student-attempts")
async def admin_student_attempts(student_id: UUID, request: Request):
    admin = await require_admin(request)

    async with httpx.AsyncClient(timeout=10) as client:
        student_resp = await client.get(
            sb("students"),
            headers=supabase_headers(),
            params={"id": f"eq.{student_id}", "select": "organization_id"},
        )
        students = student_resp.json() if student_resp.status_code == 200 else []
        if not students or str(students[0]["organization_id"]) != str(admin["organization_id"]):
            raise HTTPException(403, "Нет доступа к этому студенту")

        resp = await client.get(
            sb("attempts"),
            headers=supabase_headers(),
            params={"student_id": f"eq.{student_id}", "order": "finished_at.desc",
                    "select": "id,case_title,finished_at,duration_seconds"},
        )
    return resp.json() if resp.status_code == 200 else []


# ── FEEDBACK (restricted submission, admin panel view) ───
FEEDBACK_STATUSES = {"new", "resolved"}


@app.post("/api/feedback")
@limiter.limit("10/minute")
async def submit_feedback(request: Request):
    student = await require_student(request)
    data = await read_json(request)
    message = clean_str(data.get("message"), MAX_FEEDBACK_LEN)
    page = clean_str(data.get("page"))

    if not message:
        raise HTTPException(400, "Сообщение не может быть пустым")

    async with httpx.AsyncClient(timeout=10) as client:
        resp = await client.post(
            sb("feedback"),
            headers=supabase_headers(),
            json={
                "student_id": student["id"],
                "phone": student.get("phone", ""),
                "message": message,
                "page": page,
            },
        )
    if resp.status_code not in (200, 201):
        raise HTTPException(500, "Не удалось сохранить обратную связь")
    return {"ok": True}


async def org_feedback_filter(client: httpx.AsyncClient, organization_id) -> str:
    """Фильтр отзывов: студенты своей организации плюс старые анонимные отзывы."""
    resp = await client.get(
        sb("students"),
        headers=supabase_headers(),
        params={"organization_id": f"eq.{organization_id}", "select": "id"},
    )
    ids = [s["id"] for s in (resp.json() if resp.status_code == 200 else []) if is_uuid(s.get("id"))]
    if not ids:
        return "(student_id.is.null)"
    return f"(student_id.in.({','.join(ids)}),student_id.is.null)"


@app.get("/api/feedback")
async def list_feedback(request: Request):
    admin = await require_admin(request)
    async with httpx.AsyncClient(timeout=10) as client:
        scope = await org_feedback_filter(client, admin["organization_id"])
        resp = await client.get(
            sb("feedback"),
            headers=supabase_headers(),
            params={"order": "created_at.desc", "select": "*", "or": scope},
        )
    return resp.json() if resp.status_code == 200 else []


@app.put("/api/feedback/{feedback_id}/status")
async def update_feedback_status(feedback_id: UUID, request: Request):
    admin = await require_admin(request)
    data = await read_json(request)
    status = data.get("status", "new")
    if status not in FEEDBACK_STATUSES:
        raise HTTPException(400, "Недопустимый статус")
    async with httpx.AsyncClient(timeout=10) as client:
        scope = await org_feedback_filter(client, admin["organization_id"])
        resp = await client.patch(
            sb("feedback"),
            headers=supabase_headers(),
            params={"id": f"eq.{feedback_id}", "or": scope},
            json={"status": status},
        )
    updated = resp.json() if resp.status_code == 200 and resp.text else []
    if not updated:
        raise HTTPException(404, "Отзыв не найден")
    return {"ok": True}
