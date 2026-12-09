# Patient Simulator — Backend

FastAPI-сервер симулятора. Хранит ключи (Groq, Supabase, Telegram) только на сервере, отвечает за пациента в чате, оценивает попытки и работает с базой.

## Деплой

Сервис работает на Render из этого репозитория с **Root Directory = `api`**. Команды:

- Build: `pip install -r requirements.txt`
- Start: `uvicorn main:app --host 0.0.0.0 --port $PORT`

## Переменные окружения

| Переменная | Обязательна | Что это |
|---|---|---|
| `GROQ_API_KEY` | да | Ключ Groq для чата с пациентом и оценки |
| `SUPABASE_URL` | да | Адрес проекта Supabase |
| `SUPABASE_SERVICE_KEY` | да | Сервисный ключ Supabase |
| `TELEGRAM_BOT_TOKEN` | нет | Бот подтверждения номера |
| `SESSION_SECRET` | нет | Ключ подписи студенческих сессий. Если не задан, выводится из `SUPABASE_SERVICE_KEY`. Смена ключа завершает все сессии студентов |
| `ALLOW_ADMIN_REGISTRATION` | нет | `1` временно открывает регистрацию преподавателей (только для номеров из `ADMIN_ALLOWED_PHONES`). После регистрации переменную нужно удалить |

## Как устроена защита

- **Студенты.** Вход и регистрация возвращают подписанный токен (12 часов). Все запросы студента идут с `Authorization: Bearer <token>`; `student_id` из запроса сервер не принимает.
- **Преподаватели.** Токен сессии (30 дней) хранится в базе только в виде хеша. Выход (`/api/admin-logout`) завершает сессию на сервере.
- **Кейсы.** Промпт пациента, правильный диагноз и ключевые пункты лежат в `cases.py` и в браузер не попадают. Модель и лимиты ответа задаёт сервер.
- **Telegram.** Вебхук принимает только запросы с секретом, который сервер сам регистрирует в Telegram при запуске, и только собственный номер отправителя.
- **База.** Все значения передаются в Supabase как параметры запроса, а не вставляются в URL строкой. Скрипт `sql/enable_rls.sql` включает RLS как дополнительную защиту.

## Локальный запуск

```bash
cd api
pip install -r requirements.txt
GROQ_API_KEY=... SUPABASE_URL=... SUPABASE_SERVICE_KEY=... uvicorn main:app --reload
```

## Тесты

```bash
cd api
pip install -r requirements-dev.txt
python -m pytest -q tests
```

Тесты подменяют Supabase, Groq и Telegram и запускаются в GitHub Actions на каждый PR.
