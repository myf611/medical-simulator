# AI Patient Simulator

Тренажёр для медицинского обучения с ИИ-пациентом.

## Структура репозитория

| Папка | Что внутри | Где работает |
|-------|-----------|--------------|
| `/` (корень) | Фронтенд: статические страницы `index.html` (вход и кабинет), `exam.html` (кейс), `admin.html` (преподаватель), `images/` | GitHub Pages |
| `api/` | Бэкенд на FastAPI (`main.py`): регистрация и вход, чат с ИИ, Telegram, поиск; ключи хранит только сервер | Render |

Раньше бэкенд лежал в отдельном репозитории `medical-simulator-api`. История его коммитов сохранена в `api/`.

## Деплой бэкенда

В настройках сервиса на Render укажите:

- Repository: `medical-simulator`
- **Root Directory: `api`**
- Start command: `uvicorn main:app --host 0.0.0.0 --port $PORT` (также записан в `api/Procfile`)

Переменные окружения задаются только в Render и не хранятся в репозитории. Список — в [`api/README.md`](api/README.md).

## Локальный запуск бэкенда

```bash
cd api
pip install -r requirements.txt
GROQ_API_KEY=your_key uvicorn main:app --reload
```

Сервер запустится на http://localhost:8000
