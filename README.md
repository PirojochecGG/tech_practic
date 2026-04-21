# Web Security Quick Audit

Учебный проект для экспресс-проверки веб-приложений на базовые проблемы безопасности. Сервис помогает быстро получить первичную картину по сайту: как настроен транспорт, какие security headers присутствуют, как ведут себя cross-origin политики, насколько безопасно используются cookies и есть ли признаки лишнего раскрытия служебной информации.

Проект создавался как практический инструмент для обучения и демонстрации базового подхода к security audit. Его ценность в том, что он объединяет несколько типовых проверок в одном интерфейсе и показывает результат в понятном виде: с итоговым баллом, уровнем риска и деталями по каждому пункту.

## Что уже реализовано

- frontend на React + Vite;
- backend на FastAPI;
- форма для ввода URL цели;
- выбор групп проверок перед запуском;
- расчет итогового score и уровня риска;
- таблица результатов с интерпретацией найденных проблем;
- API для запуска проверки: `POST /api/v1/scan`;
- health-check endpoint: `GET /api/v1/health`.

## Что проверяет сервис

- транспортную безопасность: доступность HTTPS, редирект с HTTP на HTTPS, наличие HSTS;
- security headers: CSP, `X-Content-Type-Options`, `Referrer-Policy`, анти-фрейминг и другие защитные заголовки;
- cross-origin политики: CORS, COOP, CORP, COEP;
- cookie security: `Secure`, `HttpOnly`, `SameSite`;
- признаки избыточного раскрытия информации: `Server`, `X-Powered-By`, directory listing, доступность чувствительных путей.

## Структура проекта

- `client/` - пользовательский интерфейс на React;
- `server/` - FastAPI API и логика сканирования;
- `client/example.env` - пример конфигурации frontend;
- `server/example.env` - пример конфигурации backend.

## Запуск проекта

Для локальной работы нужно запустить backend и frontend в двух терминалах.

### Windows

#### 1. Backend

```powershell
cd server
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
Copy-Item example.env .env
uvicorn app.main:app --reload
```

Backend будет доступен по адресу `http://127.0.0.1:8000`.

#### 2. Frontend

```powershell
cd client
npm install
Copy-Item example.env .env
npm run dev
```

Frontend будет доступен по адресу `http://localhost:5173`.

### Linux

#### 1. Backend

```bash
cd server
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp example.env .env
uvicorn app.main:app --reload
```

Backend будет доступен по адресу `http://127.0.0.1:8000`.

#### 2. Frontend

```bash
cd client
npm install
cp example.env .env
npm run dev
```

Frontend будет доступен по адресу `http://localhost:5173`.

## Переменные окружения

Локальная связка по умолчанию такая:

- frontend: `http://localhost:5173`
- backend: `http://127.0.0.1:8000`

Важно, чтобы настройки в `.env` были согласованы между собой:

- в `server/.env` параметр `FRONTEND_ORIGIN` должен совпадать с адресом frontend;
- в `client/.env` параметр `VITE_API_BASE_URL` должен указывать на backend;
- по умолчанию это связка `http://localhost:5173` -> `http://127.0.0.1:8000`.

## Как работает проект

1. Пользователь вводит URL сайта в интерфейсе.
2. Frontend отправляет запрос на `POST /api/v1/scan`.
3. Backend выполняет набор выбранных проверок.
4. Результат возвращается в виде summary и списка детальных проверок.
5. Интерфейс показывает итоговый score, уровень риска и подробную таблицу результатов.

## Ограничения проекта

- это не полноценный pentest и не замена ручному аудиту;
- сервис рассчитан на быстрый первичный анализ;
- результаты нужно интерпретировать вручную, особенно для нестандартных приложений и инфраструктуры.

