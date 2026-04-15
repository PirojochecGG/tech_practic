# Web Security Quick Audit

Проект предназначен для быстрой учебной проверки веб-приложения на базовые проблемы безопасности.  
Сервис анализирует транспортную защиту, заголовки безопасности, cross-origin политики, настройки cookies и признаки лишнего раскрытия служебной информации.

## Что делает проект

- принимает URL сайта через веб-интерфейс;
- отправляет запрос на backend и запускает набор проверок;
- показывает итоговый балл, уровень риска и подробную таблицу результатов;
- позволяет включать и отключать группы проверок через галочки в интерфейсе.

## Структура

- `server` — backend на FastAPI;
- `client` — frontend на React + Vite.

## Быстрый запуск

### 1. Backend

Перейдите в папку `server`:

```powershell
cd server
```

Создайте и активируйте виртуальное окружение:

```powershell
python -m venv .venv
.venv\Scripts\activate
```

Установите зависимости:

```powershell
pip install -r requirements.txt
```

Создайте `.env` на основе `example.env` и при необходимости измените значения.

Запустите сервер:

```powershell
uvicorn app.main:app --reload
```

Backend будет доступен по адресу `http://127.0.0.1:8000`.

### 2. Frontend

В новом терминале перейдите в папку `client`:

```powershell
cd client
```

Установите зависимости:

```powershell
npm install
```

Создайте `.env` на основе `example.env`.

Запустите frontend:

```powershell
npm run dev
```

Frontend будет доступен по адресу `http://localhost:5173`.

## Что нужно проверить перед запуском

- в `server/.env` параметр `FRONTEND_ORIGIN` должен совпадать с адресом фронтенда;
- в `client/.env` параметр `VITE_API_BASE_URL` должен указывать на backend;
- backend и frontend должны быть запущены одновременно.
