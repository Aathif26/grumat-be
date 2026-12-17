# grumat-be

Backend for **grumat** — Personal Study Management Platform, built with Python, FastAPI, SQLAlchemy 2.x (`asyncpg`), PostgreSQL, and Alembic using a modular monolith architecture.

## Project Structure

```text
grumat-be/
├── alembic/                 # Alembic async database migrations
│   ├── versions/            # Generated migration scripts
│   └── env.py               # Async migration runner wired to Base.metadata
├── alembic.ini              # Alembic configuration (no hardcoded credentials)
├── app/
│   ├── main.py              # FastAPI application factory & instance
│   ├── core/                # Settings, security (Argon2id/JWT), authorization, exceptions
│   ├── db/                  # SQLAlchemy Base, model registry & async session management
│   ├── api/                 # Central API router, shared deps & versioned endpoints (/api/v1)
│   ├── modules/             # Domain modules (auth, users, etc.)
│   └── common/              # Shared response schemas & email service abstraction
├── tests/                   # Async pytest suite
├── docker-compose.yml       # Local PostgreSQL service
├── .env.example             # Environment variable template
├── .gitignore
└── pyproject.toml           # Dependencies & Ruff/Pytest configuration
```

## Authentication Architecture

- **No RBAC / Single-User Workspace**: Every account represents an individual `grumat` user. There are no admin/teacher/student roles.
- **Separated Responsibilities**:
  - **Authentication** (`app/core/security.py`, `app/modules/auth/`): Verifies credentials, issues short-lived JWT access tokens (`15 min`), manages opaque refresh token sessions (`7 days`) in `HttpOnly` cookies, and handles password recovery.
  - **Authorization** (`app/core/authorization.py`): Domain modules enforce single-user ownership by querying with both `resource_id` and `current_user.id` and guarding with `assert_owner(...)`.
- **Token Strategy**:
  - **Access Token**: Stateless HS256 JWT (`sub`, `iat`, `exp`, `jti`, `type="access"`), sent in `Authorization: Bearer <token>`.
  - **Refresh Token**: Cryptographically random opaque token stored only as a SHA-256 hash in `auth_sessions` and delivered via an `HttpOnly`, `SameSite=lax` cookie scoped to `/api/v1/auth` (`Secure=true` in production).
  - **Rotation & Reuse Detection**: `/api/v1/auth/refresh` uses PostgreSQL `SELECT ... FOR UPDATE` row locking to serialize concurrent refreshes, rotates the session within the same `token_family_id`, and revokes the entire token family if a previously rotated/revoked token is replayed.

## Database Models

- **`users`**: `id` (UUID PK), `email` (unique + case-insensitive unique index `uq_users_email_lower`), `password_hash` (Argon2id), `is_active`, `is_email_verified`, `created_at`, `updated_at`.
- **`user_profiles`**: `id` (UUID PK), `user_id` (unique FK → `users.id` `ON DELETE CASCADE`), `full_name`, `created_at`, `updated_at`.
- **`auth_sessions`**: `id` (UUID PK), `user_id` (FK → `users.id` `ON DELETE CASCADE`), `token_hash` (SHA-256, unique), `token_family_id` (UUID), `expires_at`, `revoked_at`, `replaced_by_session_id` (FK → `auth_sessions.id` `ON DELETE SET NULL`), `created_at`, `last_used_at`.
- **`password_reset_tokens`**: `id` (UUID PK), `user_id` (FK → `users.id` `ON DELETE CASCADE`), `token_hash` (SHA-256, unique), `expires_at`, `used_at`, `created_at`.

## API Endpoints (`/api/v1`)

| Method | Endpoint | Auth | Description |
| :--- | :--- | :--- | :--- |
| `GET` | `/health` & `/api/v1/health` | Public | Application & database health status |
| `GET` | `/api/v1/health/db` | Public | PostgreSQL connectivity check |
| `POST` | `/api/v1/auth/register` | Public | Register account, create profile & return immediate token pair |
| `POST` | `/api/v1/auth/login` | Public | Authenticate user, return access token & set `HttpOnly` refresh cookie |
| `POST` | `/api/v1/auth/refresh` | Cookie + Origin | Rotate refresh cookie & issue new access token |
| `POST` | `/api/v1/auth/logout` | Cookie + Origin | Revoke current refresh session & clear cookie |
| `POST` | `/api/v1/auth/logout-all` | Bearer JWT + Origin | Revoke all active refresh sessions for current user |
| `POST` | `/api/v1/auth/forgot-password` | Public | Initiate password reset (generic 200 response) |
| `POST` | `/api/v1/auth/reset-password` | Public | Verify reset token, update password & revoke all sessions |
| `GET` | `/api/v1/users/me` | Bearer JWT | Get current authenticated user & profile |
| `PATCH` | `/api/v1/users/me` | Bearer JWT | Update current user's `full_name` |

## Environment Variables

Copy `.env.example` to `.env` and configure:

| Variable | Default / Example | Description |
| :--- | :--- | :--- |
| `APP_NAME` | `grumat` | Application title |
| `APP_ENV` | `development` | `development`, `staging`, `production`, or `test` |
| `DEBUG` | `true` | Must be `false` in production |
| `LOG_LEVEL` | `INFO` | Logging level |
| `API_V1_PREFIX` | `/api/v1` | API v1 prefix |
| `CORS_ORIGINS` | `http://localhost:3000` | Comma-separated allowed frontend origins |
| `DATABASE_URL` | `postgresql+asyncpg://...` | Async PostgreSQL connection string |
| `SECRET_KEY` | *(required, ≥32 chars in prod)* | JWT signing secret |
| `JWT_ALGORITHM` | `HS256` | `HS256`, `HS384`, or `HS512` |
| `ACCESS_TOKEN_EXPIRE_MINUTES` | `15` | Access JWT lifetime in minutes |
| `REFRESH_TOKEN_EXPIRE_DAYS` | `7` | Refresh session lifetime in days |
| `REFRESH_COOKIE_NAME` | `grumat_refresh_token` | `HttpOnly` refresh cookie name |
| `REFRESH_COOKIE_SAMESITE` | `lax` | `lax`, `strict`, or `none` |
| `PASSWORD_RESET_TOKEN_EXPIRE_MINUTES` | `30` | Password reset token lifetime in minutes |
| `FRONTEND_URL` | `http://localhost:3000` | Frontend base URL for reset links |
| `EMAIL_BACKEND` | `dev` | `dev` (in-memory) or `noop` |

## Getting Started (Windows PowerShell)

### 1. Create and activate the virtual environment

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
```

*(If PowerShell blocks script execution, run `Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass` first.)*

### 2. Install dependencies

```powershell
python -m pip install --upgrade pip
pip install -e ".[dev]"
```

### 3. Configure environment variables

```powershell
Copy-Item .env.example .env
```

Update `.env` with your local PostgreSQL password and a secure `SECRET_KEY`.

### 4. Start PostgreSQL with Docker Compose

```powershell
docker compose up -d
docker compose ps
```

### 5. Apply database migrations

```powershell
alembic upgrade head
```

### 6. Run the FastAPI backend

```powershell
uvicorn app.main:app --reload
```

Once running:
- **App health check**: `http://127.0.0.1:8000/api/v1/health`
- **Database health check**: `http://127.0.0.1:8000/api/v1/health/db`
- **Swagger UI (OpenAPI)**: `http://127.0.0.1:8000/docs`
- **ReDoc**: `http://127.0.0.1:8000/redoc`

## Database Migrations (Alembic)

Alembic is configured for asynchronous PostgreSQL migrations using `DATABASE_URL` from `.env` and `Base.metadata` (via `app/db/registry.py`).

```powershell
# Generate a new migration (review before applying)
alembic revision --autogenerate -m "description"

# Apply all pending migrations
alembic upgrade head

# Check the current applied revision
alembic current

# View migration history
alembic history

# Roll back the most recent migration
alembic downgrade -1
```

## Running Tests & Quality Checks

```powershell
# Lint check
ruff check app tests

# Format check
ruff format --check app tests

# Run full test suite
pytest -v
```

## Frontend Integration Instructions (Next.js)

1. **Access Token Storage**: Keep the short-lived `access_token` in memory (React state/context), **never** in `localStorage` or `sessionStorage`.
2. **Refresh Cookie Credentials**: On `/api/v1/auth/login`, `/api/v1/auth/refresh`, `/api/v1/auth/logout`, and `/api/v1/auth/logout-all`, send requests with `credentials: "include"` (`withCredentials: true` in Axios) so the browser sends/receives the `HttpOnly` refresh cookie.
3. **CORS & Origins**: Ensure the frontend origin (e.g., `http://localhost:3000`) is listed in `CORS_ORIGINS`. Cookie-based endpoints (`/refresh`, `/logout`, `/logout-all`) validate `Origin`/`Referer` against `CORS_ORIGINS`.
4. **Silent Refresh**: When an API call returns `401` (`invalid_token`), call `POST /api/v1/auth/refresh` with `credentials: "include"` to obtain a fresh `access_token` and retry the original request once; if refresh returns `401`, redirect the user to `/login`.
