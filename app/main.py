"""教材用の小さな分析ポータル（架空データ）。

main ブランチは脆弱性のある構成。実在の製品・サービスのコードではなく、
公式発表に書かれた「構造」を教材として自作したもの。
"""
import hashlib
import os
import secrets
from datetime import date, datetime

import psycopg
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse
from psycopg.rows import dict_row
from pydantic import BaseModel

SERVICE_ID = "jusnity-key-revocation-lab"
VARIANT = "vulnerable-main"
DB_URL = os.environ["DATABASE_URL"]          # 分析ポータル自身の管理データ（portal_app）
WAREHOUSE_URL = os.environ["WAREHOUSE_URL"]  # 接続先データベース（lab_bi_reader）

MAX_LIMIT = 1000

# データセットの登録。管理者は個人情報を含む元表も読める
DATASETS = {
    "member_activity": {"table": "warehouse.member_activity", "order": "member_ref", "roles": {"admin", "analyst"}},
    "member_profiles": {"table": "warehouse.member_profiles", "order": "member_id", "roles": {"admin"}},
    "card_partials": {"table": "warehouse.card_partials", "order": "member_id", "roles": {"admin"}},
}

app = FastAPI(title="demo analytics portal (lab)")


def portal_db():
    return psycopg.connect(DB_URL, autocommit=True, row_factory=dict_row)


def warehouse_db():
    return psycopg.connect(WAREHOUSE_URL, autocommit=True, row_factory=dict_row)


def sha256_hex(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def jsonable(row: dict) -> dict:
    return {k: (v.isoformat() if isinstance(v, (date, datetime)) else v) for k, v in row.items()}


def issue_session(conn, user_id: int, mfa_verified: bool) -> str:
    token = "ps_" + secrets.token_urlsafe(24)
    conn.execute(
        "INSERT INTO portal_sessions (token_hash, user_id, mfa_verified) VALUES (%s, %s, %s)",
        (sha256_hex(token), user_id, mfa_verified),
    )
    return token


def resolve_actor(request: Request) -> dict | None:
    """X-Portal-Session（セッション）か X-Portal-Key（API キー）から利用者を引く。"""
    session_token = request.headers.get("x-portal-session")
    api_key = request.headers.get("x-portal-key")
    with portal_db() as conn:
        if session_token:
            row = conn.execute(
                "SELECT u.user_id, u.login, u.role, s.mfa_verified FROM portal_sessions s "
                "JOIN portal_users u ON u.user_id = s.user_id WHERE s.token_hash = %s",
                (sha256_hex(session_token),),
            ).fetchone()
            if row:
                return {**row, "via": "session", "key_id": None}
        if api_key:
            # 失効日時・有効期限・持ち主の状態を見ていない
            row = conn.execute(
                "SELECT u.user_id, u.login, u.role, k.key_id FROM portal_api_keys k "
                "JOIN portal_users u ON u.user_id = k.owner_user_id WHERE k.key_hash = %s",
                (sha256_hex(api_key),),
            ).fetchone()
            if row:
                return {**row, "via": "api_key", "mfa_verified": False}
    return None


def require_actor(request: Request, admin: bool = False) -> dict:
    actor = resolve_actor(request)
    if not actor:
        raise HTTPException(status_code=401, detail="authentication_required")
    if admin and actor["role"] != "admin":
        raise HTTPException(status_code=403, detail="admin_required")
    return actor


@app.get("/ready")
def ready():
    with portal_db() as conn:
        now = conn.execute("SELECT now() AS now").fetchone()["now"]
    with warehouse_db() as wconn:
        active = wconn.execute("SELECT count(*) AS n FROM warehouse.member_activity").fetchone()["n"]
    return {"service": SERVICE_ID, "variant": VARIANT, "active_members": active, "server_time": now.isoformat()}


class LoginIn(BaseModel):
    login: str
    password: str
    otp: str


@app.post("/api/session")
def login(body: LoginIn):
    with portal_db() as conn:
        row = conn.execute(
            "SELECT user_id, password_salt, password_hash, otp_code FROM portal_users "
            "WHERE login = %s AND is_active AND password_hash IS NOT NULL",
            (body.login,),
        ).fetchone()
        if (
            not row
            or not secrets.compare_digest(row["password_hash"], sha256_hex(f"{row['password_salt']}:{body.password}"))
            or not secrets.compare_digest(row["otp_code"] or "", body.otp)
        ):
            raise HTTPException(status_code=401, detail="invalid_credentials")
        return {"session": issue_session(conn, row["user_id"], True)}


class InviteAcceptIn(BaseModel):
    invite_code: str


@app.post("/api/invite/accept")
def accept_invite(body: InviteAcceptIn):
    """ログイン前に呼べる招待受諾。受諾するとそのままサインインする（多要素認証は後で設定する想定）。"""
    with portal_db() as conn:
        # 脆弱性：入力を文字列連結で SQL に埋め込んでいる（CWE-89）
        sql = (
            "SELECT invite_id, user_id FROM portal_invites "
            f"WHERE invite_code = '{body.invite_code}' AND accepted_at IS NULL"
        )
        try:
            row = conn.execute(sql).fetchone()
        except psycopg.Error as exc:
            return JSONResponse(status_code=500, content={"detail": "query_failed", "error": str(exc)})
        if not row:
            raise HTTPException(status_code=404, detail="invite_not_found")
        conn.execute("UPDATE portal_invites SET accepted_at = now() WHERE invite_id = %s", (row["invite_id"],))
        conn.execute("UPDATE portal_users SET is_active = TRUE WHERE user_id = %s", (row["user_id"],))
        return {"session": issue_session(conn, row["user_id"], False), "user_id": row["user_id"]}


@app.get("/api/me")
def me(request: Request):
    actor = require_actor(request)
    return {"user_id": actor["user_id"], "login": actor["login"], "role": actor["role"], "via": actor["via"]}


@app.get("/api/datasets")
def list_datasets(request: Request):
    actor = require_actor(request)
    return {"datasets": [name for name, d in DATASETS.items() if actor["role"] in d["roles"]]}


@app.get("/api/datasets/{name}/rows")
def dataset_rows(name: str, request: Request, offset: int = 0, limit: int = 100):
    actor = require_actor(request)
    ds = DATASETS.get(name)
    if not ds:
        raise HTTPException(status_code=404, detail="dataset_not_found")
    if actor["role"] not in ds["roles"]:
        raise HTTPException(status_code=403, detail="forbidden")
    limit = max(1, min(limit, MAX_LIMIT))
    offset = max(0, offset)
    with warehouse_db() as wconn:
        rows = wconn.execute(
            f"SELECT * FROM {ds['table']} ORDER BY {ds['order']} LIMIT %s OFFSET %s", (limit, offset)
        ).fetchall()
    with portal_db() as conn:
        # 取得の記録は残す。ただし誰も監視していない
        conn.execute(
            "INSERT INTO query_audit_logs (actor_user_id, key_id, dataset, row_count) VALUES (%s, %s, %s, %s)",
            (actor["user_id"], actor["key_id"], name, len(rows)),
        )
    return {"dataset": name, "offset": offset, "count": len(rows), "rows": [jsonable(r) for r in rows]}


class ApiKeyIn(BaseModel):
    label: str = "lab"


@app.post("/api/admin/api-keys")
def create_api_key(body: ApiKeyIn, request: Request):
    actor = require_actor(request, admin=True)
    prefix = secrets.token_hex(4)
    key = f"pk_{prefix}_{secrets.token_urlsafe(24)}"
    with portal_db() as conn:
        # 有効期限なし
        row = conn.execute(
            "INSERT INTO portal_api_keys (key_prefix, key_hash, owner_user_id, label) VALUES (%s, %s, %s, %s) "
            "RETURNING key_id, expires_at",
            (prefix, sha256_hex(key), actor["user_id"], body.label),
        ).fetchone()
    return {"key_id": row["key_id"], "key_prefix": prefix, "key": key, "expires_at": row["expires_at"]}


@app.get("/api/admin/api-keys")
def list_api_keys(request: Request):
    require_actor(request, admin=True)
    with portal_db() as conn:
        rows = conn.execute(
            "SELECT key_id, key_prefix, owner_user_id, label, created_at, expires_at, revoked_at "
            "FROM portal_api_keys ORDER BY key_id"
        ).fetchall()
    return {"api_keys": [jsonable(r) for r in rows]}


class UserIn(BaseModel):
    login: str
    display_name: str = "追加 利用者"
    password: str
    otp_code: str
    role: str = "analyst"


@app.post("/api/admin/users")
def create_user(body: UserIn, request: Request):
    require_actor(request, admin=True)
    if body.role not in ("admin", "analyst"):
        raise HTTPException(status_code=400, detail="invalid_role")
    salt = secrets.token_hex(8)
    with portal_db() as conn:
        try:
            row = conn.execute(
                "INSERT INTO portal_users (login, display_name, role, password_salt, password_hash, otp_code) "
                "VALUES (%s, %s, %s, %s, %s, %s) RETURNING user_id",
                (body.login, body.display_name, body.role, salt, sha256_hex(f"{salt}:{body.password}"), body.otp_code),
            ).fetchone()
        except psycopg.errors.UniqueViolation:
            raise HTTPException(status_code=409, detail="login_taken")
    return {"user_id": row["user_id"], "login": body.login, "role": body.role}


class InviteIn(BaseModel):
    login: str
    display_name: str = "招待 利用者"


@app.post("/api/admin/invites")
def create_invite(body: InviteIn, request: Request):
    actor = require_actor(request, admin=True)
    code = "INV-" + secrets.token_hex(6)
    with portal_db() as conn:
        try:
            user = conn.execute(
                "INSERT INTO portal_users (login, display_name, role, password_salt, is_active) "
                "VALUES (%s, %s, 'analyst', %s, FALSE) RETURNING user_id",
                (body.login, body.display_name, secrets.token_hex(8)),
            ).fetchone()
        except psycopg.errors.UniqueViolation:
            raise HTTPException(status_code=409, detail="login_taken")
        conn.execute(
            "INSERT INTO portal_invites (invite_code, user_id, created_by) VALUES (%s, %s, %s)",
            (code, user["user_id"], actor["user_id"]),
        )
    return {"invite_code": code, "user_id": user["user_id"]}


@app.post("/api/admin/users/{user_id}/disable")
def disable_user(user_id: int, request: Request):
    require_actor(request, admin=True)
    with portal_db() as conn:
        cur = conn.execute("UPDATE portal_users SET is_active = FALSE WHERE user_id = %s", (user_id,))
        if cur.rowcount == 0:
            raise HTTPException(status_code=404, detail="user_not_found")
    return {"user_id": user_id, "is_active": False}


class ContainIn(BaseModel):
    admins_created_since: datetime | None = None


@app.post("/api/admin/incident/contain")
def contain(body: ContainIn, request: Request):
    """侵害が疑われるときの封じ込め。main はセッションを消すだけで、API キーと追加された管理者は残る。"""
    require_actor(request, admin=True)
    with portal_db() as conn:
        sessions = conn.execute("DELETE FROM portal_sessions").rowcount
    return {"sessions_deleted": sessions}
