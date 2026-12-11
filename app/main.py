"""教材用の小さな分析ポータル（架空データ）。

solution ブランチ：4つの層を独立に修正した構成。
  [1] コード層   : 招待受諾をパラメータ化クエリにし、ログイン前のSQLインジェクションを塞ぐ
  [2] 権限層     : 個人情報の元表データセットを API から外す（DB も最小権限）
  [3] 運用層     : APIキーに有効期限を付け、封じ込めで失効・セッション削除・なりすまし管理者の無効化
  [4] 監視層     : 短時間の大量取得を security_alerts に記録する
"""
import hashlib
import os
import secrets
from datetime import date, datetime, timedelta, timezone

import psycopg
from fastapi import FastAPI, HTTPException, Request
from psycopg.rows import dict_row
from pydantic import BaseModel

SERVICE_ID = "jusnity-key-revocation-lab"
VARIANT = "hardened-solution"
DB_URL = os.environ["DATABASE_URL"]          # 分析ポータル自身の管理データ（portal_app）
WAREHOUSE_URL = os.environ["WAREHOUSE_URL"]  # 接続先データベース（lab_bi_reader）

MAX_LIMIT = 1000
API_KEY_TTL = timedelta(days=90)
SESSION_TTL = timedelta(hours=8)
ALERT_WINDOW_SECONDS = 60
ALERT_ROW_THRESHOLD = 150
SEED_ADMIN_LOGIN = "lab_admin"  # 本来の管理者（封じ込めでは無効化しない）

# 最小権限：個人情報を除いたビューだけを API のデータセットとして提供する
DATASETS = {
    "member_activity": {"table": "warehouse.member_activity", "order": "member_ref", "roles": {"admin", "analyst"}},
}

app = FastAPI(title="demo analytics portal (lab)", docs_url=None, redoc_url=None, openapi_url=None)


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
    expires_at = datetime.now(timezone.utc) + SESSION_TTL
    conn.execute(
        "INSERT INTO portal_sessions (token_hash, user_id, mfa_verified, expires_at) VALUES (%s, %s, %s, %s)",
        (sha256_hex(token), user_id, mfa_verified, expires_at),
    )
    return token


def resolve_actor(request: Request) -> dict | None:
    session_token = request.headers.get("x-portal-session")
    api_key = request.headers.get("x-portal-key")
    with portal_db() as conn:
        if session_token:
            row = conn.execute(
                "SELECT u.user_id, u.login, u.role, s.mfa_verified FROM portal_sessions s "
                "JOIN portal_users u ON u.user_id = s.user_id "
                "WHERE s.token_hash = %s AND s.expires_at > now() AND u.is_active",
                (sha256_hex(session_token),),
            ).fetchone()
            if row:
                return {**row, "via": "session", "key_id": None}
        if api_key:
            # 失効日時・有効期限（期限なしキーは拒否）・持ち主の状態を確認する
            row = conn.execute(
                "SELECT u.user_id, u.login, u.role, k.key_id FROM portal_api_keys k "
                "JOIN portal_users u ON u.user_id = k.owner_user_id "
                "WHERE k.key_hash = %s AND k.revoked_at IS NULL "
                "AND k.expires_at IS NOT NULL AND k.expires_at > now() AND u.is_active",
                (sha256_hex(api_key),),
            ).fetchone()
            if row:
                return {**row, "via": "api_key", "mfa_verified": False}
    return None


def require_actor(request: Request, admin: bool = False, require_mfa_session: bool = False) -> dict:
    actor = resolve_actor(request)
    if not actor:
        raise HTTPException(status_code=401, detail="authentication_required")
    if admin and actor["role"] != "admin":
        raise HTTPException(status_code=403, detail="admin_required")
    if require_mfa_session and (actor["via"] != "session" or not actor["mfa_verified"]):
        raise HTTPException(status_code=403, detail="mfa_session_required")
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
    with portal_db() as conn:
        # 修正：パラメータ化クエリ＋単一アトミック UPDATE で SQLi・TOCTOU 二重受諾・失効招待を防ぐ
        row = conn.execute(
            "UPDATE portal_invites SET accepted_at = now() "
            "WHERE invite_code = %s AND accepted_at IS NULL AND revoked_at IS NULL "
            "RETURNING invite_id, user_id",
            (body.invite_code,),
        ).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="invite_not_found")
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


def record_and_alert(actor: dict, name: str, row_count: int) -> None:
    with portal_db() as conn:
        conn.execute(
            "INSERT INTO query_audit_logs (actor_user_id, key_id, dataset, row_count) VALUES (%s, %s, %s, %s)",
            (actor["user_id"], actor["key_id"], name, row_count),
        )
        # 監視：直近ウィンドウ内に同一利用者が全認証手段（複数APIキー・セッション横断）で取得した合計行数を集計
        total = conn.execute(
            "SELECT coalesce(sum(row_count), 0) AS s FROM query_audit_logs "
            "WHERE actor_user_id = %s AND created_at > now() - make_interval(secs => %s)",
            (actor["user_id"], ALERT_WINDOW_SECONDS),
        ).fetchone()["s"]
        if total > ALERT_ROW_THRESHOLD:
            # 同一利用者・同一認証手段でウィンドウ内に既に警告があれば重複させない（別利用者のセッションは抑止しない）
            recent = conn.execute(
                "SELECT count(*) AS c FROM security_alerts "
                "WHERE alert_kind = 'bulk_extraction' AND actor_user_id = %s "
                "AND key_id IS NOT DISTINCT FROM %s "
                "AND created_at > now() - make_interval(secs => %s)",
                (actor["user_id"], actor["key_id"], ALERT_WINDOW_SECONDS),
            ).fetchone()["c"]
            if recent == 0:
                conn.execute(
                    "INSERT INTO security_alerts (alert_kind, actor_user_id, key_id, rows_in_window) "
                    "VALUES ('bulk_extraction', %s, %s, %s)",
                    (actor["user_id"], actor["key_id"], int(total)),
                )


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
    record_and_alert(actor, name, len(rows))
    return {"dataset": name, "offset": offset, "count": len(rows), "rows": [jsonable(r) for r in rows]}


class ApiKeyIn(BaseModel):
    label: str = "lab"


@app.post("/api/admin/api-keys")
def create_api_key(body: ApiKeyIn, request: Request):
    actor = require_actor(request, admin=True, require_mfa_session=True)
    prefix = secrets.token_hex(4)
    key = f"pk_{prefix}_{secrets.token_urlsafe(24)}"
    expires_at = datetime.now(timezone.utc) + API_KEY_TTL
    with portal_db() as conn:
        row = conn.execute(
            "INSERT INTO portal_api_keys (key_prefix, key_hash, owner_user_id, label, expires_at) "
            "VALUES (%s, %s, %s, %s, %s) RETURNING key_id, expires_at",
            (prefix, sha256_hex(key), actor["user_id"], body.label, expires_at),
        ).fetchone()
    return {"key_id": row["key_id"], "key_prefix": prefix, "key": key, "expires_at": jsonable(row)["expires_at"]}


@app.get("/api/admin/api-keys")
def list_api_keys(request: Request):
    require_actor(request, admin=True, require_mfa_session=True)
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
    require_actor(request, admin=True, require_mfa_session=True)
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
    actor = require_actor(request, admin=True, require_mfa_session=True)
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
    require_actor(request, admin=True, require_mfa_session=True)
    with portal_db() as conn:
        cur = conn.execute("UPDATE portal_users SET is_active = FALSE WHERE user_id = %s", (user_id,))
        if cur.rowcount == 0:
            raise HTTPException(status_code=404, detail="user_not_found")
    return {"user_id": user_id, "is_active": False}


class ContainIn(BaseModel):
    admins_created_since: datetime | None = None


@app.post("/api/admin/incident/contain")
def contain(body: ContainIn, request: Request):
    """侵害が疑われるときの封じ込め。
    solution では API キーの失効・全セッション削除・未受諾招待の失効・なりすまし期間に追加された管理者の無効化を行う。
    """
    require_actor(request, admin=True, require_mfa_session=True)
    since = body.admins_created_since
    if since is not None and since.tzinfo is None:
        since = since.replace(tzinfo=timezone.utc)
    with portal_db() as conn:
        keys_revoked = conn.execute(
            "UPDATE portal_api_keys SET revoked_at = now() WHERE revoked_at IS NULL"
        ).rowcount
        sessions = conn.execute("DELETE FROM portal_sessions").rowcount
        invites_revoked = conn.execute(
            "UPDATE portal_invites SET revoked_at = now() "
            "WHERE accepted_at IS NULL AND revoked_at IS NULL"
        ).rowcount
        if since is not None:
            admins_disabled = conn.execute(
                "UPDATE portal_users SET is_active = FALSE "
                "WHERE role = 'admin' AND login <> %s AND created_at >= %s AND is_active",
                (SEED_ADMIN_LOGIN, since),
            ).rowcount
        else:
            admins_disabled = conn.execute(
                "UPDATE portal_users SET is_active = FALSE "
                "WHERE role = 'admin' AND login <> %s AND is_active",
                (SEED_ADMIN_LOGIN,),
            ).rowcount
    return {
        "api_keys_revoked": keys_revoked,
        "sessions_deleted": sessions,
        "invites_revoked": invites_revoked,
        "admins_disabled": admins_disabled,
    }
