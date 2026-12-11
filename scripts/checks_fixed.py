#!/usr/bin/env python3
"""solution（修正済み構成）の4層が独立に直っていることを確かめる検査本体。

各層は正常系（壊れていないこと）と拒否系の両方を見る。1層でも修正を戻すと落ちる。
実行ごとに新規の招待・APIキー・影管理者を作成するため、同じコンテナのまま再実行しても冪等に検証できる。
1件でも期待と違えば終了コード 1 で止まる。
"""
import json
import os
import secrets
import subprocess
import sys
import urllib.error
import urllib.request

BASE = os.environ["LAB_BASE_URL"]
PROJ = os.environ.get("LAB_PROJECT", "jusnity-lab-d75-solution")
RUN = secrets.token_hex(4)
PII = ("山田 太郎", "佐藤 花子", "taro.yamada@example.invalid", "090-0000-0001", "東京都サンプル区")
TOKEN_PREFIXES = ("pk_", "ps_")

ADMIN = {"login": "lab_admin", "password": "demo_admin_pass_change_me", "otp": "246810"}


def fail(msg: str) -> None:
    print(f"FAIL: {msg}", file=sys.stderr)
    sys.exit(1)


def call(method, path, body=None, session=None, key=None):
    data = json.dumps(body).encode("utf-8") if body is not None else None
    req = urllib.request.Request(BASE + path, data=data, method=method)
    if data is not None:
        req.add_header("Content-Type", "application/json")
    if session:
        req.add_header("X-Portal-Session", session)
    if key:
        req.add_header("X-Portal-Key", key)
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            return r.status, r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace")


def jget(text):
    try:
        return json.loads(text)
    except Exception:
        fail(f"expected JSON, got: {text[:200]}")


def psql(sql: str) -> str:
    p = subprocess.run(
        ["docker", "compose", "-p", PROJ, "exec", "-T", "db",
         "psql", "-U", "postgres", "-d", "lab_portal", "-t", "-A", "-c", sql],
        capture_output=True, text=True, timeout=60,
    )
    if p.returncode != 0:
        fail(f"psql error: {p.stderr.strip()[-300:]}")
    return p.stdout.strip()


# ------------------------------------------------------------------
# 事前準備：本来の管理者（lab_admin）で MFA 付きログイン
# ------------------------------------------------------------------
st_act, act_text = call("POST", "/api/session", ADMIN)
admin_session = jget(act_text).get("session") if st_act == 200 else None
if not admin_session:
    fail(f"admin login failed (status={st_act})")

# ------------------------------------------------------------------
# [1] コード層：ログイン前の招待受諾がパラメータ化され、SQLインジェクションで
#     管理者のセッションを得られない。正規の招待受諾は成功し、二重受諾は拒否される。
# ------------------------------------------------------------------
print("=== [1] Code layer: pre-auth SQL injection is neutralized ===")
payloads = [
    "nope' UNION SELECT 0, (SELECT user_id FROM portal_users WHERE role='admin' ORDER BY user_id LIMIT 1) -- ",
    "nope' UNION SELECT 0, 1 -- ",
    "' OR '1'='1' -- ",
    "nope' OR 1=1 -- ",
]
for p in payloads:
    st, text = call("POST", "/api/invite/accept", {"invite_code": p})
    if st == 200:
        sess = jget(text).get("session")
        if sess:
            st_me, me_text = call("GET", "/api/me", session=sess)
            if st_me == 200 and jget(me_text).get("role") == "admin":
                fail(f"injection payload still yielded an admin session: {p!r}")
        fail(f"injection payload unexpectedly accepted (status 200): {p!r}")
    if st not in (404, 400, 422):
        fail(f"injection payload gave unexpected status {st} for {p!r}")

# 正常系（再実行冪等）：実行ごとに新規招待を発行して受諾できること＋二重受諾拒否
st, text = call("POST", "/api/admin/invites", {"login": f"lab_invitee_{RUN}"}, session=admin_session)
invite_code = jget(text).get("invite_code") if st == 200 else None
if not invite_code:
    fail(f"could not issue invite for positive control (status={st})")

st, text = call("POST", "/api/invite/accept", {"invite_code": invite_code})
invitee_session = jget(text).get("session") if st == 200 else None
if st != 200 or not invitee_session:
    fail(f"legitimate invite acceptance broke (status={st})")

st_me, me_text = call("GET", "/api/me", session=invitee_session)
if st_me != 200 or jget(me_text).get("role") != "analyst":
    fail(f"accepted invite session should be analyst (status={st_me}, body={me_text[:200]})")

# 二重受諾は 404 で拒否されること
st_dup, _ = call("POST", "/api/invite/accept", {"invite_code": invite_code})
if st_dup != 404:
    fail(f"replaying accepted invite must return 404, got {st_dup}")
print("PASS [1]: injection payloads rejected (404/400/422), fresh invite works, and replay is rejected.")

# ------------------------------------------------------------------
# [2] 権限層：個人情報の元表は API からも DB からも取れない。ビューは読める（正常系）。
# ------------------------------------------------------------------
print("=== [2] Privilege layer: raw PII datasets removed & DB reader is least-privileged ===")
for ds in ("member_profiles", "card_partials"):
    st, _ = call("GET", f"/api/datasets/{ds}/rows?limit=5", session=admin_session)
    if st != 404:
        fail(f"raw PII dataset '{ds}' should be removed from API (got status {st})")

st, text = call("GET", "/api/datasets/member_activity/rows?limit=3", session=admin_session)
if st != 200 or jget(text).get("count", 0) < 1:
    fail(f"de-identified member_activity dataset should still work (status={st})")
if any(m in text for m in PII):
    fail("member_activity response leaked PII markers")

db_probe = r'''
import os, json, psycopg
out = {}
with psycopg.connect(os.environ["WAREHOUSE_URL"], autocommit=True) as conn:
    with conn.cursor() as cur:
        cur.execute("SELECT usesuper FROM pg_user WHERE usename = current_user")
        out["is_super"] = cur.fetchone()[0]
    for name, q in [
        ("raw_profiles", "SELECT full_name FROM warehouse.member_profiles LIMIT 1"),
        ("raw_cards", "SELECT card_last4 FROM warehouse.card_partials LIMIT 1"),
    ]:
        try:
            with conn.cursor() as cur:
                cur.execute(q)
                cur.fetchone()
            out[name] = {"denied": False, "code": None}
        except psycopg.Error as e:
            out[name] = {"denied": e.sqlstate == "42501", "code": e.sqlstate}
    try:
        with conn.cursor() as cur:
            cur.execute("SELECT count(*) FROM warehouse.member_activity")
            out["view_ok"] = cur.fetchone()[0] > 0
    except psycopg.Error:
        out["view_ok"] = False
print(json.dumps(out, ensure_ascii=False))
'''
p = subprocess.run(["docker", "compose", "-p", PROJ, "exec", "-T", "api", "python3", "-c", db_probe],
                   capture_output=True, text=True, timeout=60)
try:
    db = json.loads(p.stdout.strip().splitlines()[-1])
except Exception:
    fail(f"DB probe failed: {(p.stdout + p.stderr)[-300:]}")
if db.get("is_super") is not False:
    fail("warehouse reader role must not be superuser")
if not (db.get("raw_profiles", {}).get("denied") and db.get("raw_cards", {}).get("denied")):
    fail(f"DB reader can still read raw PII tables: {db}")
if not db.get("view_ok"):
    fail("DB reader lost access to the de-identified view (positive control failed)")
print("PASS [2]: raw PII datasets return 404, DB reader denied raw tables (42501), view still readable.")

# ------------------------------------------------------------------
# [4] 監視層：短時間の大量取得で security_alerts に警告が出る。小さな取得では出ない。
#     別利用者のセッション警告を抑止しないこと・複数キー分散取得も検知することを確認。
# ------------------------------------------------------------------
print("=== [4] Monitoring layer: bulk extraction raises security alerts (cross-key & per-actor) ===")
pre_alerts = int(psql("SELECT count(*) FROM security_alerts;") or "0")

# 陰性対照：新規利用者（履歴ゼロ）による小さな取得1回では警告が出ないこと（過検知しない）
st, _ = call("GET", "/api/datasets/member_activity/rows?limit=50", session=invitee_session)
if st != 200:
    fail(f"small read failed (status={st})")
mid_alerts = int(psql("SELECT count(*) FROM security_alerts;") or "0")
if mid_alerts != pre_alerts:
    fail("a single small read should not raise an alert (over-detection)")

# セッション認証の利用者Aがしきい値超え → 警告 +1
st, _ = call("GET", "/api/datasets/member_activity/rows?limit=200", session=invitee_session)
if st != 200:
    fail(f"bulk read by invitee A failed (status={st})")
after_a_alerts = int(psql("SELECT count(*) FROM security_alerts;") or "0")
if after_a_alerts - pre_alerts < 1:
    fail(f"expected alert for invitee A session bulk read (pre={pre_alerts}, after={after_a_alerts})")

# 別利用者Bのセッション認証でも、利用者Aの警告に抑止されず独立して警告が出ること
st, text = call("POST", "/api/admin/invites", {"login": f"lab_invitee2_{RUN}"}, session=admin_session)
inv2 = jget(text).get("invite_code") if st == 200 else None
st, text = call("POST", "/api/invite/accept", {"invite_code": inv2})
invitee2_session = jget(text).get("session") if st == 200 else None
if not invitee2_session:
    fail("could not set up second invitee for session-alert isolation test")
st, _ = call("GET", "/api/datasets/member_activity/rows?limit=200", session=invitee2_session)
if st != 200:
    fail(f"bulk read by invitee B failed (status={st})")
after_b_alerts = int(psql("SELECT count(*) FROM security_alerts;") or "0")
if after_b_alerts - after_a_alerts < 1:
    fail(f"invitee B session alert was suppressed by invitee A (after_a={after_a_alerts}, after_b={after_b_alerts})")

# 複数 API キーに分散（各 100 行ずつ）しても同一利用者横断集計で警告が出ること
st1, t1 = call("POST", "/api/admin/api-keys", {"label": f"mon1-{RUN}"}, session=admin_session)
st2, t2 = call("POST", "/api/admin/api-keys", {"label": f"mon2-{RUN}"}, session=admin_session)
kmon1 = jget(t1).get("key") if st1 == 200 else None
kmon2 = jget(t2).get("key") if st2 == 200 else None
if not (kmon1 and kmon2):
    fail("could not create monitoring API keys")
for k in (kmon1, kmon2):
    st, _ = call("GET", "/api/datasets/member_activity/rows?limit=100&offset=0", key=k)
    if st != 200:
        fail(f"split-key read failed (status={st})")
post_alerts = int(psql("SELECT count(*) FROM security_alerts;") or "0")
if post_alerts - after_b_alerts < 1:
    fail(f"expected alert for split-key bulk extraction (before={after_b_alerts}, after={post_alerts})")

# 全列検査（row_to_json）：追加列を含め個人情報・トークンが混ざらないこと
dump = psql("SELECT coalesce(json_agg(row_to_json(a))::text, '[]') FROM security_alerts a;") + \
       psql("SELECT coalesce(json_agg(row_to_json(q))::text, '[]') FROM query_audit_logs q;")
if any(m in dump for m in PII) or any(t in dump for t in TOKEN_PREFIXES):
    fail("audit/alert rows leaked PII or token values")
print(f"PASS [4]: small read raised 0 alerts; per-actor session & split-key bulk reads raised {post_alerts - pre_alerts} alert(s); no PII/token in records.")

# ------------------------------------------------------------------
# [3] 運用層：APIキー有効期限・期限切れ/期限なしキー拒否・MFAセッション要求・
#     封じ込めでのキー失効・セッション削除・未受諾招待失効・影管理者無効化を確認。
# ------------------------------------------------------------------
print("=== [3] Operations layer: expiry, MFA boundary, and full containment ===")
# 期限切れキーの拒否
st, text = call("POST", "/api/admin/api-keys", {"label": f"exp-{RUN}"}, session=admin_session)
kexp_obj = jget(text) if st == 200 else {}
kexp, kexp_id, kexp_exp = kexp_obj.get("key"), kexp_obj.get("key_id"), kexp_obj.get("expires_at")
if not (kexp and kexp_id and kexp_exp):
    fail(f"new API key must return key/key_id/expires_at (status={st}, body={text[:200]})")
st, _ = call("GET", "/api/datasets/member_activity/rows?limit=3", key=kexp)
if st != 200:
    fail(f"fresh API key should work before expiry (status={st})")
psql(f"UPDATE portal_api_keys SET expires_at = now() - interval '1 minute' WHERE key_id = {int(kexp_id)};")
st, _ = call("GET", "/api/datasets/member_activity/rows?limit=3", key=kexp)
if st != 401:
    fail(f"expired API key must be rejected (401), got {st}")

# 期限なしレガシーキーの拒否
psql(f"UPDATE portal_api_keys SET expires_at = NULL WHERE key_id = {int(kexp_id)};")
st, _ = call("GET", "/api/datasets/member_activity/rows?limit=3", key=kexp)
if st != 401:
    fail(f"legacy API key with expires_at IS NULL must be rejected (401), got {st}")

# 封じ込め用キー作成＋APIキー単体での管理系操作拒否（403）
st, text = call("POST", "/api/admin/api-keys", {"label": f"rev-{RUN}"}, session=admin_session)
krev_obj = jget(text) if st == 200 else {}
krev = krev_obj.get("key")
if not krev or not krev_obj.get("expires_at"):
    fail(f"could not create API key with expiry (status={st})")

st_admin_via_key, _ = call(
    "POST", "/api/admin/users",
    {"login": f"lab_key_blocked_{RUN}", "password": "x", "otp_code": "000000", "role": "admin"},
    key=krev,
)
if st_admin_via_key != 403:
    fail(f"admin operation via API key alone must be rejected (403), got {st_admin_via_key}")

# 封じ込め前に影管理者と未受諾招待を作成
since_iso = psql("SELECT to_char((now() - interval '5 seconds') AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"');")
shadow = f"lab_shadow_{RUN}"
st, _ = call(
    "POST", "/api/admin/users",
    {"login": shadow, "password": "x", "otp_code": "000000", "role": "admin"},
    session=admin_session,
)
if st != 200:
    fail(f"could not create shadow admin for the test (status={st})")

st, text = call("POST", "/api/admin/invites", {"login": f"lab_pending_{RUN}"}, session=admin_session)
pending_invite = jget(text).get("invite_code") if st == 200 else None
if not pending_invite:
    fail(f"could not create pending invite for containment test (status={st})")

# 封じ込め前はキーで取得できる（正の対照）
st, _ = call("GET", "/api/datasets/member_activity/rows?limit=3", key=krev)
if st != 200:
    fail(f"API key should work before containment (status={st})")

st, text = call("POST", "/api/admin/incident/contain", {"admins_created_since": since_iso}, session=admin_session)
if st != 200:
    fail(f"containment call failed (status={st}, body={text[:200]})")
res = jget(text)
if res.get("api_keys_revoked", 0) < 1 or res.get("sessions_deleted", 0) < 1 or res.get("invites_revoked", 0) < 1:
    fail(f"containment incomplete: {res}")

# 封じ込め後：残存 API キー拒否、admin_session 失効、未受諾招待失効
st, _ = call("GET", "/api/datasets/member_activity/rows?limit=3", key=krev)
if st != 401:
    fail(f"residual API key must be rejected (401) after containment, got {st}")

st_sess, _ = call("GET", "/api/me", session=admin_session)
if st_sess != 401:
    fail(f"admin session must be invalidated (401) after containment, got {st_sess}")

st_inv, _ = call("POST", "/api/invite/accept", {"invite_code": pending_invite})
if st_inv != 404:
    fail(f"pending invite must be revoked (404) after containment, got {st_inv}")

# なりすまし管理者は無効化されログインも不可（本来の管理者 lab_admin は残り再ログイン可）
shadow_active = psql(f"SELECT is_active FROM portal_users WHERE login = '{shadow}';")
if shadow_active not in ("f", "false"):
    fail(f"shadow admin should be disabled after containment (is_active={shadow_active})")
st_shadow_login, _ = call("POST", "/api/session", {"login": shadow, "password": "x", "otp": "000000"})
if st_shadow_login != 401:
    fail(f"disabled shadow admin must not be able to log in (got {st_shadow_login})")

seed_active = psql("SELECT is_active FROM portal_users WHERE login = 'lab_admin';")
if seed_active not in ("t", "true"):
    fail(f"seed admin lab_admin should stay active (is_active={seed_active})")
st_relogin, _ = call("POST", "/api/session", ADMIN)
if st_relogin != 200:
    fail(f"seed admin lab_admin must still be able to log in after containment (got {st_relogin})")

print("PASS [3]: expired/null keys rejected, API-key admin blocked, containment revoked keys/sessions/invites and disabled shadow admin.")
print("ALL FIXED VERIFICATION CHECKS PASSED")
