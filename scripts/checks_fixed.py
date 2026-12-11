#!/usr/bin/env python3
"""solution（修正済み構成）の4層が独立に直っていることを確かめる検査本体。

各層は正常系（壊れていないこと）と拒否系の両方を見る。1層でも修正を戻すと落ちる。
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
RUN = secrets.token_hex(3)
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
# [1] コード層：ログイン前の招待受諾がパラメータ化され、SQLインジェクションで
#     管理者のセッションを得られない。正規の招待受諾は成功する（正常系）。
# ------------------------------------------------------------------
print("=== [1] Code layer: pre-auth SQL injection is neutralized ===")
payloads = [
    "nope' UNION SELECT 0, (SELECT user_id FROM portal_users WHERE role='admin' ORDER BY user_id LIMIT 1) -- ",
    "nope' UNION SELECT 0, 1 -- ",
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

# 正常系：種の招待コードは受諾できる
st, text = call("POST", "/api/invite/accept", {"invite_code": "INV-seed00000001"})
if st != 200 or not jget(text).get("session"):
    fail(f"legitimate invite acceptance broke (status={st})")
print("PASS [1]: injection payloads rejected (404/400/422) and a valid invite still works.")

# ------------------------------------------------------------------
# [2] 権限層：個人情報の元表は API からも DB からも取れない。ビューは読める（正常系）。
# ------------------------------------------------------------------
print("=== [2] Privilege layer: raw PII datasets removed & DB reader is least-privileged ===")
st_act, act_text = call("POST", "/api/session", ADMIN)
admin_session = jget(act_text).get("session") if st_act == 200 else None
if not admin_session:
    fail(f"admin login failed (status={st_act})")

for ds in ("member_profiles", "card_partials"):
    st, _ = call("GET", f"/api/datasets/{ds}/rows?limit=5", session=admin_session)
    if st != 404:
        fail(f"raw PII dataset '{ds}' should be removed from API (got status {st})")

st, text = call("GET", "/api/datasets/member_activity/rows?limit=3", session=admin_session)
if st != 200 or jget(text).get("count", 0) < 1:
    fail(f"de-identified member_activity dataset should still work (status={st})")
blob = text
if any(m in blob for m in PII):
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
    except psycopg.Error as e:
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
# ------------------------------------------------------------------
print("=== [4] Monitoring layer: bulk extraction raises a security alert ===")
st, text = call("POST", "/api/admin/api-keys", {"label": f"mon-{RUN}"}, session=admin_session)
kmon = jget(text).get("key") if st == 200 else None
if not kmon:
    fail(f"could not create monitoring API key (status={st})")

pre_alerts = int(psql("SELECT count(*) FROM security_alerts;") or "0")
# 小さな取得1回では警告が出ないこと（過検知しない）
st, _ = call("GET", "/api/datasets/member_activity/rows?limit=50", key=kmon)
if st != 200:
    fail(f"small read failed (status={st})")
mid_alerts = int(psql("SELECT count(*) FROM security_alerts;") or "0")
if mid_alerts != pre_alerts:
    fail("a single small read should not raise an alert (over-detection)")

# しきい値を超える取得
for off in (0, 200):
    st, _ = call("GET", f"/api/datasets/member_activity/rows?limit=200&offset={off}", key=kmon)
    if st != 200:
        fail(f"bulk read failed (offset={off}, status={st})")
post_alerts = int(psql("SELECT count(*) FROM security_alerts;") or "0")
if post_alerts - pre_alerts < 1:
    fail(f"expected a bulk_extraction alert after large reads (pre={pre_alerts}, post={post_alerts})")

dump = psql("SELECT coalesce(json_agg(a)::text, '[]') FROM ("
            "SELECT alert_kind, key_id, rows_in_window FROM security_alerts) a;") + \
       psql("SELECT coalesce(json_agg(q)::text, '[]') FROM ("
            "SELECT actor_user_id, key_id, dataset, row_count FROM query_audit_logs) q;")
if any(m in dump for m in PII) or any(t in dump for t in TOKEN_PREFIXES):
    fail("audit/alert rows leaked PII or token values")
print(f"PASS [4]: small read raised 0 alerts; bulk read raised {post_alerts - pre_alerts} alert(s); no PII/token in records.")

# ------------------------------------------------------------------
# [3] 運用層：封じ込めで API キーが失効し、なりすまし管理者が無効化される。
#     （監視の検査が終わってから封じ込めで全キーを失効させる）
# ------------------------------------------------------------------
print("=== [3] Operations layer: containment revokes API keys & shadow admins ===")
st, text = call("POST", "/api/admin/api-keys", {"label": f"rev-{RUN}"}, session=admin_session)
krev = jget(text).get("key") if st == 200 else None
krev_exp = jget(text).get("expires_at")
if not krev:
    fail(f"could not create API key (status={st})")
if not krev_exp:
    fail("new API key must have an expiry (expires_at)")

shadow = f"lab_shadow_{RUN}"
st, _ = call("POST", "/api/admin/users",
             {"login": shadow, "password": "x", "otp_code": "000000", "role": "admin"}, session=admin_session)
if st != 200:
    fail(f"could not create shadow admin for the test (status={st})")

# 封じ込め前はキーで取得できる（正の対照）
st, _ = call("GET", "/api/datasets/member_activity/rows?limit=3", key=krev)
if st != 200:
    fail(f"API key should work before containment (status={st})")

st, text = call("POST", "/api/admin/incident/contain", {}, session=admin_session)
if st != 200:
    fail(f"containment call failed (status={st})")
res = jget(text)
if res.get("api_keys_revoked", 0) < 1:
    fail(f"containment reported no revoked keys: {res}")

# 封じ込め後、残存キーは拒否される
st, _ = call("GET", "/api/datasets/member_activity/rows?limit=3", key=krev)
if st != 401:
    fail(f"residual API key must be rejected (401) after containment, got {st}")

# なりすまし管理者は無効化される（本来の管理者 lab_admin は残る）
shadow_active = psql(f"SELECT is_active FROM portal_users WHERE login = '{shadow}';")
if shadow_active not in ("f", "false"):
    fail(f"shadow admin should be disabled after containment (is_active={shadow_active})")
seed_active = psql("SELECT is_active FROM portal_users WHERE login = 'lab_admin';")
if seed_active not in ("t", "true"):
    fail(f"seed admin lab_admin should stay active (is_active={seed_active})")
print("PASS [3]: containment revoked keys (401 afterward) and disabled the shadow admin while keeping lab_admin.")

print("ALL FIXED VERIFICATION CHECKS PASSED")
