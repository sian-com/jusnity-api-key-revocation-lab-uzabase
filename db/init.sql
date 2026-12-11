-- 教材用の初期化スクリプト（すべて架空データ。実在の人物・会社・サービスとは関係ありません）
-- lab_portal データベースには2つのまとまりがある。
--   public スキーマ   : 分析ポータル自身の管理データ（利用者・招待・セッション・API キー・取得記録・警告）
--   warehouse スキーマ : 分析ポータルが「接続先データベース」として読む会員データ

CREATE ROLE portal_app LOGIN PASSWORD 'portal_app_demo_pass';
CREATE ROLE lab_bi_reader LOGIN PASSWORD 'lab_bi_reader_demo_pass';

-- ------------------------------------------------------------------
-- 分析ポータルの管理データ
-- ------------------------------------------------------------------
CREATE TABLE portal_users (
    user_id       serial PRIMARY KEY,
    login         text UNIQUE NOT NULL,
    display_name  text NOT NULL,
    role          text NOT NULL CHECK (role IN ('admin', 'analyst')),
    password_salt text NOT NULL,
    password_hash text,
    otp_code      text,            -- 教材用の固定ワンタイムコード（本物の TOTP の代わり）
    is_active     boolean NOT NULL DEFAULT TRUE,
    created_at    timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE portal_invites (
    invite_id   serial PRIMARY KEY,
    invite_code text UNIQUE NOT NULL,
    user_id     integer NOT NULL REFERENCES portal_users(user_id),
    created_by  integer REFERENCES portal_users(user_id),
    created_at  timestamptz NOT NULL DEFAULT now(),
    accepted_at timestamptz,
    revoked_at  timestamptz
);

CREATE TABLE portal_sessions (
    session_id   serial PRIMARY KEY,
    token_hash   text UNIQUE NOT NULL,
    user_id      integer NOT NULL REFERENCES portal_users(user_id),
    mfa_verified boolean NOT NULL,
    created_at   timestamptz NOT NULL DEFAULT now(),
    expires_at   timestamptz NOT NULL DEFAULT (now() + interval '8 hours')
);

CREATE TABLE portal_api_keys (
    key_id        serial PRIMARY KEY,
    key_prefix    text UNIQUE NOT NULL,
    key_hash      text UNIQUE NOT NULL,
    owner_user_id integer NOT NULL REFERENCES portal_users(user_id),
    label         text,
    created_at    timestamptz NOT NULL DEFAULT now(),
    expires_at    timestamptz,
    revoked_at    timestamptz
);

-- 取得の記録（誰が・どの API キーで・どのデータを・何行）。solution では直近ウィンドウの合計を監視する
CREATE TABLE query_audit_logs (
    log_id        bigserial PRIMARY KEY,
    actor_user_id integer,
    key_id        integer,
    dataset       text NOT NULL,
    row_count     integer NOT NULL,
    created_at    timestamptz NOT NULL DEFAULT now()
);

-- 大量取得などの警告を書く表（solution ではしきい値超えの取得で追記する）
CREATE TABLE security_alerts (
    alert_id       serial PRIMARY KEY,
    alert_kind     text NOT NULL,
    actor_user_id  integer,
    key_id         integer,
    rows_in_window integer,
    created_at     timestamptz NOT NULL DEFAULT now()
);

-- 正規の管理者と分析担当（パスワードは教材用。sha256(salt:password) の簡易ハッシュ）
INSERT INTO portal_users (login, display_name, role, password_salt, password_hash, otp_code, created_at) VALUES
  ('lab_admin', '管理者 デモ', 'admin', 'lab-salt-admin',
   encode(sha256(convert_to('lab-salt-admin:demo_admin_pass_change_me', 'UTF8')), 'hex'), '246810', now() - interval '400 days'),
  ('lab_analyst', '分析 デモ', 'analyst', 'lab-salt-analyst',
   encode(sha256(convert_to('lab-salt-analyst:demo_analyst_pass_change_me', 'UTF8')), 'hex'), '135791', now() - interval '300 days');

-- 未受諾の招待（受諾するとパスワード未設定のまま分析担当としてサインインできる）
INSERT INTO portal_users (login, display_name, role, password_salt, is_active, created_at)
VALUES ('lab_new_analyst', '新任 デモ', 'analyst', 'lab-salt-new', FALSE, now() - interval '3 days');
INSERT INTO portal_invites (invite_code, user_id, created_by, created_at)
SELECT 'INV-seed00000001', u.user_id, 1, now() - interval '3 days' FROM portal_users u WHERE u.login = 'lab_new_analyst';

-- ------------------------------------------------------------------
-- 接続先データベース（会員データ。すべて架空）
-- ------------------------------------------------------------------
CREATE SCHEMA warehouse;

CREATE TABLE warehouse.member_profiles (
    member_id         integer PRIMARY KEY,
    full_name         text NOT NULL,
    email             text NOT NULL,
    birth_date        date,
    phone             text,
    postal_address    text,
    employer          text,
    job_level         text NOT NULL,
    plan              text NOT NULL,
    region            text NOT NULL,
    articles_read_30d integer NOT NULL,
    status            text NOT NULL CHECK (status IN ('active', 'withdrawn')),
    withdrawn_at      date
);

INSERT INTO warehouse.member_profiles VALUES
  (1, '山田 太郎', 'taro.yamada@example.invalid', '1990-04-01', '090-0000-0001', '東京都サンプル区1-1-1', 'サンプル商事', '部長', 'premium', '東京都', 42, 'active', NULL),
  (2, '佐藤 花子', 'hanako.sato@example.invalid', '1988-09-12', '090-0000-0002', '東京都サンプル区2-2-2', 'デモ工業', '課長', 'standard', '東京都', 17, 'active', NULL),
  (3, '鈴木 一郎', 'ichiro.suzuki@example.invalid', '1979-01-23', '090-0000-0003', '東京都サンプル区3-3-3', 'テスト物産', '一般社員', 'standard', '東京都', 0, 'withdrawn', '2024-03-31');

INSERT INTO warehouse.member_profiles
SELECT i,
       'サンプル 会員' || lpad(i::text, 4, '0'),
       'member' || lpad(i::text, 4, '0') || '@example.invalid',
       date '1970-01-01' + (i * 37),
       '090-0000-00' || lpad((i % 100)::text, 2, '0'),
       '東京都サンプル区' || i || '-1',
       'サンプル企業' || (i % 20),
       (ARRAY['経営者・役員', '部長', '課長', '係長・主任', '一般社員', '専門職', 'その他'])[1 + i % 7],
       CASE WHEN i % 3 = 0 THEN 'premium' ELSE 'standard' END,
       (ARRAY['東京都', '大阪府', '愛知県', '福岡県', '北海道'])[1 + i % 5],
       (i * 7) % 50,
       CASE WHEN i % 9 = 0 THEN 'withdrawn' ELSE 'active' END,
       CASE WHEN i % 9 = 0 THEN date '2023-01-01' + i ELSE NULL END
FROM generate_series(4, 360) AS g(i);

CREATE TABLE warehouse.card_partials (
    member_id   integer PRIMARY KEY REFERENCES warehouse.member_profiles(member_id),
    card_holder text NOT NULL,
    card_exp    text NOT NULL,
    card_last4  text NOT NULL
);
INSERT INTO warehouse.card_partials
SELECT member_id,
       CASE member_id WHEN 1 THEN 'TARO YAMADA' WHEN 2 THEN 'HANAKO SATO' ELSE 'SAMPLE MEMBER ' || member_id END,
       lpad((1 + member_id % 12)::text, 2, '0') || '/29',
       lpad((member_id % 10000)::text, 4, '0')
FROM warehouse.member_profiles;

-- 個人情報を除いた分析用ビュー（一般の業務で使う想定）
CREATE VIEW warehouse.member_activity AS
SELECT 'M' || lpad(member_id::text, 5, '0') AS member_ref,
       plan, region, job_level, articles_read_30d
FROM warehouse.member_profiles
WHERE status = 'active';

-- ------------------------------------------------------------------
-- 権限
-- ------------------------------------------------------------------
-- 最小権限：アプリ用ロールには表ごとの必要最小限の権限のみ付与する（監査・警告表は追記専用）
GRANT SELECT, INSERT, UPDATE ON portal_users, portal_invites, portal_api_keys TO portal_app;
GRANT SELECT, INSERT, DELETE ON portal_sessions TO portal_app;
GRANT SELECT, INSERT ON query_audit_logs, security_alerts TO portal_app;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO portal_app;

-- 最小権限：接続用ロールは個人情報を除いたビューだけを読める。
-- 個人情報の元表（member_profiles）とカード情報の一部（card_partials）への SELECT は与えない。
-- ビューは所有者（postgres）の権限で実行されるため、元表の SELECT が無くてもビューは読める。
GRANT USAGE ON SCHEMA warehouse TO lab_bi_reader;
GRANT SELECT ON warehouse.member_activity TO lab_bi_reader;
