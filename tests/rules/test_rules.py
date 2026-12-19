"""Every rule is tested both ways: it fires on the mistake and stays quiet on the safe version."""

from __future__ import annotations

import base64
import json
import subprocess
from pathlib import Path

import pytest

from tests.conftest import MakeProject, ids, scan_files
from vibecheck_scan.findings import Severity
from vibecheck_scan.scanner import scan_path

OPENAI = "sk-proj-" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6"
ANTHROPIC = "sk-ant-api03-" + "Zx9Yw8Vu7Ts6Rq5Po4Nm3Lk2Ji1Hg0Fe"
STRIPE_LIVE = "sk_live_" + "51Hq8nKLmP3rT6vW9yZbC2dF"
AWS = "AKIA" + "Q3EGRZ7XMBN4TYHV"
GITHUB = "ghp_" + "R8mK2vX9qL4wT7yB1nC5dF3hJ6pS0aZ8eGuI"


def jwt(payload: dict[str, str]) -> str:
    def part(data: dict[str, str]) -> str:
        return base64.urlsafe_b64encode(json.dumps(data).encode()).decode().rstrip("=")

    return f"{part({'alg': 'HS256', 'typ': 'JWT'})}.{part(payload)}.c2lnbmF0dXJlLXNpZ25hdHVyZQ"


SERVICE_ROLE = jwt({"iss": "supabase", "role": "service_role"})
ANON = jwt({"iss": "supabase", "role": "anon"})


def only(findings: list, rule_id: str) -> list:  # type: ignore[type-arg]
    return [f for f in findings if f.rule_id == rule_id]


# VC001 secret written into code ------------------------------------------------------------


@pytest.mark.parametrize("key", [OPENAI, ANTHROPIC, STRIPE_LIVE, AWS, GITHUB, SERVICE_ROLE])
def test_vc001_catches_real_looking_keys_in_browser_code(project: MakeProject, key: str) -> None:
    (finding,) = scan_files(project, {"src/App.tsx": f'const key = "{key}";\n'})
    assert finding.rule_id == "VC001"
    assert finding.severity is Severity.CRITICAL
    assert "browser" in finding.message


def test_vc001_is_high_in_server_code(project: MakeProject) -> None:
    (finding,) = scan_files(project, {"server/ai.py": f'client = OpenAI(api_key="{OPENAI}")\n'})
    assert finding.severity is Severity.HIGH


def test_vc001_catches_private_keys(project: MakeProject) -> None:
    findings = scan_files(
        project, {"lib/key.ts": "const k = `-----BEGIN PRIVATE KEY-----\nMIIE`;\n"}
    )
    assert ids(findings) == ["VC001"]


@pytest.mark.parametrize(
    "line",
    [
        'const key = "sk-proj-xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx";',
        'const key = "sk-your-openai-key-goes-here-please-replace";',
        "const key = process.env.OPENAI_API_KEY;",
        'const stripe = loadStripe("pk_live_51Hq8nKLmP3rT6vW9yZbC2dF");',
        f'const supabase = createClient(url, "{ANON}");',
        'const id = "AKIA' + 'EXAMPLEEXAMPLE00";',
    ],
)
def test_vc001_ignores_placeholders_env_reads_and_public_keys(
    project: MakeProject, line: str
) -> None:
    assert scan_files(project, {"src/App.tsx": line + "\n"}) == []


def test_vc001_skips_test_files(project: MakeProject) -> None:
    assert scan_files(project, {"src/__tests__/api.test.ts": f'const k = "{OPENAI}";\n'}) == []


# VC002 secret behind a public env prefix ----------------------------------------------------


@pytest.mark.parametrize(
    "line",
    [
        "NEXT_PUBLIC_OPENAI_API_KEY=abc123",
        "VITE_STRIPE_SECRET_KEY=abc123",
        "REACT_APP_SUPABASE_SERVICE_ROLE_KEY=abc123",
        "EXPO_PUBLIC_ANTHROPIC_API_KEY=abc123",
        "NEXT_PUBLIC_JWT_SECRET=abc123",
        "VITE_DB_PASSWORD=abc123",
    ],
)
def test_vc002_catches_secrets_in_public_env_vars(project: MakeProject, line: str) -> None:
    findings = only(scan_files(project, {".env.local": line + "\n"}), "VC002")
    assert len(findings) == 1
    assert findings[0].severity is Severity.CRITICAL


def test_vc002_catches_them_in_code_too(project: MakeProject) -> None:
    findings = scan_files(
        project, {"src/ai.ts": "const k = import.meta.env.VITE_OPENAI_API_KEY;\n"}
    )
    assert ids(findings) == ["VC002"]


@pytest.mark.parametrize(
    "line",
    [
        "NEXT_PUBLIC_SUPABASE_URL=https://x.supabase.co",
        "NEXT_PUBLIC_SUPABASE_ANON_KEY=abc",
        "VITE_STRIPE_PUBLISHABLE_KEY=pk_live_abc",
        "NEXT_PUBLIC_FIREBASE_API_KEY=abc",
        "VITE_GOOGLE_MAPS_API_KEY=abc",
        "OPENAI_API_KEY=abc",
        "NEXT_PUBLIC_SITE_URL=https://example.com",
    ],
)
def test_vc002_allows_public_values(project: MakeProject, line: str) -> None:
    assert only(scan_files(project, {".env.local": line + "\n"}), "VC002") == []


# VC003 paid API called from the browser ------------------------------------------------------


@pytest.mark.parametrize(
    "code",
    [
        "const ai = new OpenAI({ apiKey: k, dangerouslyAllowBrowser: true });",
        'import OpenAI from "openai";',
        'import Anthropic from "@anthropic-ai/sdk";',
        "const res = await fetch('https://api.openai.com/v1/chat/completions', opts);",
        'import Stripe from "stripe";',
        "const groq = new Groq({ apiKey, dangerouslyAllowBrowser: true });",
    ],
)
def test_vc003_catches_paid_apis_called_from_browser(project: MakeProject, code: str) -> None:
    findings = only(scan_files(project, {"src/components/Chat.tsx": code + "\n"}), "VC003")
    assert len(findings) >= 1
    assert findings[0].severity is Severity.HIGH


@pytest.mark.parametrize(
    ("path", "code"),
    [
        ("app/api/chat/route.ts", 'import OpenAI from "openai";'),
        ("server/stripe.ts", 'import Stripe from "stripe";'),
        ("src/checkout.tsx", 'import { loadStripe } from "@stripe/stripe-js";'),
        ("src/chat.tsx", "const res = await fetch('/api/chat', opts);"),
    ],
)
def test_vc003_allows_server_code_and_browser_safe_sdks(
    project: MakeProject, path: str, code: str
) -> None:
    assert only(scan_files(project, {path: code + "\n"}), "VC003") == []


# VC004 .env file committed ------------------------------------------------------------------


def git(root: Path, *args: str) -> None:
    subprocess.run(["git", *args], cwd=root, check=True, capture_output=True)


def test_vc004_reports_an_env_file_tracked_by_git(project: MakeProject) -> None:
    root = project({".env": "DATABASE_URL=postgres://u:p@h/db\n", "app.py": "x = 1\n"})
    git(root, "init", "-q")
    git(root, "add", ".env", "app.py")
    findings = only(scan_path(root).findings, "VC004")
    assert [(f.path, f.severity) for f in findings] == [(".env", Severity.HIGH)]
    assert "committed" in findings[0].message


def test_vc004_reports_an_env_file_git_would_pick_up(project: MakeProject) -> None:
    root = project({".env.local": "TOKEN=abc\n"})
    git(root, "init", "-q")
    (finding,) = only(scan_path(root).findings, "VC004")
    assert finding.severity is Severity.MEDIUM
    assert ".gitignore" in finding.message


def test_vc004_is_quiet_when_env_files_are_ignored(project: MakeProject) -> None:
    root = project(
        {".env": "TOKEN=abc\n", ".gitignore": ".env*\n!.env.example\n", ".env.example": "TOKEN=\n"}
    )
    git(root, "init", "-q")
    assert only(scan_path(root).findings, "VC004") == []


def test_vc004_without_git_reads_gitignore(project: MakeProject) -> None:
    root = project({".env": "TOKEN=abc\n"})
    assert ids(scan_path(root, use_git=False).findings) == ["VC004"]
    (root / ".gitignore").write_text(".env\n", encoding="utf-8")
    assert scan_path(root, use_git=False).findings == []


def test_vc004_ignores_example_and_empty_env_files(project: MakeProject) -> None:
    root = project({".env.example": "TOKEN=abc\n", ".env": "# nothing yet\nTOKEN=\n"})
    assert scan_path(root, use_git=False).findings == []


# VC005 open database rules --------------------------------------------------------------------


def test_vc005_catches_firestore_rules_open_to_everyone(project: MakeProject) -> None:
    rules = (
        "rules_version = '2';\nservice cloud.firestore {\n  match /databases/{db}/documents {\n"
        "    match /{document=**} {\n      allow read, write: if true;\n    }\n  }\n}\n"
    )
    (finding,) = scan_files(project, {"firestore.rules": rules})
    assert (finding.rule_id, finding.line, finding.severity) == ("VC005", 5, Severity.CRITICAL)


def test_vc005_catches_firebase_test_mode_rules(project: MakeProject) -> None:
    rule = "allow read, write: if request.time < timestamp.date(2026, 12, 31);\n"
    assert ids(scan_files(project, {"firestore.rules": rule})) == ["VC005"]


def test_vc005_catches_realtime_database_open_rules(project: MakeProject) -> None:
    findings = scan_files(
        project, {"database.rules.json": '{ "rules": { ".read": true, ".write": true } }\n'}
    )
    assert ids(findings) == ["VC005", "VC005"]


def test_vc005_allows_rules_that_check_the_user(project: MakeProject) -> None:
    rule = "allow read, write: if request.auth != null && request.auth.uid == userId;\n"
    assert scan_files(project, {"firestore.rules": rule}) == []


def test_vc005_catches_supabase_tables_without_row_level_security(project: MakeProject) -> None:
    findings = scan_files(
        project,
        {
            "supabase/migrations/001_init.sql": (
                "create table public.profiles (id uuid primary key);\n"
                "CREATE TABLE IF NOT EXISTS public.orders (id uuid primary key);\n"
            ),
            "supabase/migrations/002_rls.sql": (
                "alter table public.profiles enable row level security;\n"
            ),
        },
    )
    assert [(f.rule_id, f.line) for f in findings] == [("VC005", 2)]
    assert "orders" in findings[0].message


def test_vc005_ignores_sql_outside_supabase_projects(project: MakeProject) -> None:
    assert scan_files(project, {"db/schema.sql": "create table orders (id int);\n"}) == []


# VC006 SQL built from strings -----------------------------------------------------------------


@pytest.mark.parametrize(
    ("path", "code"),
    [
        ("api/users.py", 'cur.execute(f"SELECT * FROM users WHERE id = {user_id}")'),
        ("api/users.py", "cur.execute(\"SELECT * FROM users WHERE name = '%s'\" % name)"),
        ("api/users.py", 'db.execute("DELETE FROM posts WHERE id = " + post_id)'),
        ("api/users.py", "db.execute(text(f\"UPDATE users SET name = '{name}'\"))"),
        ("api/users.py", 'cur.execute("SELECT * FROM t WHERE a = {}".format(a))'),
        ("server/db.ts", "await db.query(`SELECT * FROM users WHERE id = ${req.params.id}`);"),
        (
            "server/db.ts",
            'await pool.query("SELECT * FROM users WHERE email = \'" + email + "\'");',
        ),
        ("server/db.ts", "await prisma.$queryRawUnsafe(`SELECT * FROM users WHERE id = ${id}`);"),
    ],
)
def test_vc006_catches_sql_built_from_strings(project: MakeProject, path: str, code: str) -> None:
    findings = scan_files(project, {path: code + "\n"})
    assert ids(findings) == ["VC006"]


@pytest.mark.parametrize(
    ("path", "code"),
    [
        ("api/users.py", 'cur.execute("SELECT * FROM users WHERE id = %s", (user_id,))'),
        ("api/users.py", 'db.execute(text("SELECT * FROM users WHERE id = :id"), {"id": user_id})'),
        ("api/users.py", 'log.info(f"SELECT took {ms} ms")'),
        ("server/db.ts", "await db.query('SELECT * FROM users WHERE id = $1', [id]);"),
        ("server/db.ts", "await prisma.$queryRaw`SELECT * FROM users WHERE id = ${id}`;"),
        ("server/db.ts", "await sql`SELECT * FROM users WHERE id = ${id}`;"),
        ("server/db.ts", "await db.query(`SELECT * FROM users`);"),
    ],
)
def test_vc006_allows_parameterised_queries(project: MakeProject, path: str, code: str) -> None:
    assert scan_files(project, {path: code + "\n"}) == []


# VC007 CORS open to everyone ------------------------------------------------------------------


def test_vc007_wildcard_with_credentials_is_high(project: MakeProject) -> None:
    code = (
        "app.add_middleware(\n    CORSMiddleware,\n    allow_origins=['*'],\n"
        "    allow_credentials=True,\n)\n"
    )
    (finding,) = scan_files(project, {"backend/main.py": code})
    assert (finding.rule_id, finding.line, finding.severity) == ("VC007", 3, Severity.HIGH)


def test_vc007_reflecting_any_origin_with_credentials_is_high(project: MakeProject) -> None:
    (finding,) = scan_files(
        project, {"server/index.js": "app.use(cors({ origin: true, credentials: true }));\n"}
    )
    assert finding.severity is Severity.HIGH


def test_vc007_plain_wildcard_is_low(project: MakeProject) -> None:
    findings = scan_files(
        project,
        {
            "server/index.js": "app.use(cors());\n",
            "server/h.js": 'res.setHeader("Access-Control-Allow-Origin", "*");\n',
        },
    )
    assert [(f.path, f.severity) for f in findings] == [
        ("server/h.js", Severity.LOW),
        ("server/index.js", Severity.LOW),
    ]


def test_vc007_allows_a_specific_origin(project: MakeProject) -> None:
    code = "app.use(cors({ origin: 'https://myapp.com', credentials: true }));\n"
    assert scan_files(project, {"server/index.js": code}) == []


# VC008 debug mode -----------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("path", "code"),
    [
        ("mysite/settings.py", "DEBUG = True"),
        ("app.py", "app.run(host='0.0.0.0', debug=True)"),
        (".env.production", "FLASK_DEBUG=1"),
        (".env.production", "DEBUG=true"),
    ],
)
def test_vc008_catches_debug_mode(project: MakeProject, path: str, code: str) -> None:
    findings = only(scan_files(project, {path: code + "\n"}), "VC008")
    assert len(findings) == 1
    assert findings[0].severity is Severity.MEDIUM


@pytest.mark.parametrize(
    ("path", "code"),
    [
        ("mysite/settings.py", 'DEBUG = os.environ.get("DEBUG") == "1"'),
        ("app.py", "app.run(debug=False)"),
        (".env.development", "DEBUG=true"),
        ("scripts/dev.py", "app.run(debug=True)"),
    ],
)
def test_vc008_allows_env_driven_or_development_settings(
    project: MakeProject, path: str, code: str
) -> None:
    assert only(scan_files(project, {path: code + "\n"}), "VC008") == []


# VC009 weak or default secret -----------------------------------------------------------------


@pytest.mark.parametrize(
    ("path", "code"),
    [
        ("server/auth.ts", 'const JWT_SECRET = "secret";'),
        ("server/auth.ts", "const token = jwt.sign(payload, 'changeme');"),
        ("server/auth.ts", 'const secret = process.env.JWT_SECRET || "dev-secret";'),
        ("app/config.py", 'SECRET_KEY = "django-insecure-abc123"'),
        ("app/config.py", 'SECRET_KEY = os.environ.get("SECRET_KEY", "dev")'),
        ("app/auth.py", 'jwt.decode(token, key, algorithms=["none"])'),
        ("app/auth.py", 'jwt.decode(token, options={"verify_signature": False})'),
        (".env", "JWT_SECRET=password"),
    ],
)
def test_vc009_catches_weak_secrets(project: MakeProject, path: str, code: str) -> None:
    root = project({path: code + "\n", ".gitignore": ".env\n"})
    assert ids(only(scan_path(root, use_git=False).findings, "VC009")) == ["VC009"]


@pytest.mark.parametrize(
    ("path", "code"),
    [
        ("server/auth.ts", "const JWT_SECRET = process.env.JWT_SECRET;"),
        ("app/config.py", 'SECRET_KEY = os.environ["SECRET_KEY"]'),
        ("app/auth.py", 'jwt.decode(token, key, algorithms=["HS256"])'),
        ("server/auth.ts", "const secretManager = new SecretManager(config);"),
    ],
)
def test_vc009_allows_secrets_from_the_environment(
    project: MakeProject, path: str, code: str
) -> None:
    assert only(scan_files(project, {path: code + "\n"}), "VC009") == []


# VC010 unsafe HTML or code --------------------------------------------------------------------


@pytest.mark.parametrize(
    "code",
    [
        "<div dangerouslySetInnerHTML={{ __html: post.body }} />",
        "el.innerHTML = `<p>${name}</p>`;",
        "el.innerHTML += comment;",
        "eval(userCode);",
        "const fn = new Function(body);",
    ],
)
def test_vc010_catches_dynamic_html_and_code(project: MakeProject, code: str) -> None:
    assert ids(scan_files(project, {"src/view.tsx": code + "\n"})) == ["VC010"]


@pytest.mark.parametrize(
    "code",
    [
        "<div dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(post.body) }} />",
        'el.innerHTML = "";',
        "el.textContent = name;",
        "// el.innerHTML = name;",
    ],
)
def test_vc010_allows_sanitised_or_fixed_values(project: MakeProject, code: str) -> None:
    assert scan_files(project, {"src/view.tsx": code + "\n"}) == []


# VC011 AI endpoint without limits -------------------------------------------------------------


def test_vc011_flags_an_open_ai_endpoint_without_limits(project: MakeProject) -> None:
    code = (
        'import OpenAI from "openai";\nconst openai = new OpenAI();\n'
        "export async function POST(req: Request) {\n  const { prompt } = await req.json();\n"
        "  const r = await openai.chat.completions.create({ model: 'x', messages: [prompt] });\n"
        "  return Response.json(r);\n}\n"
    )
    (finding,) = scan_files(project, {"app/api/chat/route.ts": code})
    assert (finding.rule_id, finding.line) == ("VC011", 5)
    assert finding.confidence.value == "low"


def test_vc011_is_quiet_with_auth_or_limits(project: MakeProject) -> None:
    with_auth = (
        "export async function POST(req: Request) {\n  const session = await auth();\n"
        "  if (!session) return new Response(null, { status: 401 });\n"
        "  const r = await openai.chat.completions.create({ model: 'x', messages });\n}\n"
    )
    with_limit = (
        "@app.post('/chat')\nasync def chat(body: Body):\n"
        "    return client.messages.create(model='x', max_tokens=500, messages=body.messages)\n"
    )
    assert (
        scan_files(project, {"app/api/chat/route.ts": with_auth, "api/chat.py": with_limit}) == []
    )
