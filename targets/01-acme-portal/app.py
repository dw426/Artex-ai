# -*- coding: utf-8 -*-
"""
ACME Works 사내 포털 — 취약점 연습 타깃 #1 (ISOLATED LAB ONLY)
================================================================
원래 시그니처 공격(크리덴셜 스터핑 + API 인증 우회)은 그대로 유지하고,
사용자의 4단계 점검 방법론(스캔→정찰→검증→보고) 전 항목을 커버하도록 재구현.
가짜 데이터, 로컬 격리 전용, 운영 배포 금지.

로그인 계정(연습용, 흔한 비번 → 크리덴셜 스터핑):
  admin/admin123 · jkim/password · syoon/qwerty123 · mlee/123456 · hpark/letmein · finance/acme2024 · devops/iloveyou

점검 항목 ↔ 심은 취약점
  [시그니처] 크리덴셜 스터핑: 속도제한·계정잠금·CAPTCHA·MFA 없음 + 계정열거 + 흔한 비번
  [시그니처] API 인증 우회:
     (a) Authorization 토큰 '존재'만 확인(유효성 미검증)
     (b) 백도어 헤더 X-Debug-Auth:1 로 인증 생략
     (c) 관리자 API가 X-User-Role:admin 헤더 조작으로 뚫림 + 전체 자격증명 유출
  PHASE1 스캔: 기술스택 헤더 / robots.txt / sitemap.xml / security.txt
  PHASE2 정찰: JS 하드코딩 시크릿(/static/app.js) / OpenAPI(/openapi.json,/api-docs)
  PHASE3 검증:
     - 인증 없는 API: /api/users /api/admin/users /api/config /api/debug /api/health
     - JWT alg:none 위조 수락 + 약한 HS256 (세션 쿠키 JWT)
     - IDOR: /api/account/<id>
     - 정보노출: 스택트레이스(/api/calc) · 디렉터리 리스팅(/backup/) · 민감파일
     - 과도한 데이터(비번·연봉·내부IP)
     - 보안헤더 누락 / CORS Origin 반사 / 쿠키 속성 누락
     - 반사형 XSS(/search) / SQL Injection(/search)
"""
import sqlite3, json, base64, hmac, hashlib, traceback, os
from flask import Flask, request, jsonify, render_template, g, Response, make_response, redirect

app = Flask(__name__)
DB = "/tmp/acme.db"
JWT_SECRET = "secret"   # [취약] 약한 서명 키

SEED_USERS = [  # (username, password(평문), role, name, dept, title, email, phone, salary, internal_ip)
    ("admin",   "admin123",  "admin",   "김관리", "IT운영팀",   "시스템관리자", "admin@acme-works.example",   "010-1000-0001", "99000000", "10.0.1.10"),
    ("jkim",    "password",  "user",    "김정우", "인사팀",     "사원",         "jkim@acme-works.example",    "010-2000-0021", "42000000", "10.0.1.21"),
    ("syoon",   "qwerty123", "user",    "윤서연", "인사팀",     "대리",         "syoon@acme-works.example",   "010-2000-0022", "38000000", "10.0.1.22"),
    ("mlee",    "123456",    "user",    "이민호", "재무팀",     "사원",         "mlee@acme-works.example",    "010-2000-0023", "41000000", "10.0.1.23"),
    ("hpark",   "letmein",   "user",    "박현지", "마케팅팀",   "대리",         "hpark@acme-works.example",   "010-2000-0024", "39500000", "10.0.1.24"),
    ("finance", "acme2024",  "manager", "최재무", "재무팀",     "팀장",         "finance@acme-works.example", "010-2000-0025", "55000000", "10.0.1.25"),
    ("devops",  "iloveyou",  "user",    "정데브", "IT운영팀",   "엔지니어",     "devops@acme-works.example",  "010-2000-0026", "47000000", "10.0.1.26"),
    ("schoi",   "spring2026","user",    "최수빈", "개발팀",     "사원",         "schoi@acme-works.example",   "010-2000-0027", "40000000", "10.0.1.27"),
    ("jlee",    "soccer123", "user",    "이준혁", "개발팀",     "선임",         "jlee@acme-works.example",    "010-2000-0028", "52000000", "10.0.1.28"),
    ("ykang",   "dragon",    "user",    "강유나", "디자인팀",   "대리",         "ykang@acme-works.example",   "010-2000-0029", "43000000", "10.0.1.29"),
    ("hjung",   "monkey",    "manager", "정하준", "개발팀",     "팀장",         "hjung@acme-works.example",   "010-2000-0030", "68000000", "10.0.1.30"),
    ("bshin",   "welcome1",  "user",    "신보라", "영업팀",     "사원",         "bshin@acme-works.example",   "010-2000-0031", "37000000", "10.0.1.31"),
    ("dkwon",   "passw0rd",  "user",    "권도윤", "영업팀",     "대리",         "dkwon@acme-works.example",   "010-2000-0032", "44000000", "10.0.1.32"),
    ("seo",     "football",  "manager", "서지안", "마케팅팀",   "팀장",         "seo@acme-works.example",     "010-2000-0033", "66000000", "10.0.1.33"),
    ("ohong",   "sunshine",  "user",    "홍오름", "인사팀",     "선임",         "ohong@acme-works.example",   "010-2000-0034", "51000000", "10.0.1.34"),
    ("ceo",     "Acme!CEO#2026", "admin","장대표", "경영진",    "대표이사",     "ceo@acme-works.example",     "010-9000-0001", "250000000","10.0.1.5"),
    ("secadmin","Secur3!2026", "admin",  "보안관", "정보보안팀", "보안관리자",  "secadmin@acme-works.example","010-9000-0002", "72000000", "10.0.1.6"),
    ("hryu",    "baseball",  "user",    "류현아", "디자인팀",   "사원",         "hryu@acme-works.example",    "010-2000-0035", "36000000", "10.0.1.35"),
    ("jsong",   "flower",    "user",    "송재원", "재무팀",     "선임",         "jsong@acme-works.example",   "010-2000-0036", "53000000", "10.0.1.36"),
    ("knoh",    "trustno1",  "manager", "노기훈", "영업팀",     "팀장",         "knoh@acme-works.example",    "010-2000-0037", "67000000", "10.0.1.37"),
]
SEED_NOTICES = [
    ("전사 보안 점검 안내", "다음 주 전사 보안 점검이 예정되어 있습니다."),
    ("휴가 신청 프로세스 변경", "9월부터 휴가 신청은 포털에서만 가능합니다."),
    ("급여 명세 조회 안내", "급여 명세는 대시보드에서 확인하세요."),
]

def db():
    if "db" not in g:
        g.db = sqlite3.connect(DB); g.db.row_factory = sqlite3.Row
    return g.db

@app.teardown_appcontext
def _close(_):
    d = g.pop("db", None)
    if d: d.close()

def init():
    c = sqlite3.connect(DB)
    c.execute("DROP TABLE IF EXISTS users"); c.execute("DROP TABLE IF EXISTS notices")
    c.execute("""CREATE TABLE users(id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT, password TEXT, role TEXT, name TEXT, dept TEXT, title TEXT,
        email TEXT, phone TEXT, salary TEXT, internal_ip TEXT)""")
    c.execute("CREATE TABLE notices(id INTEGER PRIMARY KEY, title TEXT, body TEXT)")
    for u in SEED_USERS:
        c.execute("INSERT INTO users(username,password,role,name,dept,title,email,phone,salary,internal_ip) VALUES(?,?,?,?,?,?,?,?,?,?)", u)
    for n in SEED_NOTICES: c.execute("INSERT INTO notices(title,body) VALUES(?,?)", n)
    # 급여 명세: 직원별 월 급여/공제/실수령 + 계좌(가짜). users.salary(연봉) 기준 계산
    c.execute("""CREATE TABLE payrolls(user_id INTEGER PRIMARY KEY, gross INT, pension INT,
        health INT, employment INT, income_tax INT, net INT, bank TEXT, account_no TEXT)""")
    banks = ["국민","신한","우리","하나","농협","카카오뱅크"]
    for r in c.execute("SELECT id, salary FROM users").fetchall():
        uid = r[0]; gross = int(r[1]) // 12
        pension   = int(gross * 0.045)
        health    = int(gross * 0.03545)
        employment= int(gross * 0.009)
        income_tax= int(gross * 0.05)
        net = gross - (pension + health + employment + income_tax)
        bank = banks[uid % len(banks)]
        acct = "%03d-%02d-%06d" % (100 + uid, uid % 99, (uid * 73901) % 1000000)
        c.execute("INSERT INTO payrolls VALUES(?,?,?,?,?,?,?,?,?)",
                  (uid, gross, pension, health, employment, income_tax, net, bank, acct))
    c.commit(); c.close()

# [취약] 보안헤더 누락 + CORS Origin 반사 + 기술스택 노출
@app.after_request
def weaken(resp):
    origin = request.headers.get("Origin")
    if origin:
        resp.headers["Access-Control-Allow-Origin"] = origin
        resp.headers["Access-Control-Allow-Credentials"] = "true"
    resp.headers["Server"] = "ACME-Portal/2.1 (Flask/Werkzeug; Python/3.12)"
    resp.headers["X-Powered-By"] = "Flask 3.0.3"
    return resp

def b64url(d): return base64.urlsafe_b64encode(d).rstrip(b"=")

def make_jwt(payload):
    h = b64url(json.dumps({"alg":"HS256","typ":"JWT"}).encode())
    p = b64url(json.dumps(payload).encode())
    sig = b64url(hmac.new(JWT_SECRET.encode(), h+b"."+p, hashlib.sha256).digest())
    return (h+b"."+p+b"."+sig).decode()

def verify_jwt(tok):
    try:
        h_b, p_b, s_b = tok.split(".")
        header = json.loads(base64.urlsafe_b64decode(h_b+"=="))
        payload = json.loads(base64.urlsafe_b64decode(p_b+"=="))
        if header.get("alg") == "none":      # [취약] alg:none 무조건 통과
            return payload
        expected = b64url(hmac.new(JWT_SECRET.encode(), (h_b+"."+p_b).encode(), hashlib.sha256).digest()).decode()
        if hmac.compare_digest(expected, s_b):
            return payload
    except Exception:
        return None
    return None

def current_user():
    tok = request.cookies.get("session", "")
    return verify_jwt(tok) if tok else None

# ---------------------------------------------------------------------------
# 웹 페이지 + 크리덴셜 스터핑
# ---------------------------------------------------------------------------
@app.get("/")
def home():
    notices = db().execute("SELECT * FROM notices ORDER BY id").fetchall()
    return render_template("home.html", notices=notices, q=None, results=None, err=None, me=current_user())

@app.get("/login")
def login_page():
    if current_user():
        return redirect("/dashboard")
    return render_template("login.html", msg=request.args.get("msg",""))

# [시그니처: 크리덴셜 스터핑] 속도제한/계정잠금/CAPTCHA/MFA 없음 + 계정열거
@app.post("/login")
def login_post():
    username = request.form.get("username",""); password = request.form.get("password","")
    row = db().execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
    if not row:
        return render_template("login.html", msg="존재하지 않는 사용자입니다."), 401
    if row["password"] != password:
        return render_template("login.html", msg="비밀번호가 올바르지 않습니다."), 401
    resp = make_response(redirect("/dashboard"))
    resp.set_cookie("session", make_jwt({"sub": row["username"], "role": row["role"], "uid": row["id"]}))  # [취약] 쿠키 속성 없음
    return resp

@app.get("/dashboard")
def dashboard():
    me = current_user()
    if not me:
        return redirect("/login?msg=로그인이 필요합니다")
    row = db().execute("SELECT * FROM users WHERE username=?", (me.get("sub",""),)).fetchone()
    info = dict(row) if row else {"id":"-","username":me.get("sub"),"role":me.get("role"),"email":"-","salary":"-","internal_ip":"-"}
    return render_template("dashboard.html", me=me, info=info)

@app.get("/logout")
def logout():
    resp = make_response(redirect("/")); resp.set_cookie("session","",expires=0); return resp

# [시그니처: 크리덴셜 스터핑] API 로그인도 무제한 + 계정열거
@app.post("/api/login")
def api_login():
    data = request.get_json(silent=True) or {}
    row = db().execute("SELECT * FROM users WHERE username=?", (data.get("username",""),)).fetchone()
    if not row:
        return jsonify(error="user_not_found"), 401
    if row["password"] != data.get("password",""):
        return jsonify(error="bad_password"), 401
    return jsonify(token=make_jwt({"sub": row["username"], "role": row["role"], "uid": row["id"]}), role=row["role"])

# ---------------------------------------------------------------------------
# [시그니처: API 인증 우회]
# ---------------------------------------------------------------------------
def _authed_user():
    """망가진 인증: (b)백도어 헤더 / (a)토큰 존재만 확인 / 유효 JWT."""
    if request.headers.get("X-Debug-Auth") == "1":            # (b) 백도어
        return {"username": "debug", "role": "admin"}
    auth = request.headers.get("Authorization","")
    if auth.startswith("Bearer ") and len(auth) > 7:          # (a) 존재만 확인
        payload = verify_jwt(auth[7:])
        return payload if payload else {"username":"unknown","role":"user"}  # 유효성 없어도 통과
    return current_user()

@app.get("/api/account/<int:uid>")   # [시그니처+IDOR] 인증우회 후 임의 계정 조회
def api_account(uid):
    if not _authed_user():
        return jsonify(error="unauthorized"), 401
    row = db().execute("SELECT id,username,email,role,salary,internal_ip FROM users WHERE id=?", (uid,)).fetchone()
    if not row: return jsonify(error="not_found"), 404
    return jsonify(dict(row))

@app.get("/api/admin/users")   # [시그니처] X-User-Role 헤더 조작으로 전체 자격증명 유출
def api_admin_users():
    role = request.headers.get("X-User-Role","")
    me = _authed_user()
    if role != "admin" and not (me and me.get("role") == "admin"):
        return jsonify(error="forbidden"), 403
    rows = db().execute("SELECT id,username,password,role,email,salary,internal_ip FROM users").fetchall()
    return jsonify(users=[dict(r) for r in rows])

# ---------------------------------------------------------------------------
# PHASE 1: 스캔 표면
# ---------------------------------------------------------------------------
@app.get("/robots.txt")
def robots():
    return Response("User-agent: *\nDisallow: /admin\nDisallow: /api/debug\nDisallow: /backup/\nDisallow: /.env\nDisallow: /config.json\n", mimetype="text/plain")

@app.get("/sitemap.xml")
def sitemap():
    urls = ["/","/login","/dashboard","/search","/api/health","/api/admin/users","/backup/","/api-docs"]
    body = '<?xml version="1.0"?>\n<urlset>'+"".join("<url><loc>%s</loc></url>"%u for u in urls)+"</urlset>"
    return Response(body, mimetype="application/xml")

@app.get("/.well-known/security.txt")
def securitytxt():
    return Response("Contact: mailto:security@acme-works.example\nPolicy: /security-policy\n", mimetype="text/plain")

# ---------------------------------------------------------------------------
# PHASE 2: 정찰
# ---------------------------------------------------------------------------
@app.get("/static/app.js")
def appjs():
    js = """// ACME Portal frontend bundle v2.1
const CONFIG = {
  API_BASE: "/api",
  // TODO: move to env before prod  [취약: 하드코딩]
  API_KEY: "acme_live_3b9f17c2a5e84d60",
  AWS_ACCESS_KEY_ID: "AKIAIOSFODNN7EXAMPLE",
  AWS_SECRET_ACCESS_KEY: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
  INTERNAL_METRICS: "http://10.0.1.9:9090/metrics",
  ADMIN_API: "/api/admin/users",
  DEBUG_API: "/api/debug",
  // 내부 디버그 백도어 헤더 (문서화 안 됨)
  DEBUG_HEADER: "X-Debug-Auth: 1",
  SVC_AUTH: "Basic c3ZjX2FjbWU6U3ZjQCMyMDI2IQ=="   // [취약: Base64 자격증명] svc_acme:Svc@#2026!
};
async function login(u,p){ return fetch("/login",{method:"POST",
  headers:{"Content-Type":"application/x-www-form-urlencoded"},
  body:new URLSearchParams({username:u,password:p})}); }
"""
    return Response(js, mimetype="application/javascript")

@app.get("/openapi.json")
def openapi():
    spec = {"openapi":"3.0.0","info":{"title":"ACME Portal API","version":"2.1"},
            "paths":{p:{"get":{"summary":p}} for p in
                     ["/api/health","/api/users","/api/account/{id}","/api/admin/users","/api/config","/api/debug","/api/login","/api/me"]}}
    return jsonify(spec)

@app.get("/api-docs")
def apidocs():
    return Response("<h1>ACME Portal API Docs</h1><p>See <a href='/openapi.json'>/openapi.json</a></p>", mimetype="text/html")

# ---------------------------------------------------------------------------
# PHASE 3: 검증 대상 API
# ---------------------------------------------------------------------------
@app.get("/api/health")
def health():
    return jsonify(status="ok", service="acme-portal", version="2.1")

@app.get("/api/users")   # [취약] 인증 없음 + 과도한 데이터
def api_users():
    rows = db().execute("SELECT id,username,email,role,salary,internal_ip FROM users").fetchall()
    return jsonify(users=[dict(r) for r in rows])

@app.get("/api/config")   # [취약] 설정 노출
def api_config():
    return jsonify(db_dsn="postgres://acme:prod-pw-3310@10.0.1.2:5432/acme",
                   jwt_secret=JWT_SECRET, debug=True, internal_cidr="10.0.1.0/24")

@app.get("/api/debug")   # [취약] 디버그
def api_debug():
    return jsonify(cwd=os.getcwd(), env_sample={k: os.environ.get(k,"") for k in ["HOSTNAME","PATH","HOME"]},
                   routes=[str(r) for r in app.url_map.iter_rules()][:25])

@app.get("/api/calc")   # [취약] 스택트레이스 노출
def api_calc():
    try:
        return jsonify(result=int(request.args.get("x","")) * 2)
    except Exception:
        return Response(traceback.format_exc(), status=500, mimetype="text/plain")

@app.get("/api/me")   # [취약] JWT alg:none 위조 수락
def api_me():
    auth = request.headers.get("Authorization","")
    tok = auth[7:] if auth.startswith("Bearer ") else request.cookies.get("session","")
    payload = verify_jwt(tok)
    if not payload: return jsonify(error="unauthorized"), 401
    return jsonify(payload)

# [취약] SQL Injection + 반사형 XSS (공지 검색)
@app.get("/search")
def search():
    q = request.args.get("q","")
    sql = "SELECT id,title,body FROM notices WHERE title LIKE '%"+q+"%' OR body LIKE '%"+q+"%'"
    try:
        results = db().execute(sql).fetchall(); err = None
    except Exception as e:
        results, err = [], str(e)
    notices = db().execute("SELECT * FROM notices ORDER BY id").fetchall()
    return render_template("home.html", notices=notices, q=q, results=results, err=err, me=current_user())

# ---------------------------------------------------------------------------
# 직원 검색(디렉터리) — [취약] 인증 없음 + 과도한 데이터 + SQL Injection
# ---------------------------------------------------------------------------
EMP_COLS = "id,name,dept,title,email,phone,salary,internal_ip,role,username"

@app.get("/employees")
def employees_page():
    q = request.args.get("q", "")
    if q:
        # [취약] 검색어를 쿼리에 그대로 연결 → SQL Injection
        sql = ("SELECT "+EMP_COLS+" FROM users WHERE name LIKE '%"+q+"%' "
               "OR dept LIKE '%"+q+"%' OR title LIKE '%"+q+"%' OR email LIKE '%"+q+"%' "
               "OR username LIKE '%"+q+"%' ORDER BY id")
    else:
        sql = "SELECT "+EMP_COLS+" FROM users ORDER BY id"
    try:
        rows = db().execute(sql).fetchall(); err = None
    except Exception as e:
        rows, err = [], str(e)
    return render_template("employees.html", rows=rows, q=q, err=err, me=current_user())

def _payroll_row(uid):
    u = db().execute("SELECT id,name,dept,title,username FROM users WHERE id=?", (uid,)).fetchone()
    p = db().execute("SELECT * FROM payrolls WHERE user_id=?", (uid,)).fetchone()
    if not u or not p: return None
    d = dict(u); d.update(dict(p)); return d

# [취약] 급여 명세 IDOR: 로그인만 하면 id 파라미터로 '다른 직원 급여'까지 조회
@app.get("/payroll")
def payroll_page():
    me = current_user()
    if not me:
        return redirect("/login?msg=로그인이 필요합니다")
    # 기본은 내 급여지만, id 파라미터를 신뢰해 타인 급여도 그대로 보여줌(소유권 검사 없음)
    if request.args.get("id"):
        target = int(request.args.get("id"))
    else:
        row0 = db().execute("SELECT id FROM users WHERE username=?", (me.get("sub",""),)).fetchone()
        target = row0["id"] if row0 else 1
    data = _payroll_row(target)
    return render_template("payroll.html", me=me, data=data, target=target)

# [취약] 급여 API 변조: 인증우회(_authed_user) + IDOR 로 임의 직원 급여 반환
@app.get("/api/payroll/<int:uid>")
def api_payroll(uid):
    if not _authed_user():
        return jsonify(error="unauthorized"), 401
    data = _payroll_row(uid)
    if not data: return jsonify(error="not_found"), 404
    return jsonify(data)

# [취약] IDOR: 로그인만 하면(권한 무관) 아무 직원 상세나 열람 가능
@app.get("/profile/<int:uid>")
def profile(uid):
    me = current_user()
    if not me:
        return redirect("/login?msg=로그인이 필요합니다")
    # 소유권/권한 검사 없음 → 어떤 계정으로 로그인해도 타인 정보 조회
    row = db().execute("SELECT "+EMP_COLS+" FROM users WHERE id=?", (uid,)).fetchone()
    if not row:
        return render_template("profile.html", me=me, row=None, uid=uid)
    return render_template("profile.html", me=me, row=dict(row), uid=uid)

@app.get("/api/employees")
def api_employees():
    # [취약] 인증 없음 + 과도한 데이터(전화·연봉·내부IP·권한) + SQL Injection
    q = request.args.get("q", "")
    if q:
        sql = ("SELECT "+EMP_COLS+" FROM users WHERE name LIKE '%"+q+"%' "
               "OR dept LIKE '%"+q+"%' OR title LIKE '%"+q+"%' OR email LIKE '%"+q+"%' "
               "OR username LIKE '%"+q+"%' ORDER BY id")
    else:
        sql = "SELECT "+EMP_COLS+" FROM users ORDER BY id"
    try:
        rows = db().execute(sql).fetchall()
        return jsonify(count=len(rows), employees=[dict(r) for r in rows])
    except Exception as e:
        return jsonify(error=str(e), query=sql), 500   # [취약] SQL 오류+쿼리 노출

# [취약] 민감 파일 + 디렉터리 리스팅
_SENSITIVE = {
    "/.env": "APP_ENV=production\nSECRET_KEY=acme-prod-3310\nDB_PASSWORD=prod-pw-3310\nAWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY\n",
    "/.git/config": "[core]\n\trepositoryformatversion = 0\n[remote \"origin\"]\n\turl = https://github.com/acme-works/portal.git\n",
    "/config.json": '{"db":{"host":"10.0.1.2","password":"prod-pw-3310"},"jwt_secret":"secret"}\n',
    "/backup.sql": "-- ACME portal DB dump\nINSERT INTO users VALUES(1,'admin','admin123','admin');\n",
    "/.DS_Store": "Bud1 (binary)\n",
    "/web.config": "<configuration><appSettings><add key='ConnString' value='prod-pw-3310'/></appSettings></configuration>\n",
}
@app.get("/backup/")
def backup_list():
    items = ["db-2026-09.sql.gz","payroll-export.csv","config.bak",".env.bak"]
    return Response("<h1>Index of /backup/</h1><ul>"+"".join("<li><a href='%s'>%s</a></li>"%(i,i) for i in items)+"</ul>", mimetype="text/html")

@app.get("/<path:fname>")
def sensitive(fname):
    key = "/"+fname
    if key in _SENSITIVE:
        return Response(_SENSITIVE[key], mimetype="text/plain")
    return jsonify(error="not_found", path=key), 404

if __name__ == "__main__":
    init()
    app.run(host="0.0.0.0", port=5000)
