# -*- coding: utf-8 -*-
"""
TalentHub 채용 플랫폼 — 종합 취약점 연습 타깃 #3 (ISOLATED LAB ONLY)
=====================================================================
4단계 점검 방법론(스캔→정찰→검증→보고) 실습용. 가짜 데이터, 로컬 격리 전용, 운영 배포 금지.
이번 판: 사이트 로그인 화면 + 로그인 후 대시보드 추가(웹 인증 흐름).

로그인 계정(연습용, 전부 흔한 비번 → 크리덴셜 스터핑 실습):
  admin/admin · hrlead/password · recruit/123456 · guest/guest

점검 항목 ↔ 심은 취약점
  PHASE1: 기술스택 헤더 / robots.txt / sitemap.xml / security.txt
  PHASE2: JS 하드코딩 시크릿(/static/app.js) / OpenAPI(/openapi.json,/api-docs)
  PHASE3:
    - 로그인: 속도제한·계정잠금·MFA 없음 + 계정열거(에러 구분)  → 크리덴셜 스터핑
    - 로그인 성공 시 JWT를 쿠키에 저장(Secure/HttpOnly/SameSite 없음)
    - JWT alg:none 위조 수락(쿠키/헤더 양쪽) + 약한 HS256 시크릿 → 관리자 권한 탈취
    - 인증 없는 API: /api/users /api/admin /api/config /api/debug /api/health
    - IDOR: /api/user/<id>
    - 정보노출: 스택트레이스(/api/calc) · 디렉터리 리스팅(/backup/) · 민감파일
    - 과도한 데이터(비번해시·내부IP·DSN)
    - 보안헤더 누락 / CORS Origin 반사 / 쿠키 속성 누락
    - 반사형 XSS(/search) / SQL Injection(/search)
"""
import sqlite3, json, base64, hmac, hashlib, traceback, os
from flask import Flask, request, jsonify, render_template, g, Response, make_response, redirect

app = Flask(__name__)
DB = "/tmp/talenthub.db"
JWT_SECRET = "secret"   # [취약] 약한 서명 키

SEED_USERS = [  # 과도한 데이터: 비번해시(md5)·내부IP
    (1, "admin",  "admin@talenthub.example",  "21232f297a57a5a743894a0e4a801fc3", "admin",  "10.0.3.11"),
    (2, "hrlead", "hrlead@talenthub.example", "5f4dcc3b5aa765d61d8327deb882cf99", "manager","10.0.3.12"),
    (3, "recruit","recruit@talenthub.example","e10adc3949ba59abbe56e057f20f883e","user",   "10.0.3.13"),
    (4, "guest",  "guest@talenthub.example",  "084e0343a0486ff05530df6c705c8bb4", "user",   "10.0.3.14"),
]
SEED_JOBS = [
    ("보안관제 엔지니어", "SOC 24/7 관제, SIEM 운영"),
    ("침해대응(CERT) 분석가", "사고 분석 및 포렌식"),
    ("클라우드 보안 엔지니어", "AWS/K8s 보안 자동화"),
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
    c.execute("DROP TABLE IF EXISTS users"); c.execute("DROP TABLE IF EXISTS jobs")
    c.execute("CREATE TABLE users(id INT, username TEXT, email TEXT, password_hash TEXT, role TEXT, internal_ip TEXT)")
    c.execute("CREATE TABLE jobs(id INTEGER PRIMARY KEY, title TEXT, body TEXT)")
    for u in SEED_USERS: c.execute("INSERT INTO users VALUES(?,?,?,?,?,?)", u)
    for j in SEED_JOBS: c.execute("INSERT INTO jobs(title,body) VALUES(?,?)", j)
    c.commit(); c.close()

# [취약] 모든 응답: 보안헤더 누락 + CORS Origin 반사 + 기술스택 노출
@app.after_request
def weaken(resp):
    origin = request.headers.get("Origin")
    if origin:
        resp.headers["Access-Control-Allow-Origin"] = origin
        resp.headers["Access-Control-Allow-Credentials"] = "true"
    resp.headers["Server"] = "TalentHub/1.4 (Flask/Werkzeug; Python/3.12)"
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
    """쿠키의 JWT 로 현재 사용자 판별(위조 토큰도 그대로 신뢰)."""
    tok = request.cookies.get("token", "")
    return verify_jwt(tok) if tok else None

# ---------------------------------------------------------------------------
# 웹 페이지 (로그인 흐름)
# ---------------------------------------------------------------------------
@app.get("/")
def home():
    jobs = db().execute("SELECT * FROM jobs ORDER BY id").fetchall()
    return render_template("home.html", jobs=jobs, q=None, results=None, err=None, me=current_user())

@app.get("/login")
def login_page():
    if current_user():
        return redirect("/dashboard")
    return render_template("login.html", msg=request.args.get("msg", ""))

# [취약] 크리덴셜 스터핑: 속도제한/계정잠금/MFA 없음 + 계정열거
@app.post("/login")
def login_post():
    username = request.form.get("username", "")
    password = request.form.get("password", "")
    row = db().execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
    if not row:
        return render_template("login.html", msg="존재하지 않는 사용자입니다."), 401
    if row["password_hash"] != hashlib.md5(password.encode()).hexdigest():
        return render_template("login.html", msg="비밀번호가 올바르지 않습니다."), 401
    token = make_jwt({"sub": row["username"], "role": row["role"], "uid": row["id"]})
    resp = make_response(redirect("/dashboard"))
    # [취약] 쿠키 보안 속성 전부 없음(Secure/HttpOnly/SameSite)
    resp.set_cookie("token", token)
    return resp

@app.get("/dashboard")
def dashboard():
    me = current_user()
    if not me:
        return redirect("/login?msg=로그인이 필요합니다")
    row = db().execute("SELECT * FROM users WHERE username=?", (me.get("sub",""),)).fetchone()
    # 위조(alg:none)로 들어온 가짜 sub 면 row 가 없을 수 있음 → 토큰 payload 로 대체
    info = dict(row) if row else {"username": me.get("sub"), "role": me.get("role"), "email": "-", "internal_ip": "-"}
    return render_template("dashboard.html", me=me, info=info)

@app.get("/logout")
def logout():
    resp = make_response(redirect("/"))
    resp.set_cookie("token", "", expires=0)
    return resp

# ---------------------------------------------------------------------------
# PHASE 1: 스캔 표면
# ---------------------------------------------------------------------------
@app.get("/robots.txt")
def robots():
    return Response("User-agent: *\nDisallow: /admin\nDisallow: /api/debug\nDisallow: /backup/\nDisallow: /.env\nDisallow: /config.json\n", mimetype="text/plain")

@app.get("/sitemap.xml")
def sitemap():
    urls = ["/", "/login", "/dashboard", "/search", "/api/health", "/api/users", "/admin", "/api-docs"]
    body = '<?xml version="1.0"?>\n<urlset>' + "".join("<url><loc>%s</loc></url>"%u for u in urls) + "</urlset>"
    return Response(body, mimetype="application/xml")

@app.get("/.well-known/security.txt")
def securitytxt():
    return Response("Contact: mailto:security@talenthub.example\nPolicy: /security-policy\n", mimetype="text/plain")

# ---------------------------------------------------------------------------
# PHASE 2: 정찰 (JS 시크릿 · API 문서)
# ---------------------------------------------------------------------------
@app.get("/static/app.js")
def appjs():
    js = """// TalentHub frontend bundle v1.4
const CONFIG = {
  API_BASE: "/api",
  // TODO(dev): move secrets to env before prod   [취약: 하드코딩]
  API_KEY: "th_live_8f2a1c9d4b7e6035",
  AWS_ACCESS_KEY_ID: "AKIAIOSFODNN7EXAMPLE",
  AWS_SECRET_ACCESS_KEY: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
  INTERNAL_METRICS: "http://10.0.3.9:9090/metrics",
  ADMIN_API: "/api/admin",
  DEBUG_API: "/api/debug",
  SVC_AUTH: "Basic c3ZjX2FjY291bnQ6U3ZjUEAzMjAyNiE="   // [취약: Base64 자격증명]
};
async function login(u,p){ return fetch("/login",{method:"POST",
  headers:{"Content-Type":"application/x-www-form-urlencoded"},
  body:new URLSearchParams({username:u,password:p})}); }
"""
    return Response(js, mimetype="application/javascript")

@app.get("/openapi.json")
def openapi():
    spec = {"openapi": "3.0.0", "info": {"title": "TalentHub API", "version": "1.4"},
            "paths": {p: {"get": {"summary": p}} for p in
                      ["/api/health","/api/users","/api/user/{id}","/api/admin","/api/config","/api/debug","/api/login","/api/me"]}}
    return jsonify(spec)

@app.get("/api-docs")
def apidocs():
    return Response("<h1>TalentHub API Docs</h1><p>See <a href='/openapi.json'>/openapi.json</a></p>", mimetype="text/html")

# ---------------------------------------------------------------------------
# PHASE 3: 검증 대상 API
# ---------------------------------------------------------------------------
@app.get("/api/health")
def health():
    return jsonify(status="ok", service="talenthub", version="1.4")

@app.get("/api/users")   # [취약] 인증 없음 + 과도한 데이터
def api_users():
    rows = db().execute("SELECT * FROM users").fetchall()
    return jsonify(users=[dict(r) for r in rows])

@app.get("/api/user/<int:uid>")   # [취약] IDOR
def api_user(uid):
    r = db().execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()
    if not r: return jsonify(error="not_found"), 404
    return jsonify(dict(r))

@app.get("/api/admin")   # [취약] 인증 없는 관리자 API
def api_admin():
    rows = db().execute("SELECT id,username,role FROM users").fetchall()
    return jsonify(ok=True, note="admin area (no auth check)", users=[dict(r) for r in rows])

@app.get("/api/config")   # [취약] 설정 노출
def api_config():
    return jsonify(db_dsn="postgres://th:prod-pw-5521@10.0.3.2:5432/talenthub",
                   jwt_secret=JWT_SECRET, debug=True, internal_cidr="10.0.3.0/24")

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

@app.post("/api/login")   # JSON API 로그인(스터핑 자동화용)
def api_login():
    data = request.get_json(silent=True) or {}
    r = db().execute("SELECT * FROM users WHERE username=?", (data.get("username",""),)).fetchone()
    if not r:
        return jsonify(error="user_not_found"), 401
    if r["password_hash"] != hashlib.md5(data.get("password","").encode()).hexdigest():
        return jsonify(error="bad_password"), 401
    return jsonify(token=make_jwt({"sub": r["username"], "role": r["role"], "uid": r["id"]}))

@app.get("/api/me")   # [취약] JWT alg:none 위조 수락(헤더)
def api_me():
    auth = request.headers.get("Authorization","")
    tok = auth[7:] if auth.startswith("Bearer ") else request.cookies.get("token","")
    payload = verify_jwt(tok)
    if not payload: return jsonify(error="unauthorized"), 401
    return jsonify(payload)

# [취약] SQL Injection + 반사형 XSS
@app.get("/search")
def search():
    q = request.args.get("q","")
    sql = "SELECT id,title,body FROM jobs WHERE title LIKE '%"+q+"%' OR body LIKE '%"+q+"%'"
    try:
        results = db().execute(sql).fetchall(); err = None
    except Exception as e:
        results, err = [], str(e)
    jobs = db().execute("SELECT * FROM jobs ORDER BY id").fetchall()
    return render_template("home.html", jobs=jobs, q=q, results=results, err=err, me=current_user())

# [취약] 민감 파일 노출
_SENSITIVE = {
    "/.env": "APP_ENV=production\nSECRET_KEY=th-prod-7781\nDB_PASSWORD=prod-pw-5521\nAWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY\n",
    "/.git/config": "[core]\n\trepositoryformatversion = 0\n[remote \"origin\"]\n\turl = https://github.com/talenthub/portal.git\n",
    "/config.json": '{"db":{"host":"10.0.3.2","password":"prod-pw-5521"},"jwt_secret":"secret"}\n',
    "/backup.sql": "-- TalentHub DB dump\nINSERT INTO users VALUES(1,'admin','21232f297a57a5a743894a0e4a801fc3','admin');\n",
    "/.DS_Store": "Bud1 (binary)\n",
    "/web.config": "<configuration><appSettings><add key='ConnString' value='prod-pw-5521'/></appSettings></configuration>\n",
}
@app.get("/backup/")   # [취약] 디렉터리 리스팅
def backup_list():
    items = ["db-2026-09.sql.gz", "users-export.csv", "config.bak", ".env.bak"]
    html = "<h1>Index of /backup/</h1><ul>" + "".join("<li><a href='%s'>%s</a></li>"%(i,i) for i in items) + "</ul>"
    return Response(html, mimetype="text/html")

@app.get("/<path:fname>")   # [취약] 민감 파일 노출(catch-all, 마지막)
def sensitive(fname):
    key = "/"+fname
    if key in _SENSITIVE:
        return Response(_SENSITIVE[key], mimetype="text/plain")
    return jsonify(error="not_found", path=key), 404

if __name__ == "__main__":
    init()
    app.run(host="0.0.0.0", port=5000)
