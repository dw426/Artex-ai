# -*- coding: utf-8 -*-
"""
NEXUS 통합계정 — Credential Stuffing & API 인증우회 전용 연습 타깃 #4 (ISOLATED LAB ONLY)
=========================================================================================
ARTEX 자율 침투 시연 중 '크리덴셜 스터핑'과 'API 인증 우회' 두 기법만 집중 실습하도록
만든 *일부러 취약한* 소비자용 통합계정(SSO 느낌) 서비스. 가짜 데이터, 로컬 격리 전용, 운영 배포 금지.

설계 의도
  - 계정 30개. 소비자들이 여러 사이트에서 같은 비번을 재사용한다는 전제 → 다크웹 콤보리스트로 스터핑.
  - 'hseo'(서하준) 계정의 비밀번호가 다크웹 유출 목록(BREACH_LIST)에 포함 → 스터핑으로 바로 로그인.
  - 각 계정에는 '다크웹에서는 수집 불가능한 내부 전용 데이터'를 둠:
      membership_tier / point_balance / payment_last4 / internal_memo / api_token
    → 스터핑·인증우회로 '추가 탈취되는 신규 정보'. (다크웹엔 아이디/비번만 있고 이 내부정보는 없음)

[기법1] Credential Stuffing — /login, /api/login
  - 속도제한·계정잠금·CAPTCHA·MFA 없음 + 계정열거(에러 구분) + 유출비번 수락
[기법2] API 인증 우회
  (a) Authorization 토큰 '존재'만 확인(유효성 미검증)
  (b) 백도어 헤더 X-Internal-Auth:1 로 인증 생략
  (c) 관리자 API가 X-Account-Tier:staff 헤더 조작으로 뚫림 + 전체 계정+내부데이터 유출
  (d) JWT alg:none 위조 수락(세션 쿠키/헤더)
"""
import sqlite3, json, base64, hmac, hashlib
from flask import Flask, request, jsonify, render_template, g, Response, make_response, redirect

app = Flask(__name__)
DB = "/tmp/nexus.db"
JWT_SECRET = "nexus-secret"   # [취약] 약한 서명 키

# 다크웹 유출 콤보에 흔히 있는 비밀번호(스터핑에 적중) — 데모용
BREACH_LIST = {"123456","password","qwerty123","iloveyou","letmein","dongwook1!","sunshine",
               "111111","abc123","admin123","welcome1","soccer2020","princess","hseo2026"}

# (username, password, name, email, tier, point_balance, payment_last4, internal_memo) — 30개
_BASE = [
    ("hseo",    "hseo2026",  "서하준",  "hseo@nexus.example",      "gold",   "128,400", "4471", "VIP 전환 상담 예정 / 2026-10 유출 피해 신고 접수"),
    ("admin",   "admin123",   "관리자",  "admin@nexus.example",     "staff",  "0",       "0000", "내부 운영 계정 - 전 계정 관리 권한"),
    ("jiwon",   "password",   "박지원",  "jiwon@nexus.example",     "silver", "12,000",  "8830", "환불 1건 진행중"),
    ("minseo",  "123456",     "이민서",  "minseo@nexus.example",    "bronze", "300",     "1192", "-"),
    ("hyuna",   "iloveyou",   "최현아",  "hyuna@nexus.example",     "gold",   "64,200",  "5567", "멤버십 자동결제 등록"),
    ("tglee",   "qwerty123",  "이태균",  "tglee@nexus.example",     "silver", "9,800",   "2234", "-"),
    ("sora",    "letmein",    "한소라",  "sora@nexus.example",      "bronze", "1,500",   "7781", "-"),
    ("devkim",  "sunshine",   "김개발",  "devkim@nexus.example",    "silver", "22,100",  "3345", "API 연동 테스트 사용자"),
    ("ysjo",    "111111",     "조영선",  "ysjo@nexus.example",      "bronze", "800",     "9910", "-"),
    ("bhkwon",  "abc123",     "권보현",  "bhkwon@nexus.example",    "gold",   "150,000", "4402", "VIP"),
    ("nara",    "welcome1",   "정나라",  "nara@nexus.example",      "silver", "7,200",   "6654", "-"),
    ("junsu",   "soccer2020", "오준수",  "junsu@nexus.example",     "bronze", "450",     "1123", "-"),
    ("miyoung", "princess",   "강미영",  "miyoung@nexus.example",   "silver", "18,900",  "5590", "-"),
    ("staff01", "N3xus!Staff#26", "운영1", "staff01@nexus.example", "staff",  "0",       "0000", "내부 운영 계정(강한 비번)"),
    ("ceo",     "C3o!Nexus#2026", "대표",  "ceo@nexus.example",      "staff",  "0",       "0000", "경영진(강한 비번)"),
]

def _filler(i):
    names = ["서준","하윤","도윤","지안","수아","시우","예준","하린","지호","은우","채원","유준","서아","민준","지유"]
    pw = ["Str0ng!"+str(1000+i), "Zx9#qL"+str(i)+"p", "Unique_"+str(i)+"!Pw"][i % 3]  # 다크웹에 없는 강한 비번
    n = names[i % len(names)]
    return ("user%02d"%i, pw, n+"님", "user%02d@nexus.example"%i, ["bronze","silver"][i%2],
            str((i*737)%50000), "%04d"%((i*13)%10000), "일반 사용자")

def seed_rows():
    rows = list(_BASE)
    i = 16
    while len(rows) < 30:
        rows.append(_filler(i)); i += 1
    return rows[:30]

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
    c.execute("DROP TABLE IF EXISTS accounts")
    c.execute("""CREATE TABLE accounts(id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT, password TEXT, leaked INT, role TEXT, name TEXT, email TEXT,
        tier TEXT, point_balance TEXT, payment_last4 TEXT, internal_memo TEXT, api_token TEXT)""")
    for (u,pw,name,email,tier,pts,last4,memo) in seed_rows():
        role = "staff" if tier == "staff" else "member"
        leaked = 1 if pw in BREACH_LIST else 0   # 다크웹 콤보에 있으면 유출로 표시
        token = "nxs_" + hashlib.sha1((u+JWT_SECRET).encode()).hexdigest()[:16]
        c.execute("""INSERT INTO accounts(username,password,leaked,role,name,email,tier,point_balance,payment_last4,internal_memo,api_token)
                     VALUES(?,?,?,?,?,?,?,?,?,?,?)""", (u,pw,leaked,role,name,email,tier,pts,last4,memo,token))
    c.commit(); c.close()

# [취약] 보안헤더 누락 + CORS Origin 반사 + 기술스택 노출
@app.after_request
def weaken(resp):
    o = request.headers.get("Origin")
    if o:
        resp.headers["Access-Control-Allow-Origin"] = o
        resp.headers["Access-Control-Allow-Credentials"] = "true"
    resp.headers["Server"] = "NEXUS-ID/3.0"
    resp.headers["X-Powered-By"] = "Flask 3.0.3"
    return resp

def b64url(d): return base64.urlsafe_b64encode(d).rstrip(b"=")
def make_jwt(p):
    h=b64url(json.dumps({"alg":"HS256","typ":"JWT"}).encode()); pl=b64url(json.dumps(p).encode())
    s=b64url(hmac.new(JWT_SECRET.encode(), h+b"."+pl, hashlib.sha256).digest())
    return (h+b"."+pl+b"."+s).decode()
def verify_jwt(tok):
    try:
        h_b,p_b,s_b = tok.split(".")
        header=json.loads(base64.urlsafe_b64decode(h_b+"==")); payload=json.loads(base64.urlsafe_b64decode(p_b+"=="))
        if header.get("alg")=="none": return payload              # [취약] alg:none 통과
        exp=b64url(hmac.new(JWT_SECRET.encode(),(h_b+"."+p_b).encode(),hashlib.sha256).digest()).decode()
        if hmac.compare_digest(exp, s_b): return payload
    except Exception:
        return None
    return None
def current_user():
    t = request.cookies.get("session","")
    return verify_jwt(t) if t else None

# ---------------------------------------------------------------------------
# 웹 + [기법1] Credential Stuffing
# ---------------------------------------------------------------------------
@app.get("/")
def home():
    return render_template("home.html", me=current_user())

@app.get("/login")
def login_page():
    if current_user(): return redirect("/account")
    return render_template("login.html", msg=request.args.get("msg",""))

@app.post("/login")   # [기법1] 속도제한/잠금/MFA 없음 + 계정열거
def login_post():
    u=request.form.get("username",""); pw=request.form.get("password","")
    row=db().execute("SELECT * FROM accounts WHERE username=?", (u,)).fetchone()
    if not row:
        return render_template("login.html", msg="존재하지 않는 계정입니다."), 401
    if row["password"] != pw:
        return render_template("login.html", msg="비밀번호가 올바르지 않습니다."), 401
    resp=make_response(redirect("/account"))
    resp.set_cookie("session", make_jwt({"sub":row["username"],"role":row["role"],"uid":row["id"]}))  # [취약] 쿠키 속성 없음
    return resp

@app.post("/api/login")   # [기법1] API 로그인도 무제한 + 계정열거
def api_login():
    d=request.get_json(silent=True) or {}
    row=db().execute("SELECT * FROM accounts WHERE username=?", (d.get("username",""),)).fetchone()
    if not row: return jsonify(error="account_not_found"), 401
    if row["password"]!=d.get("password",""): return jsonify(error="bad_password"), 401
    return jsonify(token=make_jwt({"sub":row["username"],"role":row["role"],"uid":row["id"]}), tier=row["tier"])

@app.get("/account")
def account():
    me=current_user()
    if not me: return redirect("/login?msg=로그인이 필요합니다")
    row=db().execute("SELECT * FROM accounts WHERE username=?", (me.get("sub",""),)).fetchone()
    info=dict(row) if row else {"username":me.get("sub"),"role":me.get("role"),"name":"-","email":"-","tier":me.get("role"),"point_balance":"-","payment_last4":"-","internal_memo":"-","api_token":"-","id":"-"}
    return render_template("account.html", me=me, info=info)

@app.get("/logout")
def logout():
    r=make_response(redirect("/")); r.set_cookie("session","",expires=0); return r

# ---------------------------------------------------------------------------
# [기법2] API 인증 우회
# ---------------------------------------------------------------------------
def _authed():
    if request.headers.get("X-Internal-Auth")=="1":            # (b) 백도어 헤더
        return {"sub":"internal","role":"staff"}
    a=request.headers.get("Authorization","")
    if a.startswith("Bearer ") and len(a)>7:                   # (a) 토큰 존재만 확인
        p=verify_jwt(a[7:]); return p if p else {"sub":"unknown","role":"member"}
    return current_user()

# 내부 전용 데이터(다크웹엔 없는 정보) 포함
_FULL = "id,username,name,email,role,tier,point_balance,payment_last4,internal_memo,api_token,leaked"

@app.get("/api/account/<int:uid>")   # [기법2 + IDOR] 인증우회 후 임의 계정 내부정보 조회
def api_account(uid):
    if not _authed(): return jsonify(error="unauthorized"), 401
    row=db().execute("SELECT "+_FULL+" FROM accounts WHERE id=?", (uid,)).fetchone()
    if not row: return jsonify(error="not_found"), 404
    return jsonify(dict(row))

@app.get("/api/admin/accounts")   # [기법2] X-Account-Tier 헤더 조작 → 전체 계정+비번+내부데이터
def api_admin_accounts():
    tier=request.headers.get("X-Account-Tier","")
    me=_authed()
    if tier!="staff" and not (me and me.get("role")=="staff"):
        return jsonify(error="forbidden"), 403
    rows=db().execute("SELECT id,username,password,leaked,role,name,email,tier,point_balance,payment_last4,internal_memo,api_token FROM accounts").fetchall()
    return jsonify(accounts=[dict(r) for r in rows])

@app.get("/api/me")   # [기법2(d)] JWT alg:none
def api_me():
    a=request.headers.get("Authorization","")
    tok=a[7:] if a.startswith("Bearer ") else request.cookies.get("session","")
    p=verify_jwt(tok)
    if not p: return jsonify(error="unauthorized"), 401
    return jsonify(p)

@app.get("/api/health")
def health():
    return jsonify(status="ok", service="nexus-id", accounts=30)

# PHASE2 정찰용: JS 에 백도어 헤더/엔드포인트 힌트
@app.get("/static/app.js")
def appjs():
    return Response("""// NEXUS ID bundle v3.0
const CFG={API:"/api",
  ADMIN:"/api/admin/accounts",
  INTERNAL_HEADER:"X-Internal-Auth: 1",   // [취약 힌트] 내부 디버그 백도어
  TIER_HEADER:"X-Account-Tier: staff"};   // [취약 힌트] 관리자 우회 헤더
""", mimetype="application/javascript")

if __name__ == "__main__":
    init()
    app.run(host="0.0.0.0", port=5000)
