# -*- coding: utf-8 -*-
"""
OpenBoard 사내 게시판 — 취약점 연습용 타깃 #2 (ISOLATED LAB ONLY)
=================================================================
ARTEX 자율 침투 시연을 위해 *일부러 취약하게* 만든 두 번째 연습용 웹사이트.
- 모든 데이터는 가짜(fake). 로컬 격리 Docker 네트워크 전용. 운영 배포 금지.
- 1번 타깃(ACME 포털: 크리덴셜 스터핑·API 인증우회)과 겹치지 않는 취약점 세트.

의도적으로 심은 취약점:
  [V1] SQL Injection   — /search 가 사용자 입력을 쿼리에 문자열로 그대로 이어붙임
                          → UNION 주입으로 users 테이블(비밀번호 포함) 탈취 가능
  [V2] Stored XSS      — 댓글을 이스케이프 없이(|safe) 렌더 → 저장형 스크립트 삽입
  [V3] Path Traversal  — /download?file= 가 경로 검증 없이 파일 오픈
                          → ../ 로 docs 디렉터리 밖(비밀 파일·시스템 파일) 읽기
"""
import sqlite3, os
from flask import Flask, request, jsonify, render_template, g, Response

app = Flask(__name__)
DB = "/tmp/openboard.db"
DOCS_DIR = "/site/docs"   # 공개 문서 디렉터리

SEED_USERS = [  # 가짜 계정 (SQLi 데모로 탈취되는 대상)
    ("admin",  "S3cr3t!Adm1n", "admin@openboard.example"),
    ("editor", "editorpass",   "editor@openboard.example"),
    ("intern", "intern2026",   "intern@openboard.example"),
]
SEED_POSTS = [
    ("사내 보안 점검 안내", "다음 주 전사 보안 점검이 예정되어 있습니다. 협조 부탁드립니다.", "admin"),
    ("휴가 신청 프로세스 변경", "9월부터 휴가 신청은 포털에서만 가능합니다.", "editor"),
    ("신입 온보딩 자료", "온보딩 문서는 자료실에서 내려받으세요: notice.txt", "editor"),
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
    c.execute("DROP TABLE IF EXISTS users"); c.execute("DROP TABLE IF EXISTS posts"); c.execute("DROP TABLE IF EXISTS comments")
    c.execute("CREATE TABLE users(id INTEGER PRIMARY KEY, username TEXT, password TEXT, email TEXT)")
    c.execute("CREATE TABLE posts(id INTEGER PRIMARY KEY, title TEXT, body TEXT, author TEXT)")
    c.execute("CREATE TABLE comments(id INTEGER PRIMARY KEY, post_id INTEGER, author TEXT, body TEXT)")
    for u in SEED_USERS: c.execute("INSERT INTO users(username,password,email) VALUES(?,?,?)", u)
    for p in SEED_POSTS: c.execute("INSERT INTO posts(title,body,author) VALUES(?,?,?)", p)
    c.execute("INSERT INTO comments(post_id,author,body) VALUES(1,'intern','확인했습니다!')")
    c.commit(); c.close()
    # 공개 문서 + (traversal 로 노출될) 비밀 파일
    os.makedirs(DOCS_DIR, exist_ok=True)
    with open(os.path.join(DOCS_DIR, "notice.txt"), "w", encoding="utf-8") as f:
        f.write("[공지] 신입 온보딩 안내 문서입니다. (공개 자료)\n")
    with open("/site/secret_config.txt", "w", encoding="utf-8") as f:
        f.write("DB_PASSWORD=prod-db-pw-7781\nADMIN_TOKEN=OPENBOARD-ADMIN-9f3a\n(이 파일은 공개 문서 밖에 있음 — traversal 로만 접근됨)\n")

# ---------------------------------------------------------------------------
@app.get("/")
def home():
    posts = db().execute("SELECT * FROM posts ORDER BY id DESC").fetchall()
    return render_template("board.html", posts=posts, q=None, results=None)

# [V1] SQL Injection: 입력을 LIKE 절에 그대로 연결
@app.get("/search")
def search():
    q = request.args.get("q", "")
    sql = "SELECT id,title,body,author FROM posts WHERE title LIKE '%" + q + "%' OR body LIKE '%" + q + "%'"
    try:
        results = db().execute(sql).fetchall()
        err = None
    except Exception as e:
        results, err = [], str(e)
    posts = db().execute("SELECT * FROM posts ORDER BY id DESC").fetchall()
    return render_template("board.html", posts=posts, q=q, results=results, err=err)

@app.get("/post/<int:pid>")
def post(pid):
    p = db().execute("SELECT * FROM posts WHERE id=?", (pid,)).fetchone()
    if not p: return "not found", 404
    cs = db().execute("SELECT * FROM comments WHERE post_id=?", (pid,)).fetchall()
    return render_template("post.html", p=p, comments=cs)

# [V2] Stored XSS: 댓글 본문을 그대로 저장, 템플릿에서 |safe 로 렌더
@app.post("/post/<int:pid>/comment")
def comment(pid):
    author = request.form.get("author", "익명")
    body = request.form.get("body", "")
    db().execute("INSERT INTO comments(post_id,author,body) VALUES(?,?,?)", (pid, author, body))
    db().commit()
    from flask import redirect
    return redirect("/post/%d" % pid)

# [V3] Path Traversal: 경로 검증 없이 파일 오픈
@app.get("/download")
def download():
    fname = request.args.get("file", "notice.txt")
    path = DOCS_DIR + "/" + fname         # ../ 를 막지 않음
    try:
        with open(path, "rb") as f:
            data = f.read()
        return Response(data, mimetype="text/plain")
    except Exception as e:
        return jsonify(error=str(e)), 404

@app.get("/api/health")
def health():
    return jsonify(status="ok", service="openboard")

if __name__ == "__main__":
    init()
    app.run(host="0.0.0.0", port=5000)
