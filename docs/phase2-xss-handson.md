# Phase 2 핸즈온 — OpenBoard Stored XSS 직접 수행 기록

> **직접 수행자: 김동욱** · 2026-12-12 · Burp Suite Community v2026.11.3
> 자동 점검(ARTEX·ASM)·AI 안내가 아니라, **분석자가 Burp를 직접 조작해 처음부터 끝까지 재현**한 기록. "도구를 읽을 줄 안다"를 넘어 "직접 취약점을 증명한다"로 넘어간 첫 실습.

---

## 0. 환경 · 원칙

| 항목 | 값 |
| --- | --- |
| 대상 | OpenBoard (Flask) — **격리 로컬 랩** `http://127.0.0.1:8081` |
| 도구 | Burp Suite Community v2026.11.3 (Proxy · Repeater) |
| 프록시 리스너 | `127.0.0.1:8888` (ACME 8080 충돌 회피) |
| 취약점 | Stored XSS (OWASP A03: Injection) |
| 페이로드 | `<script>alert('XSS-dw426')</script>` — **무해한 alert만** (비파괴 원칙) |

> ⚠️ 본인 소유 격리 환경에서만 수행. 실제 자산·외부망 대상 금지(정보통신망법). 방어·탐지 역량 학습(CERT) 목적.

---

## 1. 공격 체인 (4단계)

```
① Proxy로 댓글쓰기 요청 가로채기 (HTTP history)
② Repeater로 복사 → body 에 <script> 주입 → Send
③ 서버가 그대로 저장 (302 FOUND)
④ 브라우저로 게시글 열기 → 스크립트 실행 → alert 팝업 💥
```

---

## 2. 단계별 증거

### ① Proxy → HTTP history — 요청 포착

프록시(8888) 경유 트래픽에서 게시글 보기(`GET /post/1`, 200)와 댓글 쓰기(`POST /post/1/comment`, 302)를 확보. 뒤의 POST가 조작 대상.

![HTTP history](images/phase2-handson-01-http-history.webp)

### ② 요청 해부 — 주입 지점 식별

`POST /post/1/comment` 본문 `author=analyst&body=normal+comment` 에서 **`body=` 값**이 서버가 이스케이프 없이 출력하는 주입 지점임을 확인. (HTTP history는 읽기전용 → Repeater로 복사해 조작)

![요청 본문 해부](images/phase2-handson-02-request-anatomy.png)

### ③ Repeater 주입 → 저장 성공 (302)

`body` 값을 `<script>alert('XSS-dw426')</script>` 로 교체 후 Send.
- Burp가 `Content-Length` 를 34 → 55 로 **자동 재계산**
- Response `HTTP/1.1 302 FOUND` + `Location: /post/1` → 댓글 저장 성공 신호

![Repeater 주입 + 302](images/phase2-handson-03-repeater-inject-302.png)

### ④ 브라우저 실행 — 최종 증거 💥

`http://127.0.0.1:8081/post/1` 접속 시 저장된 스크립트가 **방문자 브라우저에서 실제 실행** → `alert('XSS-dw426')` 팝업.

![alert 실행](images/phase2-handson-04-alert-fired.webp)

---

## 3. 증거의 3단계 (보완 관계)

| 단계 | 증거 | 의미 |
| --- | --- | --- |
| 302 FOUND | 저장 성공 신호 | "받아들여졌다" |
| 응답 HTML 내 날것 `<script>` | 서버가 무력화 안 함 | "저장됐다" |
| **브라우저 alert 팝업** | 실제 실행 | **"피해가 발생한다"** |

---

## 4. 근본 원인 · 영향 · 완화

- **근본 원인**: `templates/post.html` 의 `{{ c['body']|safe }}` — `|safe` 필터가 Jinja2 자동 이스케이프를 비활성화 → `<script>`가 글자가 아닌 **실행 태그**로 전달.
- **영향**: 게시글을 보는 **모든 방문자** 브라우저에서 임의 스크립트 실행 가능. 실제 공격자는 `alert()` 대신 `document.cookie` 탈취 코드로 **세션 하이재킹 → 계정 장악**.
- **완화**:
  1. `|safe` 제거 → Jinja2 자동 이스케이프 복원 (`&lt;script&gt;` 로 중화)
  2. **CSP 헤더**(`Content-Security-Policy`)로 인라인 스크립트 차단
  3. 입력 검증/정규화는 보조 (출력 이스케이프가 1차 방어)

---

## 5. 자동 vs 수동 — 왜 이게 중요한가

- 이 Stored XSS는 댓글 **'쓰기'(비파괴 원칙 위반)** 가 필요해 ARTEX/ASM 자동 스캔에서 제외(Info 1건).
- **사람이 Burp로 직접 요청을 조작**해야만 실증되는 대표 사례 → "자동이 못 잡는 걸 사람이 잡는다"는 **수동 점검의 가치**.
- 탐지 포인트(Phase 3 연결): `POST /post/1/comment` 본문에 `<script>`·`onerror=`·`javascript:` 패턴 → WAF/IDS 시그니처 + 응답 바디 내 미이스케이프 태그 모니터링.

---

## 6. 산출물 위치

- 스크린샷: `docs/images/phase2-handson-01~04.*`
- 관련 문서: [`phase2-burp.md`](phase2-burp.md) (절차 가이드) · [`phase2-xss-evidence.md`](phase2-xss-evidence.md) (증거 종합)
