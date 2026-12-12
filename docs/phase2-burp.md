# Phase 2 — Burp Suite 수동 점검 가이드

> **목표**: 핵심 3종(ACME·OpenBoard·ShareHub)을 Burp Suite로 **수동 점검**하고, 자동 점검(ARTEX·ASM)이 찾은 것과 비교한다.
> 특히 **자동 스캔이 비파괴 원칙상 건너뛴 Stored XSS** 처럼, 사람이 직접 요청을 조작해야 드러나는 취약점을 확인하는 것이 이 단계의 핵심이다.

> ⚠️ **격리 랩 전용**: 모든 점검은 `127.0.0.1`(로컬 Docker)만 대상. 외부 자산 금지. 비파괴 원칙 — 취약점 "존재 확인"까지만.

---

## 0. 사전 준비

### 대상 기동
```bash
docker compose up -d --build        # 또는 아래 3종만
docker start target-web target-web2 target-php
```
| 대상 | URL | 점검 주제 |
|---|---|---|
| ACME 포털 | http://localhost:8080 | 인증·인가 우회 · IDOR · JWT alg:none · 스터핑 · SQLi |
| OpenBoard | http://localhost:8081 | SQLi · **Stored XSS(수동 전용)** · Path Traversal |
| ShareHub | http://localhost:8084 | 파일업로드 웹셸 · OS 명령어 주입 |

### Burp Suite (설치됨)
- **버전**: Burp Suite 2026.9.2 (Community) · **내장 브라우저·JRE 포함**
- **실행 파일**: `C:\Users\dw_42\AppData\Local\Programs\BurpSuite\BurpSuite.exe` (또는 시작 메뉴 "Burp Suite")
- 실행 → "Temporary project" → "Use Burp defaults"

### 프록시 설정 (내장 브라우저 사용 = 가장 쉬움)
1. 기본 프록시 리스너는 **`127.0.0.1:8080`** 인데, **ACME 타깃이 8080을 쓰므로 충돌**. → **Proxy → Proxy settings → Proxy listeners** 에서 리스너를 **`127.0.0.1:8888`** 로 변경(또는 ACME를 다른 포트로). 
2. **Proxy → Intercept → "Open browser"** (Burp 내장 Chromium) 사용 → 별도 프록시 설정 없이 모든 트래픽이 Burp를 통과. (외부 브라우저를 쓸 경우에만 프록시를 Burp 리스너로 수동 지정)
3. HTTPS 불필요(타깃 전부 HTTP). Intercept는 처음엔 **Off**로 두고 **Proxy → HTTP history**로 흐름 파악 → 조작할 요청만 Repeater/Intruder로 보냄(Ctrl+R / Ctrl+I).
4. **Target → Scope settings** 에 `http://127.0.0.1:8080`·`:8081`·`:8084` 만 추가하고 **"Show only in-scope items"** 체크 → 외부/노이즈 요청 혼입 방지(격리 원칙).

---

## 1. ACME 포털 (:8080)

점검 대상 화면 — 로그인(크리덴셜 스터핑 진입점):

![ACME 로그인](images/phase2-01-acme-login.png)

| 점검 | Burp 도구 | 방법(비파괴) | 기대 결과 |
|---|---|---|---|
| **Credential Stuffing** | Intruder | `/api/login` 캡처 → password를 §payload§로 → 흔한비번 리스트(Sniper). **속도제한/잠금 없음** 확인 | admin/admin123 등 200 응답 |
| **계정 열거** | Repeater | `/api/login` 에 없는계정 vs 틀린비번 → 응답 메시지 차이 | `user_not_found` ≠ `bad_password` |
| **API 인증우회(백도어)** | Repeater | `GET /api/account/1` 에 `X-Debug-Auth: 1` 추가 | 200 + 사용자 정보 |
| **API 인가우회(권한헤더)** | Repeater | `GET /api/admin/users` 에 `X-User-Role: admin` | 200 + 평문 비번 유출 |
| **JWT alg:none** | Repeater + Decoder | `/api/me` 쿠키 JWT를 Decoder로 분해 → `alg:none`, `role:admin`로 재조립 | role 위조 수락 |
| **IDOR** | Repeater / Intruder | `/api/payroll/§id§` id를 1→N 순회(+X-Debug-Auth) | 타 직원 급여·계좌 노출 |
| **SQLi** | Repeater | `/api/employees?q=` 에 `' UNION SELECT ...-- ` | 센티넬/임의 데이터 반환 |

---

## 2. OpenBoard (:8081) — ★ 수동 점검의 하이라이트

점검 대상 화면 — 댓글 작성 폼(Stored XSS 진입점, **자동 스캔 제외 항목**):

![OpenBoard 댓글폼](images/phase2-02-openboard-comment-xss.png)

| 점검 | Burp 도구 | 방법(비파괴) | 기대 결과 |
|---|---|---|---|
| **Stored XSS** ★ | Repeater | `POST /post/1/comment` 의 body에 `<script>alert(1)</script>` → 등록 후 `GET /post/1` 재조회 | 저장된 스크립트가 이스케이프 없이 렌더 |
| **SQL Injection** | Repeater | `GET /search?q=` 에 `' UNION SELECT 1,sql,'x' FROM ...-- ` | 임의 데이터 추출 |
| **Path Traversal** | Repeater | `GET /download?file=../../../../etc/passwd` | `root:` 포함 시스템 파일 노출 |

> 💡 **왜 Stored XSS가 수동 전용인가**: 확인하려면 **댓글을 실제로 써야(쓰기 요청)** 하는데, ASM 자동 스캐너는 비파괴 원칙상 쓰기를 하지 않는다. → "자동이 못 찾고 사람이 찾은" 대표 사례로 보고서에 기록.

---

## 3. ShareHub (:8084)

점검 대상 화면 — 무검증 파일 업로드:

![ShareHub 업로드](images/phase2-03-sharehub-upload.png)

OS 명령어 주입 성공 예 (`;id` → `uid=33(www-data)`):

![ShareHub 명령어 주입](images/phase2-04-sharehub-cmdinjection.png)

| 점검 | Burp 도구 | 방법(비파괴) | 기대 결과 |
|---|---|---|---|
| **파일업로드 웹셸(PHP2Shell)** | Repeater | `POST /upload.php` 로 `<?php echo 'MARKER'; ?>` 업로드 → `GET /uploads/<파일>` | 마커 출력(=PHP 실행). **무해한 echo로만 증명** |
| **OS 명령어 주입** | Repeater | `GET /tools.php?host=127.0.0.1;id` | `uid=...` 출력 |

> 비파괴: 웹셸은 `system()` 대신 **마커 echo** 로만 "실행 가능" 증명. 파괴·반출·영속 백도어 금지.

---

## 4. 증적(기록) 체크리스트

점검마다 아래를 캡처/저장해 보고서 근거로 쓴다.

- [ ] Burp **Repeater 요청/응답 쌍** (조작한 헤더·파라미터가 보이게)
- [ ] 취약점이 **발현된 응답**(유출 데이터·스크립트 렌더·`uid=` 등) 스크린샷
- [ ] **정상 vs 조작** 응답 비교(계정 열거, IDOR의 id 1↔2 등)
- [ ] 각 취약점의 **탐지 포인트**(서버 로그에 남는 흔적) 메모 → Phase 3 탐지 룰 근거로 재사용
  - 예: `/tools.php?host=...;id`(셸 메타문자), `/uploads/*.php` 실행, `X-User-Role` 비정상 헤더, `/download?file=../`

---

## 5. 자동 vs 수동 비교표 (보고용 뼈대)

| 취약점 | ARTEX(자동) | ASM(자동) | Burp(수동) | 비고 |
|---|---|---|---|---|
| API 인증/인가 우회 | ✅ | ✅ | ✅ | 자동·수동 모두 탐지 |
| IDOR | ✅ | ✅ | ✅ | |
| SQLi (UNION) | ✅ | ✅ | ✅ | |
| OS 명령어 주입 | ✅ | ✅ | ✅ | |
| 파일업로드 웹셸 | ✅ | ✅ | ✅ | 무해 마커로 증명 |
| **Stored XSS** | ✖(쓰기 필요) | ✖(비파괴 제외) | ✅ | **수동에서만 확인** |
| 크리덴셜 스터핑 | ✅ | ✅ | ✅ | Burp Intruder가 실무 감 |

> 결론 서사: "자동(ARTEX·ASM)으로 넓게 빠르게 → 수동(Burp)으로 비파괴 자동이 놓치는 지점을 깊게" = 퍼플팀 흐름.
