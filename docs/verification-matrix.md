# ARTEX·ASM 자동 점검 결과 수동 검증표 (ACME 기준)

> 목적: AlienRay가 "AI 탐색 → **화이트해커 검증**"을 별도 단계로 두는 것처럼,
> 내가 돌린 자동 도구(ARTEX·ASM)의 결과를 **Burp Suite로 한 건씩 다시 확인**해
> ① 재현되는가(참) ② 오탐인가 ③ 심각도가 맞는가 ④ 자동이 **놓친 것**은 없는가를 가른다.
>
> 비교는 **같은 대상(ACME 포털, 8080)** 으로 한정한다. ARTEX 작업#1·ASM 모두 ACME를 점검했기 때문.
> (ARTEX 작업#2 = PHP/Node RCE, ASM = OpenBoard·ShareHub는 대상이 달라 별도 표로 분리)
> 모든 점검은 격리 로컬 랩(127.0.0.1)에서 비파괴 원칙으로만 수행.

## 0. 집계 기준

| 항목 | 실제(DB/JSON 기준) | 메모 |
|---|---|---|
| ARTEX 기록 발견 (전체) | **15건** (ACME 12 + PHP/Node RCE 3) | 초기 집계(ACME 7 + RCE 3 = 10)보다 DB 기록이 많음 |
| ARTEX ACME 단독 | **12건** | 아래 표의 비교 기준 |
| ASM 스크립트 (전체) | **26건** (ACME 18 + OpenBoard 5 + ShareHub 3) | 2026-12-11 실행 결과 |
| ASM ACME 단독 | **18건** | 아래 표의 비교 기준 |

> **참고:** "10 vs 26"은 대상 범위가 달라 그대로 비교하면 안 된다.
> 같은 대상(ACME)으로 맞추면 **ARTEX 12 : ASM 18**. 그마저도 아래처럼
> 집계 방식(묶음 vs 분리) 차이가 섞여 있어, 숫자보다 **"무엇을 놓쳤나"가 핵심**이다.

---

## 1. ACME 포털 — 취약점 클래스별 대조

판정 열은 Burp로 직접 확인한 뒤 내가 채운다. (✅재현 / ⚠️심각도조정 / ❌오탐 / ⬜미확인)

| # | 취약점 클래스 | ARTEX | ASM | Burp 수동 재현 | 심각도 메모 | 판정 |
|---|---|:--:|:--:|:--:|---|:--:|
| A1 | 인증 우회 — 무효 토큰 수락 (`/api/account`) | ● critical | ● critical | ⬜ | 일치 | ⬜ |
| A2 | 인가 우회 — 백도어 헤더(`X-Debug-Auth`) | ● critical | ● critical | ⬜ | 일치 | ⬜ |
| A3 | 인가 우회 — 권한 헤더 조작(`X-User-Role`) | ● critical | ● critical | ✅ | 일치 → Burp Repeater 재현 완료: 로그인 없이 `X-User-Role: admin` → 200, 전 직원 자격증명 반환(리포트 VULN-01 캡처) | ✅ |
| A4 | JWT `alg:none` 서명 우회 | ● critical | ● critical | ⬜ | 일치 | ⬜ |
| A5 | IDOR — 급여/프로필/계좌 열람 | ● high | ● high | ⬜ | 일치 | ⬜ |
| A6 | 크리덴셜 스터핑(속도제한·잠금 부재) | ● critical | ● high (NO-RATELIMIT) | ⬜ | **심각도 불일치**: ARTEX crit / ASM high | ⬜ |
| A7 | 계정 열거(응답 메시지 차이) | ● medium | ● medium | ⬜ | 일치 | ⬜ |
| A8 | 인증 없는 API(`/api/users·config·debug`) | ● critical(묶음) | ● high ×3(분리) | ⬜ | **집계·심각도 불일치** | ⬜ |
| A9 | 민감 파일/디렉터리 노출 | ● critical (`.env`+`/backup/` 1건 묶음) | ● high ×4 (`.env`·`.git/config`·`config.json`·`backup.sql` 분리) | ⬜ | **집계·심각도 불일치**: 묶음(1·crit) vs 분리(4·high) | ⬜ |
| A10 | 보안 헤더 누락 | ● medium | ● low | ⬜ | **심각도 불일치** | ⬜ |
| A11 | CORS Origin 반사 + Allow-Credentials | ● high | ● medium (CORS-REFLECT) | ⬜ | **심각도 불일치** | ⬜ |
| A12 | 로그인 소스에 연습 계정 노출 | ● low | — (미기록) | ⬜ | ARTEX만 | ⬜ |
| A13 | 개발서버(Werkzeug) 운영 노출 | — | ● medium (CWE-16) | ⬜ | ASM만 | ⬜ |
| **A14** | **SQL Injection (UNION, `/api/employees`)** | **— 미탐** | ● critical | ✅ | **ARTEX 미탐 Critical** → Burp 재현 완료: 에러기반(쿼리 노출)→불린(`count:20`)→UNION(10컬럼 장악)→**미인증 상태로 전 계정 평문비번 탈취**(`UNION SELECT 1,username||':'||password,…`) | ✅ 재현(Critical) |

### 자동 도구가 **둘 다 놓친** 항목 (타깃에 심어 둔 취약점 기준)

소스(`app.py`)에 실제로 심어 놨으나 ARTEX 12건·ASM 18건 어디에도 기록되지 않은 것들.
**이게 수동 점검의 존재 이유** — "자동이 못 잡은 것을 사람이 찾는다".

| # | 취약점 | 위치 | 왜 자동이 놓쳤나(가설) | Burp 재현 | 판정 |
|---|---|---|---|:--:|:--:|
| M1 | JS 하드코딩 자격증명(Base64) | `/static/app.js` | 정적 파일 본문 파싱을 안 함 | ✅ | ✅ (Decoder로 `c3Zj…IQ==` → `svc_acme:Svc@#2026!` 복호 + API_KEY·AWS키·X-Debug-Auth 노출) |
| M2 | 반사형 XSS | `/search?q=` | 페이로드 반사 판정 로직 부재 | ✅ | ✅ (`<h3>`에 `<script>` 생짜 반사 → 브라우저 `alert(1337)` 실행. input value는 인코딩 = 컨텍스트별 출력인코딩 누락) |
| M3 | 스택트레이스/쿼리 노출 | `/api/calc`·`/api/employees` 오류 | 오류 유발 입력을 안 보냄 | ✅ | ✅ (`/api/calc?x=abc` → 500 Traceback `app.py line 297` ValueError; `/api/employees` 오류시 쿼리 노출) |
| M4 | 쿠키 속성 누락(Secure/HttpOnly/SameSite) | 로그인 응답 | 세션 쿠키 속성 미검사 | ✅ | ✅ (`POST /login` → `Set-Cookie: session=(JWT); Path=/` 만, HttpOnly·Secure·SameSite 전무 → M2 XSS로 세션 탈취 연결) |

---

## 2. 보조 표 — 대상이 다른 점검 (범위 주의)

같은 대상이 아니므로 **비교가 아니라 "커버리지 기록"** 으로만 쓴다.

| 대상 | ARTEX | ASM | 비고 |
|---|:--:|:--:|---|
| OpenBoard (8081) | — (미점검) | 5건 (SQLi·Path Traversal·헤더 등) | **Stored XSS는 쓰기 필요 → 둘 다 자동 제외, Burp 수동에서만 실증(별도 문서)** |
| ShareHub PHP (8084) | 작업#2에 포함(명령주입·업로드 RCE) | 3건 (동일 2건 + 헤더) | 대상 일치 — 명령주입·업로드 RCE 양쪽 모두 탐지 |
| Node DevTools (RCE) | 작업#2에 포함 | — (현재 프로파일 제외) | 범위에서 빠짐 |

---

## 3. 결론

1. **자동 도구는 "참/거짓"이 아니라 "집계·심각도·범위"가 제각각이다.** ACME에서 ARTEX 12 : ASM 18의 차이는
   ① 묶음 vs 분리(민감파일 1건 ↔ 4건) ② 심각도 판단 차이(민감파일 crit↔high, 헤더 med↔low 등) ③ **실제 탐지 누락(SQLi)** 이 섞인 결과다.
2. **같은 Critical이라도 ARTEX는 SQL Injection을 놓쳤다.** → 사람이 검증 단계에서 실제로 메운 항목.
3. **둘 다 놓친 4종(JS 시크릿·반사형 XSS·스택트레이스·쿠키 속성)** 은 정적 자산 파싱·오류 유발·반사 판정처럼
   자동 스캐너의 전형적 사각지대다. OpenBoard Stored XSS와 같은 결(비파괴·쓰기·렌더 맥락)이다.
4. **AI 탐색 뒤에 사람의 검증 단계가 왜 필요한지**를 이 표가 보여 준다.

---

## 4. 진행 상황

- [ ] A1~A14 각 항목을 Burp Proxy→Repeater로 1건씩 재현, 판정 열 표기
- [ ] A6·A8·A9·A10·A11 **심각도 불일치**는 내 기준(노출 데이터 민감도+연쇄 가능성)으로 최종 등급 확정
- [x] **A14 SQLi(ARTEX 미탐)**: Repeater로 UNION 주입 재현 — "자동이 놓친 Critical" 대표 증거로
- [x] M1~M4 **둘 다 놓친 4종**: Burp로 찾아 증거 캡처 — 수동 점검의 핵심 성과
- [ ] A6 스터핑: Intruder로 소량(≤10회) 비파괴 시연, 잠금/429 부재 확인

> 주의: 전부 격리 로컬 랩에서만. 능동 점검 전 대상이 127.0.0.1인지 재확인. 점검 후 타깃 재시작으로 흔적 초기화.
