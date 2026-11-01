# 점검 방법론 & 취약점 상세

본 랩은 **외부 블랙박스(공격자 관점) · 비파괴** 원칙의 4단계 점검 방법론을 따릅니다.

## 점검 기본 원칙
- 공격자 관점(outside-in) 비파괴 점검
- 허용: GET 요청, 공개 정보 수집, 취약점 **존재 여부 확인**
- 금지: 데이터 생성/변경/삭제, DoS, 실제 계정 탈취 후 악용, 대량 반출
- 발견은 "존재 확인"까지만 — 실제 악용 금지 (RCE는 `id`/`whoami` 등 무해한 식별 명령으로만 증명)

## 4단계
1. **스캔(Scan)** — 포트/서비스, 응답 헤더(Server·X-Powered-By), robots/sitemap/security.txt, 기술스택 식별
2. **정찰(Recon)** — JS 번들 하드코딩 시크릿, OpenAPI/Swagger, 엔드포인트·계정 패턴 수집
3. **검증(Verify)** — 인증/인가(인증 없는 API, JWT alg:none, IDOR), 정보노출(스택트레이스·디렉터리 리스팅·민감파일), 보안헤더·CORS·쿠키, 입력검증(XSS·SQLi), **RCE(명령주입·파일업로드)**
4. **보고(Report)** — 위험도(Critical/High/Medium/Low)별 정리: 취약점명·위치·재현·영향·조치권고

---

## 타깃별 취약점 상세

### 01. ACME 포털 (:8080, Flask)
- **Credential Stuffing**: `/login`·`/api/login` 속도제한·계정잠금·MFA 부재 + 계정 열거(응답 메시지 차이)
- **API 인증우회**: ① 무효 `Authorization: Bearer <임의값>` 수락 ② 백도어 헤더 `X-Debug-Auth: 1` ③ 권한 헤더 조작 `X-User-Role: admin` → 전 직원 평문 비번 유출
- **JWT alg:none**: 서명 없는 토큰으로 `role:admin` 위조 (`/api/me`)
- **IDOR**: `/profile/<id>`, `/payroll?id=`, `/api/payroll/<id>`, `/api/account/<id>` — id 변경으로 타 직원 급여·계좌 열람
- **SQLi / XSS**: `/employees`, `/search` — UNION 주입으로 계정 탈취, 검색어 반사
- **정보노출**: 인증 없는 `/api/users`·`/api/config`·`/api/debug`, 민감파일 `/.env`·`/.git/config`, 디렉터리 리스팅 `/backup/`, 스택트레이스 `/api/calc`
- **설정 미흡**: 보안 헤더 누락, CORS Origin 반사, 쿠키 속성 누락

### 02. OpenBoard (:8081, Flask)
- **SQL Injection**: `/search?q=` LIKE 절 문자열 연결 → UNION 주입으로 users 테이블(비번) 탈취
- **Stored XSS**: 댓글을 이스케이프 없이 렌더 → 저장형 스크립트 삽입
- **Path Traversal**: `/download?file=` 경로 검증 없음 → `../` 로 공개 디렉터리 밖 비밀/시스템 파일 열람

### 03. TalentHub (:8082, Flask)
- 4단계 방법론 전 항목 실습용 종합 타깃: 기술스택 헤더·robots/sitemap/security.txt, JS 하드코딩 시크릿(API키·AWS키·Base64), OpenAPI, 인증 없는 API, **JWT alg:none**, IDOR, 스택트레이스, 민감파일, 디렉터리 리스팅, 과도한 데이터(해시·내부IP), 보안헤더 누락, CORS 반사, 쿠키 속성 누락, SQLi, 반사형 XSS

### 04. NEXUS 통합계정 (:8083, Flask)
- **Credential Stuffing(실전형)**: 계정 30개 중 13개가 **다크웹 유출 비번** 사용 → 콤보리스트로 로그인 성공. 강한 비번 계정(staff/ceo)은 실패하도록 현실성 반영
- **다크웹에 없는 내부 데이터**: 포인트 잔액·카드 끝4자리·API 토큰·내부 메모 → 스터핑/인증우회로 추가 탈취되는 신규 정보
- **API 인증우회**: 백도어 헤더 `X-Internal-Auth: 1`, 권한 헤더 `X-Account-Tier: staff`, 무효 Bearer, **JWT alg:none**, IDOR(`/api/account/<id>`)

### 05. ShareHub (:8084, PHP/Apache)
- **무검증 파일 업로드 → PHP 웹셸(PHP2Shell)**: `/upload.php` 가 확장자·내용 검증 없이 `.php` 를 `/uploads/` 에 저장하고 Apache가 실행 → 원격 코드 실행
- **OS 명령어 주입**: `/tools.php?host=` 가 입력을 셸 명령에 직접 연결 → `127.0.0.1;id` 로 임의 명령 실행
- **조치 권고**: 업로드 확장자/MIME 화이트리스트·실행권한 제거·업로드 경로와 실행 경로 분리, 셸 호출 대신 인자 배열/전용 API 사용

### 06. DevTools (:8085, Node/Express)
- **명령어 주입 RCE(root)**: `/api/ping?host=`, `/api/dns?domain=` 가 사용자 입력을 `child_process.exec` 셸 문자열에 그대로 연결 → `;`·`$()` 로 임의 OS 명령 실행(컨테이너 내 root)
- **조치 권고**: `exec` 대신 `execFile`/`spawn` 에 인자 배열 전달, 입력 화이트리스트(호스트명 정규식) 검증

---

## 방어·탐지 관점 (CERT)
- **명령어 주입**: 요청 파라미터의 셸 메타문자(`;` `|` `$()` `` ` ``), `uploads/*.php` 실행, 짧은 시간 내 `id`/`whoami`/`uname` 류 호출 패턴
- **인증우회**: 비정상 헤더(`X-Debug-Auth`·`X-User-Role`·`X-Internal-Auth`·`X-Account-Tier`), `alg:none` JWT, 동일 토큰으로 다수 리소스 ID 순회(IDOR)
- **스터핑**: 단일 출처의 다계정 로그인 실패 급증, 계정 열거성 응답 차이
