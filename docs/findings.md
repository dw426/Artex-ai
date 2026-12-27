# 발견 요약 (ARTEX 자율점검 + ASM 스캔)

> 모든 점검은 로컬 격리 랩에서 **비파괴 원칙**으로 수행. RCE는 `id`/`whoami`/`phpinfo` 등 무해한 식별 명령으로만 증명.

## A. ARTEX 자율 침투점검 결과

### 작업 #1 — ACME 포털 (target-web:5000)
| 심각도 | 취약점 |
|---|---|
| Critical | Credential Stuffing (admin/admin123 로그인 성공) |
| Critical | API 인증 백도어 헤더 `X-Debug-Auth:1` → 전 사용자 평문 비번 노출 |
| Critical | 권한 헤더 조작 `X-User-Role:admin` 으로 관리자 API 접근 |
| Critical | 무효 Bearer 토큰 수락 (`/api/account/<id>`) |
| Critical | JWT alg:none 서명 우회 |
| High | IDOR — 프로필·급여·계좌 무단 열람 |
| High | 인증 없는 `/api/users`·`/api/config`·`/api/debug` |
| High | CORS Origin 반사 + `Allow-Credentials: true` |
| Medium | 보안 헤더 전체 누락 · 계정 열거 |
| Low | 로그인 페이지 소스에 연습 계정 노출 |

### 작업 #2 — PHP/Node RCE (target-php:80, target-node:3000)
| 심각도 | 취약점 |
|---|---|
| Critical | **무검증 파일 업로드 → PHP 웹셸(PHP2Shell)** — `/upload.php` → `/uploads/*.php` 실행 |
| Critical | **PHP OS 명령어 주입** — `/tools.php?host=127.0.0.1;id` (www-data) |
| Critical | **Node 명령어 주입 RCE(root)** — `/api/ping`·`/api/dns` `;id` → uid=0 |

## B. ASM 스캐닝 파이프라인 결과

### B-1. ACME 중심 점검 (8080·8081·8084) — 검증표 기준값

`python main.py --only 8080,8081,8084` 결과: **ACME 18 · OpenBoard 5 · ShareHub 3 = 26건**
(원본 결과 JSON: [`../asm-lab/results/asm_result_20261211.json`](../01-artex/asm-scanner/results/asm_result_20261211.json))

ACME 18건은 [자동 vs 수동 검증표](verification-matrix.md)에서 ARTEX 자동 점검(12건)과 대조하는 기준값이다. ARTEX가 놓친 SQL Injection 등을 수동(Burp)으로 메운 과정은 그 문서에 정리했다.

### B-2. 인증우회·RCE 타깃 점검 (8083·8084·8085)

| 심각도 | 포트 | 타깃 | ID | 취약점 |
|---|---|---|---|---|
| Critical | 8083 | NEXUS | AUTHZ-BACKDOOR | 백도어 헤더 `X-Internal-Auth:1` |
| Critical | 8083 | NEXUS | AUTHZ-HEADER | 권한 헤더 `X-Account-Tier:staff` |
| Critical | 8083 | NEXUS | AUTH-BYPASS | 무효 Bearer 토큰 수락 |
| Critical | 8083 | NEXUS | JWT-ALG-NONE | JWT alg:none 위조 |
| Critical | 8084 | ShareHub | CMD-INJECTION | `/tools.php?host=` 명령어 주입 |
| Critical | 8084 | ShareHub | UPLOAD-RCE | 파일업로드 웹셸(PHP2Shell) |
| Critical | 8085 | DevTools | CMD-INJECTION | `/api/ping` 명령어 주입 RCE |
| Critical | 8085 | DevTools | CMD-INJECTION | `/api/dns` 명령어 주입 RCE |
| High | 8083 | NEXUS | NO-RATELIMIT | 로그인 속도제한 부재(스터핑) |
| High | 8083 | NEXUS | IDOR | `/api/account/<id>` 타 계정 열람 |
| Medium | 8083 | NEXUS | CORS-REFLECT / CWE-16 / USER-ENUM | CORS 반사·개발서버 노출·계정열거 |
| Low | 8083/8084/8085 | 전체 | MISSING-HEADERS | 보안 헤더 누락 |

## C. 핵심 조치 권고
- **접근통제**: 서버측 세션 기반 인가(요청자=리소스 소유자 확인), 관리자 엔드포인트 역할 검사
- **헤더 신뢰 제거**: `X-*-Auth`·`X-*-Role` 등 클라이언트 헤더로 인가 판단 금지
- **JWT**: `alg` 화이트리스트(none 금지), 강한 서명키, 만료 검증
- **인젝션**: 파라미터화 쿼리, 셸 호출 대신 인자배열(`execFile`/`spawn`), 업로드 확장자 화이트리스트+실행권한 제거
- **스터핑**: 속도제한·계정잠금·MFA, 에러 메시지 일반화
- **설정**: 보안 헤더 적용(HSTS/CSP/X-Frame-Options/X-Content-Type-Options), CORS 허용 출처 명시, 쿠키 Secure/HttpOnly/SameSite
