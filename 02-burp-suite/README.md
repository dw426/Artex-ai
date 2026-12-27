# 02 · Burp Suite 재현·검증

## 핵심 결과
- 같은 대상(직접 개발한 취약 웹사이트)에서 **ARTEX 12건 · Python 스크립트 18건**을 대조했다.
- **ARTEX가 놓친 SQL Injection 등 5건**(SQLi 1건 + 자동 도구가 둘 다 놓친 4종)을 Burp로 직접 재현했다.
- 스크립트가 비파괴 원칙으로 건너뛴 **게시판(OpenBoard) 저장형 XSS**를 Burp Repeater로 재현했다.

## 무엇을 / 어떻게 했나
자동 도구(ARTEX·스크립트) 결과를 **Burp로 한 건씩 재전송·재현**해 ①재현되는가 ②오탐인가 ③심각도가 맞는가 ④놓친 건 없는가를 가렸다.
- **SQL Injection**(`/api/employees`, ARTEX 미탐 → Burp로 발견): 에러기반→불린(`count:20`)→UNION으로 미인증 상태에서 전 계정 평문비번 탈취 재현.
- **권한 헤더 우회**(`X-User-Role: admin`, ARTEX 탐지 → Burp 재현): 로그인 없이 200 + 전 직원 자격증명 반환.
- **게시판 저장형 XSS**: 쓰기가 필요해 자동 점검에서 제외 → Repeater로 저장→실행 재현.
- **자동이 둘 다 놓친 4종**: JS 하드코딩 자격증명·반사형 XSS·스택트레이스 노출·쿠키 속성 누락.

각 항목의 요청/응답 근거·원인 코드·권고(before→after 코드)는 종합 리포트와 증거 문서에 있다.

## 관련 문서
- 자동 vs 수동 **검증표**: [`../docs/verification-matrix.md`](../docs/verification-matrix.md)
- Burp 수동 점검 가이드: [`../docs/phase2-burp.md`](../docs/phase2-burp.md)
- 저장형 XSS 증거·핸즈온: [`../docs/phase2-xss-evidence.md`](../docs/phase2-xss-evidence.md) · [`../docs/phase2-xss-handson.md`](../docs/phase2-xss-handson.md)
- 종합 리포트(11종·CVSS·조치): [`../docs/acme-pentest-report.md`](../docs/acme-pentest-report.md)
