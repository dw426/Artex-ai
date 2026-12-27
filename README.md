# Artex-ai — AI 침투테스트 도구가 찾은 것과 놓친 것을, 사람이 검증한 웹 취약점 분석

AI 자율 침투테스트 도구(**ARTEX**)가 찾은 것과 **놓친 것**을 **Burp Suite로 직접 재현·검증**하고,
원인·조치와 **금융보안원 평가 기준**까지 연결한 웹 취약점 분석 프로젝트입니다.

## 핵심 결과
*(모든 수치는 [자동 vs 수동 검증표](docs/verification-matrix.md) 기준)*

- 같은 대상(**직접 개발한 취약 웹사이트**)에서 **ARTEX 자동 점검 12건**과 **직접 만든 Python 점검 스크립트 18건**을 대조했다.
- Burp Suite로 한 건씩 재현해, **ARTEX가 놓친 SQL Injection 등 5건**(SQLi 1건 + 자동 도구가 둘 다 놓친 4종)을 직접 찾아 실증했다.
- 스크립트가 비파괴 원칙으로 건너뛴 **게시판(OpenBoard) 저장형 XSS**를 Burp Repeater로 재현했다.

## 분석 흐름

```
ARTEX 자율 점검  →  Burp Suite 재현·검증  →  원인 분석·조치 방안  →  금융보안원 평가 기준 연결
```

## 바로가기

| 폴더 | 내용 |
|---|---|
| [`01-artex/`](01-artex/) | ARTEX로 직접 개발한 취약 웹사이트를 자율 점검한 과정과 결과 |
| [`02-burp-suite/`](02-burp-suite/) | AI가 찾은 것/놓친 것을 Burp로 한 건씩 재현·검증한 기록 |
| [`03-fsi-appendix/`](03-fsi-appendix/) | 금융보안원 전자금융기반시설 평가 기준과 연결한 체크리스트 |

## 직접 개발한 점검 스크립트

[`01-artex/asm-scanner/`](01-artex/asm-scanner/) — 포트·서비스·기술 스택을 탐색해 결과를 JSON으로 저장하고,
이전 결과와 비교해 **새로 생긴 항목만** 추려내는 Python 자동 점검 도구. 능동 점검 전 **대상이 `localhost`인지 확인하는 안전장치**로 허가되지 않은 외부 대상 실행을 막는다.

## 실습 환경

모든 점검 대상은 **직접 구축한 로컬 격리 환경**(Docker, `127.0.0.1` 전용)이다. 외부 시스템을 점검하지 않았고, 교육·연구 목적이다.

- 취약 타깃 **6종 구축 (5종 공개, 미사용 1종은 [`archive/`](archive/))** · 구동 코드는 [`lab/`](lab/)

## 사용 기술

Python · Docker · Burp Suite · ARTEX(AI 자율 점검) — 타깃은 Flask / PHP / Node 로 구현.

## 참고 자료

- 종합 리포트: [`docs/acme-pentest-report.md`](docs/acme-pentest-report.md) — 취약점 11종 상세·CVSS·조치
- 포트폴리오 슬라이드: [`docs/Kim_Dongwook_portfolio_auth-bypass.pptx`](docs/Kim_Dongwook_portfolio_auth-bypass.pptx)
