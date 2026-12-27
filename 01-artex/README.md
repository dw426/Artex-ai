# 01 · ARTEX 활용 (AI 자율 침투테스트)

AI 자율 침투테스트 도구 **ARTEX**(오픈소스 LLM 멀티에이전트)를 로컬 격리 환경에 설치·운용해,
직접 개발한 취약 웹사이트(사내 포털을 모사한 가상 타깃)를 **자동 점검**한 과정과 결과.

## 무엇을 했나
- ARTEX를 로컬 격리 환경에 설치·운용해 사람 개입 없이 취약점을 자동 탐색.
- 같은 대상을 **직접 만든 Python 점검 스크립트**로도 점검해 자동 도구끼리 교차 대조.

## 어떻게 했나
- **대상**: 직접 개발한 취약 웹사이트, 로컬 `127.0.0.1` 전용.
- **ARTEX**: planner/worker LLM 에이전트가 범위(로컬 타깃)·규칙(비파괴) 안에서 엔드포인트를 탐색·판정.
- **점검 스크립트**: [`asm-scanner/`](asm-scanner/) — 포트·서비스·기술 탐색 → JSON 저장 → 이전 결과 비교.

## 결과 ([검증표](../docs/verification-matrix.md) 기준, 같은 대상)
- ARTEX 자동 점검 **12건**, Python 스크립트 **18건**.
- 숫자 차이는 참/거짓이 아니라 집계 방식·심각도 판단·**실제 탐지 누락(SQLi)** 이 섞인 결과 → 사람의 검증([`../02-burp-suite/`](../02-burp-suite/))이 필요한 이유.

## 관련 파일
- 종합 리포트: [`../docs/acme-pentest-report.md`](../docs/acme-pentest-report.md) (ARTEX 기술 구성은 부록 A)
- 검증표: [`../docs/verification-matrix.md`](../docs/verification-matrix.md)
