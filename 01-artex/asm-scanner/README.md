# ASM 점검 스크립트 (직접 개발)

공격 표면을 자동으로 훑는 **Python 점검 스크립트**. 직접 설계·구현했고, 의존성은 `requests` 하나, 로컬 격리 타깃 전용.

## 동작 구조
1. **탐색(Discovery)**: 대상 포트를 스캔하고 HTTP로 서비스·상태·헤더 수집.
2. **핑거프린팅**: 서버/버전·기술 스택 추정, 민감 경로·API 열거.
3. **점검(Assessment)**: 타깃 유형별 프로파일(`web_auth`·`web_inject`·`php_rce`·`node_rce`)로 인증우회·SQLi·RCE·설정노출 점검.
4. **저장(Inventory)**: 결과를 구조화 **JSON**으로 저장 (`{host,port,service,version,tech,findings[],severity}`).
5. **비교(Diff)**: 이전 baseline과 비교해 **새로 생긴 포트·엔드포인트·취약점만** 추출.

## 안전장치
- 능동 점검 전 `assert_local()`로 대상이 `localhost/127.0.0.1/::1`인지 **재확인**, 외부 대상은 거부.
- 자동 도구일수록 대상 설정 실수 하나가 위험하므로, 사람이 확인하기 전에 코드가 먼저 막는다.
- 웹셸 확인은 **비파괴**: `system()` 없이 마커만 출력하는 `.php` 업로드로 "실행 가능"만 증명.

## 실행
```bash
python -m pip install requests   # 최초 1회
python main.py                   # 전체 타깃
python main.py --only 8080       # 특정 타깃(예: ACME 18건 재현)
```
결과 예시: [`results/asm_result_20261211.json`](results/asm_result_20261211.json) — ACME 18 · OpenBoard 5 · ShareHub 3.
