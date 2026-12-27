# ASM 스캐닝 파이프라인

공격자 관점(outside-in)으로 로컬 격리 타깃을 발견·점검하는 **5단계 Python 파이프라인**.
설치 의존성 없이(순수 Python + `requests`) 실행되며, 선택적으로 `nuclei`(Docker)를 연동할 수 있습니다.

## 대상 (이 3종만)
| 포트 | 타깃 | 점검 프로파일 |
|---|---|---|
| 8083 | NEXUS | `web_auth` — Credential Stuffing · API 인증우회 · IDOR |
| 8084 | ShareHub (PHP) | `php_rce` — OS 명령어 주입 · 파일업로드 웹셸 |
| 8085 | DevTools (Node) | `node_rce` — child_process 명령어 주입 |

## 실행
```bash
python -m pip install requests        # 최초 1회
python main.py                        # 8083/8084/8085 전체
python main.py --only 8084,8085       # 특정 타깃만
python main.py --nuclei --allow-pull  # nuclei(Docker) 템플릿 점검 추가
```

## 5단계
1. **Discovery** — TCP 커넥트 스캔 + HTTP 상태·제목·헤더
2. **Fingerprint** — 기술스택 추정 + 민감경로·엔드포인트 열거
3. **Assessment** — 공통 점검(헤더·CORS·쿠키·민감파일) + 유형별 점검
4. **Inventory** — 구조화 JSON(`asm_result_YYYYMMDD.json`)
5. **Diff** — 이전 baseline 대비 신규 포트/엔드포인트/취약점만 추출

## 안전장치
- 모든 능동 스캔 전 `assert_local()` 로 대상이 `localhost/127.0.0.1/::1` 인지 재검증, **외부 대상은 거부**
- `nuclei` 는 **Docker 로만** 실행(전역 설치 안 함), 이미지 없으면 설치 명령 안내만
- 웹셸 확인은 **비파괴**: `system()` 없이 마커만 출력하는 `.php` 업로드로 "실행 가능"만 증명
- Windows `localhost`→IPv6 지연 회피를 위해 연결은 IPv4(127.0.0.1) 고정

## 출력 예시
```
총 findings: 16   critical=8  high=2  medium=3  low=3
 CRITICAL  8084  ShareHub  UPLOAD-RCE     무검증 파일 업로드 → PHP 웹셸 실행 가능
 CRITICAL  8085  DevTools  CMD-INJECTION  Node 명령어 주입 RCE: /api/ping
 ...
```
