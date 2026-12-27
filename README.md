<div align="center">

# 🛡️ Artex-AI Security Lab

**AI 자율 침투테스트(ARTEX) 실습 + 취약 웹 랩 구축 + ASM 자동화 파이프라인**

의도적으로 취약하게 만든 6개 웹 타깃을 Docker로 구축하고, LLM 멀티 에이전트 침투 도구(ARTEX)로
자율 점검을 수행한 뒤, 공격 표면 관리(ASM)를 Python으로 자동화한 **개인 보안 실습 프로젝트**입니다.

![status](https://img.shields.io/badge/status-portfolio-blue) ![lab](https://img.shields.io/badge/environment-isolated%20lab-success) ![docker](https://img.shields.io/badge/stack-Docker%20·%20Python%20·%20Flask%20·%20PHP%20·%20Node.js-informational) ![purpose](https://img.shields.io/badge/purpose-defensive%20%2F%20education-orange)

</div>

---

> ## ⚠️ 윤리·사용 범위 (반드시 먼저 읽어 주세요)
>
> 이 저장소의 모든 웹 애플리케이션은 **학습·방어 역량 강화를 위해 "일부러 취약하게" 만든 연습용 타깃**입니다.
> - ✅ **허용**: 본인 소유의 **로컬 격리 환경**(Docker, `127.0.0.1` 전용)에서의 학습·점검
> - ❌ **금지**: 실제 서비스·타인의 시스템·외부 도메인/공인 IP에 대한 스캔·공격 (정보통신망법 위반)
> - 모든 데이터는 **가짜(fake)** 이며 실제 인물·조직과 무관합니다.
> - ASM 스크립트는 **대상이 localhost 인지 코드에서 강제 검증**하며, 외부 대상은 거부합니다.

---

## 📑 포트폴리오 — 전체 결과

**제출용 포트폴리오**([Kim_Dongwook_portfolio_auth-bypass.pptx](docs/Kim_Dongwook_portfolio_auth-bypass.pptx), 13장)는 **API 인증·인가 우회 공격 체인(VULN-01·02·04·05) 한 갈래**를 정찰→권한우회→키노출→JWT 위조→IDOR로 깊게 추적하고, 조치 후 재검증(200→403)까지 실측으로 다룹니다. 나머지 전체 결과(웹 취약점 11종·금융보안원 66항목 매핑 등)는 이 저장소에 있습니다.

| 문서 | 내용 |
|---|---|
| [ACME 포털 모의 침투 리포트](docs/acme-pentest-report.md) | 확인 취약점 11건(Critical 4) — PoC, CVSS v3.1 벡터, before→after 조치 코드, 부록 C 금보원 웹·앱 66항목 AI 점검 프롬프트 체크리스트 |
| [자동 vs 수동 검증표](docs/verification-matrix.md) | 같은 대상(ACME)에서 ARTEX 12건 · Python 스크립트 18건을 Burp Suite로 대조. ARTEX가 놓친 SQL Injection 등 5건의 재현 기록 |
| [Stored XSS 직접 재현](docs/phase2-xss-handson.md) | 게시판(OpenBoard) 댓글 Stored XSS를 Burp Repeater로 재현한 과정 |
| [점검 방법론](docs/methodology.md) · [초기 발견 요약](docs/findings.md) | 2026-11 초기 점검 기록 |

---

## 📌 프로젝트 개요

| 구분 | 내용 |
|---|---|
| **목표** | 공격자 관점(outside-in)을 이해하고, 그 공격을 **탐지·방어**하는 역량을 기르는 것 (CERT/보안관제 진로 대비) |
| **구성** | ① 취약 웹 타깃 6종 (Docker) · ② ARTEX 자율 침투테스트 실행 · ③ ASM 스캐닝 자동화(Python) |
| **커버 취약점** | Credential Stuffing · API 인증/인가 우회 · IDOR · SQLi · XSS · Path Traversal · **RCE(PHP 웹셸·명령어 주입·Node child_process)** · 민감정보 노출 · 보안 설정 미흡 |
| **스택** | Docker / Docker Compose · Python(requests) · Flask · PHP/Apache · Node.js/Express |

### 이 프로젝트로 보여주는 역량
- **공격 표면 사고**: 포트→서비스→기술스택→엔드포인트→취약점으로 이어지는 outside-in 분석
- **취약점 구현·재현**: OWASP Top 10 다수를 직접 코드로 구현하고 원리를 설명
- **자동화**: 점검 파이프라인을 모듈화해 재실행·변화탐지(diff)까지 스크립트화
- **AI 보안 도구 활용**: LLM 멀티 에이전트(ARTEX)로 자율 점검을 수행하고 결과를 해석
- **방어적 관점**: 각 취약점의 **탐지 패턴·조치 권고**를 함께 정리

---

## 🏗️ 아키텍처

```mermaid
flowchart LR
  subgraph LAB["로컬 격리 랩 (artex-net · 127.0.0.1 전용)"]
    direction TB
    T1["① ACME 포털 :8080\n스터핑·인증우회·IDOR"]
    T2["② OpenBoard :8081\nSQLi·XSS·Path Traversal"]
    T3["③ TalentHub :8082\n4단계 방법론 종합"]
    T4["④ NEXUS :8083\n스터핑·API 인증우회"]
    T5["⑤ ShareHub(PHP) :8084\n파일업로드 웹셸·명령주입"]
    T6["⑥ DevTools(Node) :8085\nchild_process RCE"]
  end

  ASM["ASM 파이프라인\n(Python · 5단계)"] -->|outside-in 스캔| LAB
  ARTEX["ARTEX\nLLM 멀티 에이전트"] -->|자율 침투점검| LAB
  LAB --> REPORT["구조화 결과\nJSON · findings · 보고서"]
```

- **ASM 파이프라인**: 내가 작성한 Python 스크립트가 공격자 관점으로 자산을 발견·점검
- **ARTEX**: 오픈소스 LLM 멀티 에이전트 침투 도구를 활용해 동일 타깃을 자율 점검
- 두 경로의 결과를 비교하며 "사람이 수동으로 찾은 것 vs AI가 자동으로 찾은 것"을 학습

---

## 🎯 취약 타깃 6종

| # | 타깃 | 포트 | 스택 | 핵심 취약점 |
|---|---|---|---|---|
| 01 | **ACME 포털** | 8080 | Flask | Credential Stuffing · API 인증우회(헤더/토큰) · IDOR(급여·프로필) · SQLi · XSS · 민감파일 |
| 02 | **OpenBoard** | 8081 | Flask | SQL Injection · Stored XSS · Path Traversal |
| 03 | **TalentHub** | 8082 | Flask | 4단계 점검 방법론 종합(정찰·인증우회·JWT alg:none·IDOR·정보노출) |
| 04 | **NEXUS 통합계정** | 8083 | Flask | Credential Stuffing(다크웹 유출비번 30계정) · API 인증우회 · JWT alg:none |
| 05 | **ShareHub (PHP)** | 8084 | PHP/Apache | **무검증 파일업로드 → PHP 웹셸(PHP2Shell)** · **OS 명령어 주입** |
| 06 | **DevTools (Node)** | 8085 | Node/Express | **child_process 명령어 주입 RCE** (`/api/ping`, `/api/dns`) |

> 각 타깃 폴더의 소스에 취약점 위치가 주석으로 표시되어 있습니다. 상세: [`docs/methodology.md`](docs/methodology.md)

### 취약점 ↔ OWASP 매핑 (요약)
| 취약점 | OWASP Top 10 (2021) |
|---|---|
| API 인증/인가 우회, IDOR | A01 Broken Access Control |
| JWT alg:none, 약한 서명 | A02 Cryptographic Failures / A07 |
| SQLi, OS 명령어 주입, 파일업로드 RCE | A03 Injection |
| 보안 헤더 누락, CORS 반사, 디버그 노출 | A05 Security Misconfiguration |
| Credential Stuffing(속도제한·MFA 부재) | A07 Identification & Authentication Failures |
| 민감파일·과도한 데이터 노출 | A01 / A05 |

---

## 🔍 ASM 자동화 파이프라인 (`asm-lab/`)

공격자 관점으로 자산을 발견·점검하는 **5단계 Python 파이프라인**. 설치 의존성 없이(순수 Python + requests) 즉시 실행되며,
선택적으로 `nuclei`(Docker)를 붙일 수 있습니다. 랩 타깃(8080·8081·8083·8084·8085)을 타깃 유형별 프로파일로 점검하며, `--only` 로 일부만 돌릴 수 있습니다.

| 단계 | 모듈 | 설명 |
|---|---|---|
| 1 Discovery | 포트 스캔 + HTTP 프로브 | 열린 포트·서비스·상태·제목·헤더 수집 |
| 2 Fingerprint | 기술스택 + 경로/엔드포인트 열거 | 서버/버전 추정, 민감경로·API 열거 |
| 3 Assessment | 공통 + 유형별 점검 | `web_auth`(ACME)·`web_inject`(OpenBoard)·`web_auth_nexus`(NEXUS)·`php_rce`·`node_rce` 프로파일 |
| 4 Inventory | 구조화 JSON | `{host,port,service,version,tech,findings[],severity}` |
| 5 Diff | 변화 탐지 | 이전 baseline 대비 신규 포트/엔드포인트/취약점만 추출 |

**안전장치**: 모든 능동 스캔 전 `assert_local()` 로 대상이 `localhost/127.0.0.1` 인지 재검증, 외부 대상은 거부.

```bash
cd asm-lab
python main.py                 # 전체 타깃 스캔
python main.py --only 8080     # ACME 단독 — 리포트·검증표의 18건 재현
python main.py --nuclei --allow-pull   # nuclei(Docker) 템플릿 점검 추가
```

**실행 결과(타깃별)**: ACME(8080) **18건** · OpenBoard(8081) 5건 · ShareHub(8084) 3건 = **26건** (2026-12-11 실행, [`asm-lab/results/asm_result_20261211.json`](01-artex/asm-scanner/results/asm_result_20261211.json)). NEXUS(8083)·DevTools(8085)는 인증우회·RCE 프로파일로 추가 점검.
> ACME 18건은 [자동 vs 수동 검증표](docs/verification-matrix.md)에서 ARTEX 자동 점검(12건)과 대조한 기준값이다. OpenBoard는 Path Traversal 1건이 리눅스(`/etc/passwd`) 기준으로 포함돼 5건.

---

## 🤖 ARTEX 자율 침투점검

[ARTEX](https://github.com/Autumn-27/ARTEX)(LLM 멀티 에이전트 침투 도구)를 활용해 동일 타깃을 **자율 점검**했습니다.
점검 목표(프롬프트)에 **비파괴 원칙**(GET 위주, 파괴·반출 금지, 존재 확인까지만)을 명시하고, 에이전트가 스스로
정찰→공격→발견을 수행하도록 했습니다.

| 점검 대상 | ARTEX 자율 발견 |
|---|---|
| ACME 포털(8080) | 크리덴셜 스터핑 · API 인증우회 3종 · IDOR · JWT alg:none · 민감파일 등 **12건** (SQL Injection은 미탐 → [검증표](docs/verification-matrix.md)) |
| ShareHub(PHP)·DevTools(Node) | 파일업로드 웹셸 RCE · PHP 명령주입 · **Node 명령주입 RCE(root)** **3건**(전부 Critical) |

> ARTEX는 `id`/`whoami`/`phpinfo` 같은 **무해한 식별 명령으로만** RCE를 증명하도록 제약했습니다.
> 상세 발견 내역: [`docs/findings.md`](docs/findings.md)

---

## 🚀 빠른 시작

```bash
# 1) 취약 랩 6종 한 번에 기동 (로컬 전용)
docker compose up -d --build
#   → http://localhost:8080 ~ 8085

# 2) ASM 스캔 실행
cd asm-lab && python -m pip install requests && python main.py
```

| 타깃 | URL | 연습 계정 |
|---|---|---|
| ACME 포털 | http://localhost:8080 | `jkim / password`, `admin / admin123` |
| OpenBoard | http://localhost:8081 | (로그인 없음) |
| TalentHub | http://localhost:8082 | `guest / guest`, `admin / admin` |
| NEXUS | http://localhost:8083 | `hseo / hseo2026`, `jiwon / password` |
| ShareHub(PHP) | http://localhost:8084 | (로그인 없음) |
| DevTools(Node) | http://localhost:8085 | (로그인 없음) |

종료: `docker compose down`

---

## 📂 디렉터리 구조

```
Artex-ai/
├── README.md                 # 이 문서
├── docker-compose.yml        # 6개 타깃 일괄 기동
├── targets/                  # 취약 웹 타깃 6종 (각 폴더에 Dockerfile)
│   ├── 01-acme-portal/       # Flask · 스터핑/인증우회/IDOR
│   ├── 02-openboard/         # Flask · SQLi/XSS/Path Traversal
│   ├── 03-talenthub/         # Flask · 4단계 방법론 종합
│   ├── 04-nexus/             # Flask · 스터핑/API 인증우회
│   ├── 05-sharehub-php/      # PHP  · 파일업로드 웹셸/명령주입
│   └── 06-devtools-node/     # Node · child_process RCE
├── asm-lab/                  # ASM 스캐닝 파이프라인(Python)
│   ├── main.py               # 5단계 오케스트레이터
│   └── run_asm.sh            # 진입점 래퍼
└── docs/
    ├── methodology.md        # 4단계 점검 방법론 + 취약점 상세
    └── findings.md           # ARTEX/ASM 발견 요약 + 조치 권고
```

---

## 🧠 배운 점 (회고)

- **공격과 방어는 한 몸**: 취약점을 직접 구현해 보니 "어디서 어떻게 터지는지"가 손에 잡혔고, 그 지점이 곧 탐지 룰을 걸어야 할 곳이었다.
- **자동화의 가치**: 같은 점검을 매번 손으로 하지 않도록 파이프라인화하고, baseline diff로 "무엇이 새로 생겼나"만 보게 하니 운영 관점이 생겼다.
- **AI 보안 도구의 가능성과 한계**: ARTEX가 사람보다 빠르게 공격 표면을 훑었지만, 범위·비파괴 제약을 사람이 명확히 줘야 안전하게 쓸 수 있었다.
- **책임감**: 강력한 도구일수록 "격리된 내 자산에서만"이라는 선을 코드와 문서 양쪽에 박아 두는 습관이 중요했다.

---

<div align="center">
<sub>개인 학습·포트폴리오 목적의 격리 실습 프로젝트입니다. 실제 시스템 대상 사용을 금합니다.</sub>
</div>
