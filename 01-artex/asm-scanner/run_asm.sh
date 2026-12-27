#!/usr/bin/env bash
# ASM 파이프라인 진입점 래퍼 — 로컬 전용
# 점검 대상(세 곳): 8083 NEXUS(스터핑+인증우회) · 8084 ShareHub(PHP RCE) · 8085 DevTools(Node RCE)
# 사용법:
#   ./run_asm.sh                 # 세 타깃 전체, Tier A(순수 Python)
#   ./run_asm.sh --only 8084,8085
#   ./run_asm.sh --nuclei        # nuclei(Docker) 추가 (이미지 없으면 안내만)
#   ./run_asm.sh --nuclei --allow-pull   # 이미지 자동 pull 허용
set -euo pipefail
cd "$(cd "$(dirname "$0")" && pwd)"
export PYTHONUTF8=1

# requests 설치 확인(없으면 설치 명령 안내만; 임의 설치 안 함)
python -c "import requests" 2>/dev/null || {
  echo "[안내] requests 모듈이 필요합니다. 아래로 설치하세요:"
  echo "   python -m pip install requests"
  exit 1
}

python main.py "$@"
