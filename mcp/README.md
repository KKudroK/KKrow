# KKudrokMCP

rrudrok의 JSON CLI를 MCP 도구와 대화형 CLI로 연결한 `rr-agent` 구현이다. 2026-11-24에 작성한 소스와 실제 EC2 검증 결과를 정리했다.

2026-11-25에는 일반 출력의 한국어 표시와 CodeAct의 필드 기반 근거 검증을 추가했다. 커밋 `47722f3`을 EC2에 배포해 디스크·요약·세션/변조 조회를 실제 `gpt-oss:20b` CPU·MCP·Docker로 확인했다. 이전 실패 기록은 보존한다. 범위와 제한은 [검증 기록](rr-agent/VALIDATION.md)에 있다.

- [설치·설정·CLI 사용법](rr-agent/README.md)
- [검증 범위와 실패 결과](rr-agent/VALIDATION.md)

```text
KKudrokMCP/
├── rr-agent/              # Python CLI, LangGraph, MCP, Docker sandbox
│   ├── agent/
│   ├── mcp_server/
│   ├── sandbox/
│   ├── deploy/
│   ├── scripts/
│   ├── tests/
│   └── validation/        # 검증 메타데이터
└── README.md
```

## 실행

분석 서버에 Python 3.11 이상, rrudrok 1.0.1, 실행 중인 Ollama가 필요하다. 생성 코드 실행에는 Docker도 필요하다. 실제 덤프와 rrudrok 결과를 `config.toml`에 등록한 다음 실행한다.

```bash
cd rr-agent
python3 -m venv .venv
. .venv/bin/activate
python -m pip install '.[test]'
ollama pull qwen3:0.6b
docker build -t rr-codeact-runner:1 sandbox
rr-agent --config ./config.toml --mcp
```

모델 없이 고정 조회와 앱 흐름을 확인하려면 `--offline`을 사용한다. JSON 출력의 원인이 모델 프롬프트에 있다는 의미는 아니다.

```bash
python -m unittest discover -s tests -v
```

최신 자동 테스트는 Windows에서 125개 통과(36.313초), EC2에서 111개 실행·실패 0개·skip 1개(43.243초)다. 실제 CLI는 디스크 174.918초, 요약 9.426초, CodeAct 127.114초로 종료 0이었다. 첫 디스크 조회에는 재시작 후 모델 로딩이 포함되지만 전체 시간을 로딩으로 보지는 않는다. 30초 목표는 미달이며 모든 질문의 안정성을 보장하지 않는다.

이번 재검증은 기존 `lab-move` DB를 사용했다. CodeAct는 세션·변조 각 1건과 코드 실행을 감사 기록으로 확인하고 원본 필드값을 표시했다. 두 기록의 인과관계를 입증한 결과는 아니다. 2026-11-24의 약 1GB 새 수집·분석과 보고서 검증은 별도 이력으로 보존한다.

원본 덤프, 분석 DB, 비밀 키, 로컬 전용 설정, 가상환경, 대화 기록, 기존 rrudrok Rust 소스는 이 저장소에 포함하지 않았다. 데이터는 실제 서버의 `/data/rr-agent` 등에서 별도로 관리하며 Git 저장소의 폴더 뼈대와 구분한다.
