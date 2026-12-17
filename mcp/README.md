# kk-agent (`kkrow mcp`)

KKrow 분석 결과(`analysis.db`)에 한국어로 질문하고, 근거 조회 번호(`E-…`)가 붙은 답을 받는 대화형 조사 셸입니다. `kkrow mcp`로 실행합니다.

분석 판정은 KKrow(Rust)가 만듭니다. kk-agent는 질문 해석, 도구 호출, 승인, 답변 작성만 맡고, 결과는 `kkrow show`의 읽기 전용 조회로 가져옵니다.

## 구성

```text
분석가
  │  kkrow mcp (전체 화면 TUI)
  ▼
kk-agent (LangGraph)       라우터 → 조사 셀 → 승인 → 답변
  │  MCP / stdio
  ▼
kk-agent-mcp (FastMCP)     도구 실행, 승인 대기, 감사 기록(audit.db), 보고서
  │
  ▼
kkrow CLI                  show --json 조회, analyze 분석 작업
  │
  ▼
analysis.db                SQLite, Schema v13 (분석 결과와 저장된 IoC 평판)

모델: Ollama (같은 PC 또는 EC2 원격)
```

```text
mcp/kk-agent/
├── agent/        LangGraph 라우터, 조사 셀, 답변, TUI
├── mcp_server/   FastMCP 서버, 도구 실행, 감사 기록, 보고서 템플릿
├── sandbox/      CodeAct 생성 코드 실행용 Docker 이미지
├── deploy/       EC2 배포와 점검 스크립트
├── tests/
└── config.toml   기본 설정
```

## 질문이 처리되는 방식

라우터가 덤프와 분석에 관한 질문을 네 갈래 중 하나로 나눕니다. 개념을 묻는 일반 질문은 바로 답변으로 가고, 모든 갈래는 답변 노드에서 끝납니다.

| 갈래 | 하는 일 | MCP 도구 |
|---|---|---|
| server | 등록된 덤프, 분석 결과 목록, 서버 상태 | `list_dumps` `list_runs` `server_status` `get_audit` `cleanup` |
| analyze | 입력 검사 후 분석 시작 | `check_case` `start_analysis` `get_status` |
| query | 분석 결과 조회와 근거 확인 | `get_result` `get_evidence` |
| report | HTML, PDF 보고서 생성 | `get_evidence` `build_report` `list_reports` |

- 분석 시작, 정리(`cleanup`), IoC 평판 조회 요청은 분석가가 y/N으로 승인한 뒤에만 실행됩니다.
- IoC 평판은 KKrow IoC 워커(`kkrow ioc`)가 저장해 둔 결과를 읽습니다. kk-agent가 VirusTotal을 직접 호출하지 않습니다.
- 정해진 조회로 부족할 때는 모델이 요청한 경우에만 조회 코드를 만들어 Docker 샌드박스(CodeAct)에서 실행합니다.
- 도구 호출과 승인 내역은 `audit.db`에 남습니다.

## 설치와 실행

Python 3.11 이상, Schema v13을 읽는 `kkrow`, 실행 중인 Ollama가 필요합니다. Docker는 CodeAct를 쓸 때만 필요합니다.

```bash
# 저장소 루트에서
python -m pip install ./mcp/kk-agent
ollama pull gpt-oss:20b
docker build -t rr-codeact-runner:1 mcp/kk-agent/sandbox   # CodeAct를 쓸 때만

kkrow mcp
```

| 옵션 | 설명 |
|---|---|
| `--config FILE` | 설정 파일 지정 (환경 변수 `KKROW_MCP_CONFIG`로도 지정) |
| `--case NAME` | 등록된 덤프 또는 `case.json`으로 시작 |
| `--run NAME` | 등록된 분석 결과로 시작 |
| `--once "질문"` | 질문 하나만 실행하고 종료 |
| `--debug` | Ollama 없이 임의 응답으로 화면만 확인 |

설정 파일을 지정하지 않으면 처음 실행할 때 `config.toml`을 복사해 기본 위치에 만듭니다. Linux는 `~/.config/kkrow/mcp.toml`, Windows는 `%LOCALAPPDATA%\kkrow\mcp.toml`입니다.

## 모델 설정

`config.toml`의 `[model]`에서 바꿉니다.

| 항목 | 기본값 |
|---|---|
| `name` | `gpt-oss:20b` |
| `reasoning` | `medium` |
| `num_ctx` | `65536` |
| `temperature` | `0` |
| `host` | `http://127.0.0.1:11434` |

EC2에 올린 모델을 쓰려면 `[model]`에 `placement = "remote"`를 넣고, 필요하면 `[model.ssm]`으로 AWS SSM 터널을 엽니다.

## 테스트

```bash
cd mcp/kk-agent
python -m unittest discover -s tests -v
```

## 더 보기

- [kk-agent 상세 안내](kk-agent/README.md): 입력 등록, 사용 예, 설정 항목
- [검증 기록](kk-agent/VALIDATION.md)

예전 이름(`rr-agent`, `rrudrok`)으로 된 명령, 설정 위치, 샌드박스 이미지 이름은 호환을 위해 그대로 남아 있습니다.
