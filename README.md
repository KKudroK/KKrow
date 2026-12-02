# rrudrok + MCP

**rrudrok**은 Kubernetes 노드의 커널 메모리(`KernelDump`)와 파드 프로세스 메모리(`PodDump`)를 분석해 단일 SQLite 파일(`analysis.db`)로 저장하는 메모리 포렌식 CLI 도구입니다.

한 번 `analyze`를 실행하면 원본 덤프 파일이 없는 환경에서도 `analysis.db` 하나만으로 CLI(`rrudrok show`), 웹 대시보드(`kkudrok_GUI`), 외부 MCP(`KKudrokMCP`)에서 커널 구조체, 복원 코드, 런타임 객체, 행위 연결, 원문 바이트를 읽기 전용으로 조회할 수 있습니다.

## 터미널에서 덤프에 질문하기

`rrudrok --mcp`를 입력하면 하늘색 컨테이너 캐릭터와 대화창이 열립니다. 캐릭터의 기본 크기는 가로 14칸, 세로 4줄입니다. `rrudrok --mcp --mascot full`로 원본 22칸·6줄 그림을 볼 수 있습니다. 질문을 읽는 모델은 이 컴퓨터의 Ollama에서 실행합니다. 실제 수치는 MCP가 선택한 분석 결과에서 읽습니다.

저장소 루트에서 Python 3.11 이상과 Rust로 설치합니다. Python 가상환경을 쓰는 경우 그 환경을 먼저 켭니다. Ollama를 설치하고 서버를 켠 뒤 모델을 받습니다.

```sh
cargo install --locked --path crates/rrudrok-cli
python -m pip install ./mcp/rr-agent
ollama pull gpt-oss:20b
rrudrok --mcp
```

처음 켜면 Windows는 `%LOCALAPPDATA%/rrudrok/mcp.toml`, Linux는 `~/.config/rrudrok/mcp.toml`에 설정을 만듭니다. Linux에서 `XDG_CONFIG_HOME`을 지정하면 그 위치를 따릅니다. 설정에 결과 폴더를 등록한 뒤 대화창에서 `/use sample`을 입력하세요. 아래의 `result`는 설정 파일을 기준으로 한 경로입니다. 미리 만든 설정은 `--config FILE` 또는 `RRUDROK_MCP_CONFIG`로 선택할 수 있습니다.

```toml
[runs.sample]
path = "./result"
```

```sh
rrudrok --mcp --run sample
rrudrok --mcp --run sample --once "이 덤프의 전체 요약을 보여줘" --json
```

대화창에서는 `/help`로 명령을 보고 `/quit`으로 끝냅니다. `--color never`는 글자만 표시합니다. 별도 Python 환경에 설치한 `rr-agent`는 `RRUDROK_MCP_AGENT`에 실행 파일의 절대 경로를 지정해 쓸 수 있습니다. 이때 해당 폴더의 도구도 대화 프로그램에서 찾을 수 있습니다. 모델이 생성한 코드를 실행하는 추가 질문에는 원본 MCP의 Docker 실행 환경도 필요합니다. [MCP 설치와 지원 범위](mcp/rr-agent/README.md)

“Go 객체에 연결된 소켓은 몇 개인가요?”라고 물으면 같은 노드와 같은 수집 대상의 객체 목록에서 실제로 확인한 연결을 셉니다. 이 수는 객체와 소켓 사이의 연결 기록 수입니다. 같은 소켓이 여러 객체에 연결될 수 있습니다. 터미널에서 같은 조건을 직접 확인하려면 `rrudrok show bindings --out RESULT --runtime go --resource-kind socket --object-backed --json`을 실행하세요. 전체 조회의 각 행에도 실제 객체가 확인됐는지 `object_backed` 값이 표시됩니다.

통합에 사용한 원본은 [rrudrok 1536811](https://github.com/KKudroK/rrudrok/commit/1536811ffeea07689745fa5e954e0ed3a913b514)과 [KKudrokMCP 210c21e](https://github.com/KKudroK/KKudrokMCP/commit/210c21e73640d5b45f8d1f7a1745097fc6d023c7)입니다.

---

## 주요 기능

- **단일·다중 노드 통합 분석**: 1개 노드 또는 여러 노드의 `kubeDump` 수집본(LiME 물리 메모리, ELF Core, 매니페스트)과 커널 심볼 파일(ISF)을 한 번에 분석해 단일 `analysis.db`(Schema v13)에 저장합니다.
- **Go 런타임 전용 분석 및 커널 연결**: Go 프로세스의 고루틴, 호출 스택, 자료형 해석 객체를 복원하고, 파일 디스크립터(`Sysfd`)를 통해 커널 소켓·파이프·파일과 직접 연결합니다. Rust 및 Native(C/C++) 프로세스의 스레드 스택, 함수 코드 복원(CFG·역어셈블·의사코드)도 함께 지원합니다.
- **객관적 행위 프로비넌스**: 커널 구조체, 활성 시스템 콜, `conntrack` 잔존 흐름, 복호화된 세션, 런타임 객체 등 실제 메모리 근거를 바탕으로 `주체 → 행위(+복원 데이터) → 대상` 관계(17개 동사)를 기록합니다.
- **원본 덤프 없는 읽기 전용 재조사**: 원문 메모리 구간, 커널 구조체, 복원 파일, 세션 페이로드를 내용 주소화 테이블(`content_blobs`)에 자동 압축·중복 제거해 보관합니다. 모든 `show` 조회는 읽기 전용으로 열려 DB 파일을 수정하지 않으며 `-wal`/`-shm` 임시 파일을 만들지 않습니다.

---

## 요구 사항 및 빌드

- Rust 툴체인 (`cargo`, `rustc`)
- 분석 입력:
  - **KernelDump**: `memory.lime` 및 수집 매니페스트 (`kubeDump` 출력)
  - **ISF**: 대상 Linux 커널과 일치하는 Volatility3/rrudrok ISF JSON(또는 `.xz`) 심볼 파일
  - **PodDump**: 파드 프로세스 ELF Core(`*.core`) 및 `manifest.json`

저장소 루트에서 릴리스 바이너리를 빌드합니다.

```sh
cargo build --release --bin rrudrok
```

빌드된 실행 파일은 `target/release/rrudrok`(Windows는 `target/release/rrudrok.exe`)에 생성됩니다.

---

## 빠른 시작

### 1. 입력 번들(`case.json`) 준비

`init` 명령으로 편집 가능한 템플릿을 만들 수 있습니다.

```sh
rrudrok init case.json
```

다중 노드 수집본을 분석할 때는 `case.json`에 노드별 경로를 지정합니다(상대 경로는 `case.json` 위치 기준).

```json
{
  "nodes": [
    {
      "node_name": "worker-a",
      "kernel_dump": "captures/worker-a/kernel",
      "isf": "symbols/kernel.isf.json",
      "pod_manifest": "captures/worker-a/pod/manifest.json",
      "pod_core_dir": "captures/worker-a/pod"
    },
    {
      "node_name": "worker-b",
      "kernel_dump": "captures/worker-b/kernel",
      "isf": "symbols/kernel.isf.json",
      "pod_manifest": "captures/worker-b/pod/manifest.json",
      "pod_core_dir": "captures/worker-b/pod"
    }
  ]
}
```

분석 전에 입력 구조와 노드 구성을 먼저 점검하려면 `--check-inputs`를 사용합니다.

```sh
rrudrok analyze --case case.json --check-inputs
```

### 2. 메모리 분석 실행

```sh
rrudrok analyze --case case.json -o result
```

단일 노드를 `case.json` 없이 직접 지정해 실행할 수도 있습니다.

```sh
rrudrok analyze \
  --kernel-dump captures/worker-a/kernel \
  --isf symbols/kernel.isf.json \
  --pod-manifest captures/worker-a/pod/manifest.json \
  --pod-core-dir captures/worker-a/pod \
  -o result
```

분석이 정상 완료되면 `result/analysis.db`가 생성됩니다.

### 3. 결과 조회

`use`로 결과 디렉터리를 지정하면 이후 `show` 명령에서 `-o`를 생략할 수 있습니다.

```sh
# 분석 결과 선택
rrudrok use result

# 전체 요약 및 노드·파드 현황
rrudrok show summary
rrudrok show nodes
rrudrok show pods

# 특정 파드 종합 조회 (프로세스, 소켓, 세션, 시크릿, 행위)
rrudrok show pod <POD_UID_OR_NAME>

# 복원 데이터가 연결된 행위 프로비넌스 조회
rrudrok show activities --with-data-only --evidence --detail

# Go 고루틴, 자료형 객체와 커널 FD·소켓 연결 확인
rrudrok show goroutines --pod <POD_NAME>
rrudrok show bindings --pod <POD_NAME>

# 복원된 함수 코드·의사코드 및 호출 흐름 확인
rrudrok show code --dialect go --limit 20
rrudrok show flow <FUNCTION_NAME>

# 전역 검색 및 원문 바이트 조회 (원본 덤프 불필요)
rrudrok show find <QUERY>
rrudrok show bytes --sha256 <HEX_PREFIX> --length 256 --format utf8
```

---

## 주요 명령어

| 명령 | 설명 |
|---|---|
| `rrudrok init [PATH]` | 편집 가능한 `case.json` 입력 번들 생성 (기본값: `case.json`) |
| `rrudrok analyze` | 단일·다중 노드 메모리를 분석해 `analysis.db` 생성 |
| `rrudrok use <PATH>` | 이후 `show` 명령에 사용할 결과 디렉터리 지정 |
| `rrudrok show <SUBCOMMAND>` | 저장된 `analysis.db`를 읽기 전용으로 조회 |

### `analyze` 주요 옵션

| 옵션 | 설명 |
|---|---|
| `--case <FILE>` | 노드별 입력 경로가 정의된 JSON 번들 지정 |
| `-o, --out <DIR>` | 분석 결과 출력 디렉터리 (기본값: `result`) |
| `--check-inputs` | 분석을 실행하지 않고 입력 파일 구조·귀속 상태만 점검 |
| `--verify-hashes` | 입력 파일 SHA-256 해시 계산 및 검증 |
| `--timeout <SECONDS>` | 분석 소프트 제한 시간(초) |
| `--skip-aead-core-scan` | 광범위 Pod Core 암호문 스캔을 생략하고 표적 AEAD 검증만 수행 |
| `--kernel-dump`, `--isf`, `--pod-manifest`, `--pod-core-dir` | `case.json` 없이 입력 경로를 직접 지정 (다중 노드 시 반복 가능) |
| `--daemon-core`, `--container-core-manifest`, `--control-socket-path` | 호스트 데몬 Core, 외부 컨테이너 Core, 추가 제어 소켓 경로 지정 |

### `show` 하위 명령 카테고리

`rrudrok show`는 43개 하위 명령으로 DB의 모든 테이블을 조회할 수 있습니다. 모든 명령은 `--json`, `--node`, `--pod`, `--pid`, `--target-id`, `--limit`, `--offset`, `--all`, `--detail` 공통 옵션을 지원하며, 허용되지 않는 필터는 오류로 안내합니다.

| 영역 | 하위 명령 |
|---|---|
| 탐색·카탈로그 | `capabilities`, `find`, `entity` |
| 실행·메타데이터 | `summary`, `nodes`, `inputs`, `coverage`, `diagnostics` |
| Kubernetes | `pods`, `pod`, `host-accesses`, `secrets`, `between`, `drift`, `diff` |
| 프로세스·메모리 맵 | `processes`, `threads`, `vmas`, `anomalies`, `namespaces` |
| 파일·네트워크·커널 | `open-files`, `files`, `pipes`, `sockets`, `conntrack`, `neighbors`, `buffers`, `log`, `carved` |
| 런타임·코드 복원 | `code`, `flow`, `goroutines`, `objects`, `roots`, `links`, `bindings` |
| 원문 메모리·ISF | `memory`, `structure`, `bytes` |
| 행위·지표 | `sessions`, `indicators`, `activities`, `timeline` |

> **다중 노드 Pod 조회 참고**: `show summary`는 고유 Pod 수(`unique_pods`)와 노드별 관측 행 수(`pod_observations`)를 구분해 출력합니다. 같은 Pod UID가 여러 노드에서 관측된 경우 `show pod <UID>`는 실제 실행·수집 근거가 있는 노드를 자동으로 선택하며, 모호할 때는 `show --node <NODE> pod <UID>`로 노드를 지정합니다.

---

## 대시보드 및 MCP 연동

- **웹 대시보드 (`kkudrok_GUI`)**: `analyze`가 생성한 결과 디렉터리(`analysis.db` 포함)를 그대로 `kkudrok_GUI`에 넘겨 Workload Relation, Provenance Graph, CFG, Network, Indicators 화면에서 시각적으로 조사할 수 있습니다.
- **MCP 연동 (`KKudrokMCP`)**:
  - 지원하는 모든 `show` 명령, 필터, 스키마 대응표는 결과 디렉터리 없이 `rrudrok show capabilities --json`으로 조회할 수 있습니다.
  - 외부 `rr-agent`(KKudrokMCP)와 함께 실행할 때는 환경 변수 `RRUDROK_JSON_PROFILE=rr-agent`를 설정합니다.
    - PowerShell: `$env:RRUDROK_JSON_PROFILE = 'rr-agent'`
    - Linux/macOS: `RRUDROK_JSON_PROFILE=rr-agent rr-agent --config ./config.toml --mcp`

---

## 개발 및 테스트

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

---

## 참고 문서

- CLI 전체 명령어 및 옵션 명세: [`docs/cli_design_and_reference.md`](docs/cli_design_and_reference.md)
- Schema v13 테이블 명세: [`docs/schema_catalog.md`](docs/schema_catalog.md)
- 원문 메모리·상태·시차 설계: [`docs/memory_inventory.md`](docs/memory_inventory.md)
- 라이브러리 API 사용법: [`docs/API_USAGE.md`](docs/API_USAGE.md)
