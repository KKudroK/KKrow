# rrudrok + MCP

Kubernetes에서 수집한 메모리를 내 컴퓨터에서 분석하고, 터미널에서 한국어로 질문할 수 있습니다. `rrudrok`이 파드의 프로세스 메모리와 노드의 커널 메모리를 읽어 `analysis.db`를 만듭니다. 대화 모드에서는 Ollama의 모델이 질문을 읽고, PC의 MCP가 분석 결과를 조회합니다. 모델은 PC나 서울 EC2에서 실행할 수 있습니다. 덤프와 DB를 읽는 본체는 Rust이고, 모델에 묻고 조회를 요청하는 `kk-agent`는 Python입니다. 답에 붙는 `E-…`는 그 답에 사용한 조회 기록의 번호입니다.

![rrudrok --mcp를 실제로 실행한 Windows 터미널. 하늘색 컨테이너 캐릭터 아래에서 질문을 입력할 수 있습니다.](docs/images/mcp_welcome.png)

SSD에서 원본 덤프 18세트를 새로 분석하고, 이전 로컬 배포본에 한국어로 69회 질문했습니다. 기본 질문 54/54회, 여러 기록을 함께 묻는 질문 3/15회에서 원하는 답을 모두 확인했습니다. [측정 조건·그래프·질문별 결과](docs/benchmarks/local_ssd/README.md)

모델이 서울 EC2에 있으면 서버를 켠 뒤 PC에서 `kkrow mcp`를 실행합니다. 접속 권한이 있으면 자기 PC의 덤프를 열고 같은 모델에 질문할 수 있습니다. [AWS IAM 연결 설정과 서울 서버 측정값](docs/benchmarks/seoul_cpu/README.md)

[RS07 S3 실습 · 원본 덤프부터 빌드 파드와 결제 DB 통신 조사까지](docs/rs07_investigation.md)

## 설치하고 대화 열기

Rust와 Python 3.11 이상이 필요합니다. 저장소 루트에서 아래 명령을 실행하세요. Python 가상환경을 쓴다면 먼저 활성화하세요. 아래 명령은 모델도 같은 컴퓨터에서 실행할 때 사용합니다. 서울 EC2의 모델을 쓰는 경우에는 PC에 CLI와 Python 패키지를 설치한 뒤 위의 AWS 연결 설정을 따르세요.

```sh
cargo install --locked --path crates/kkrow-cli
python -m pip install ./mcp/kk-agent
ollama pull gpt-oss:20b
kkrow --mcp
```

Ollama가 꺼져 있으면 별도 터미널에서 `ollama serve`를 실행하세요. 처음 모델을 받을 때는 인터넷 연결이 필요합니다. 덤프 분석과 질문 응답은 로컬에서 진행합니다. 여러 기록을 비교할 때는 모델이 짧은 조회·계산 코드를 만들어 Docker 안에서 실행할 수 있습니다. 이 기능을 CodeAct라고 합니다. 저장소 루트에서 `docker build -t rr-codeact-runner:1 mcp/kk-agent/sandbox`로 실행 환경을 준비하세요. [MCP 설치 안내](mcp/kk-agent/README.md)

### 원본 덤프에서 시작하기

1. `rrudrok init case.json`으로 입력 목록을 만들고, 노드별 커널 덤프·커널 심볼(ISF)·파드 수집 기록과 Core 위치를 채웁니다. 아래에 두 노드 예시가 있습니다.
2. `kkrow --mcp`를 열고 자연어로 분석을 요청합니다. 대상이 정해졌으면 **r7 분석해줘**, 파일을 직접 고르려면 **분석 시작해**처럼 입력합니다. 짧은 이름은 현재 덤프 목록에서 찾습니다. 같은 번호의 수집본이 여러 개면 이름 전체를 확인합니다.
3. `dump>`에 새 수집본의 `case.json` 경로 또는 그 파일이 들어 있는 폴더를 입력합니다. 현재 폴더는 `.`으로 선택할 수 있습니다. 찾은 덤프 이름을 보려면 `/list`를 입력하세요.
4. 승인 화면에서 덤프 이름과 입력 검사 결과를 확인하고 `y`를 입력하세요. PC에서 `rrudrok analyze`가 실행되고 새 결과 폴더가 생깁니다. 같은 입력의 분석이 이미 진행 중이면 그 작업을 이어 봅니다. 이전 완료 결과를 열 때는 `/use RUN_ID`를 사용하세요.
5. 같은 대화에서 **전체 요약을 보여줘**라고 물어보세요. 분석 중에 입력해도 질문을 보관하고, 해당 분석이 끝나면 새 결과로 답합니다. 기다리던 질문은 `Ctrl+C`로 취소할 수 있습니다.

입력 파일을 이미 알고 있다면 `kkrow --mcp --case ./case.json`으로 열고 **분석 시작해**라고 입력해도 됩니다.

**RS01 S3로 해 보기.** 대화창에 `r1 분석해줘`를 입력하고 승인 화면에서 `rs01_s3`를 확인하세요. `y`를 입력하고 완료 알림이 오면 다음 질문을 한 줄씩 입력합니다.

```text
payment-dispatcher-668cc8974f-9zms9 파드에서 /tmp 아래의 파일로 실행 중인 프로세스 이름과 호스트 PID를 보여줘.
payment-dispatcher-668cc8974f-9zms9 파드의 /tmp/telemetry-heartbeat와 /tmp/compute-worker를 비교해줘. 각각의 부모 프로세스와 실제로 연결된 상대 IP, 포트, TCP 상태를 찾아줘. 어떤 근거로 각 연결을 그 프로세스에 연결했어?
```

RS01 S3의 프로세스 기록에서 두 프로그램의 호스트 PID는 각각 8408과 8409이며, 부모는 둘 다 PID 2458의 결제 프로그램입니다. 같은 노드와 프로세스의 열린 소켓을 대조하면 연결 상대는 각각 `123.245.9.147:6667`과 `198.51.100.77:3333`이고, 두 연결 모두 수집 당시 `ESTABLISHED`였습니다. 이 기록으로 연결 상대를 확인할 수 있습니다. 보낸 내용과 공격 목적은 별도의 근거가 필요합니다.

설정 파일의 `[paths]`에서 `dumps`는 원본을 찾을 폴더, `runs`는 분석 결과를 쓸 폴더, `reports`는 내보낸 보고서를 둘 폴더입니다. 같은 SSD에서 관리하려면 한 폴더 아래에 세 경로를 지정하세요. 수집본을 `dumps/이름/case.json`에 두면 `/list`에서 이름으로 찾을 수 있습니다. 다른 위치의 수집본은 경로로 바로 열 수 있습니다. 설정에 개별 이름을 등록할 필요가 없습니다.

### 메모리가 부족할 때

여유 메모리가 충분하면 대화창을 여는 동안 모델을 미리 준비합니다. 여유가 적으면 첫 질문까지 준비를 미룹니다. 모델을 올릴 메모리가 부족하면 질문이 기다립니다. 대기가 길어지면 1분마다 경과 시간과 현재 쓸 수 있는 RAM을 표시합니다. `/status`로 선택한 분석의 상태를 볼 수 있습니다.

여러 노드의 덤프는 여유가 있을 때 함께 읽습니다. 메모리가 부족하면 한 번에 읽는 노드 수를 줄이고, 끝난 노드의 결과부터 DB에 씁니다. 한 노드 안에서 필요한 메모리는 덤프 내용에 따라 달라집니다.

노드는 메모리를 수집한 Kubernetes 서버 한 대입니다. 여러 노드를 항상 하나씩 분석하려면 설정 파일의 기존 `[memory]`에 다음 값을 넣으세요. 한 서버 안에서 하는 분석은 계속 여러 CPU 코어를 쓸 수 있습니다. 모든 서버를 다 읽으면 같은 DB에서 서버 사이의 연결을 계산합니다. 그다음 “전체 고루틴은 몇 개야?”처럼 모든 노드를 대상으로 묻거나 특정 노드를 골라 질문할 수 있습니다.

```toml
[memory]
max_parallel_nodes = 1
```

값을 생략하면 사용 가능한 메모리로 동시에 읽을 노드 수를 정합니다. 대화창에서 승인한 분석에 이 설정을 적용합니다. `rrudrok analyze`를 직접 실행할 때는 환경변수 `RRUDROK_NODE_BATCH_SIZE=1`로 같은 방식을 선택할 수 있습니다.

rrudrok만 쓰는 Ollama 서버라면 설정 파일의 `[memory]`에 `dedicated_ollama = true`를 지정할 수 있습니다. 그러면 메모리가 부족할 때 이 대화가 올린 모델을 잠시 내리고, 다음 질문에서 같은 모델을 다시 올립니다. 공유 서버의 기본값은 `false`입니다. [설정 예시](mcp/kk-agent/config.toml) · [로컬 SSD 실측](docs/benchmarks/local_ssd/memory_guard.md)

### 저장한 분석 결과 다시 열기

`--run` 뒤에는 **저장한 분석 결과의 이름**을 씁니다. 예를 들어 `result/analysis.db`를 `sample`로 열려면 설정 파일에 아래 항목을 추가하세요. 상대 경로의 기준은 설정 파일이 있는 폴더입니다. 예전 버전에서 만든 DB는 당시 저장한 값을 보여줍니다. 최신 분석 규칙을 적용하려면 원본 덤프로 다시 분석하세요.

```toml
[runs.sample]
path = "./result"
```

```sh
kkrow --mcp --run sample
kkrow --mcp --run sample --once "이 덤프의 전체 요약을 보여줘" --json
```

기본 설정은 첫 실행 때 Windows의 `%LOCALAPPDATA%/kkrow/mcp.toml`, Linux의 `~/.config/kkrow/mcp.toml`에 생깁니다. Linux에서 `XDG_CONFIG_HOME`을 지정하면 그 위치를 씁니다. 다른 설정 파일은 `--config FILE`로 엽니다. Python 환경을 매번 활성화하지 않으려면 설정의 `[paths]` 아래 `agent`에 설치한 `kk-agent` 실행 파일 경로를 적으세요. 환경변수 `KKROW_MCP_AGENT`를 지정하면 그 값을 우선합니다. 경로를 지정하지 않으면 `kk-agent`를 먼저 찾고, 없으면 `rr-agent`를 실행합니다.

대화 중 `/`를 입력하면 명령 목록이 열립니다. `/case`는 원본 입력, `/use`는 저장한 결과, `/pod`는 조사할 파드를 선택합니다. `/clear`는 대화의 선택과 근거를 비우고, `/quit`은 대화를 끝냅니다. 시작하면 14칸·4줄짜리 캐릭터가 바로 나옵니다. Windows에서는 콘솔의 색상 지원을 확인해 하늘색으로 그리고, 색상을 끈 터미널에서는 선으로 그립니다.

“Go 객체에 연결된 소켓은 몇 개인가요?”라고 물으면 같은 노드와 같은 수집 대상에서 객체와 소켓이 연결된 기록 수를 보여줍니다. 같은 소켓에 여러 객체가 연결될 수 있습니다. 직접 조회할 때는 `rrudrok show bindings --out RESULT --runtime go --resource-kind socket --object-backed --json`을 실행하세요.

통합한 원본은 [rrudrok 1536811](https://github.com/KKudroK/rrudrok/commit/1536811ffeea07689745fa5e954e0ed3a913b514)과 [KKudrokMCP dc41225](https://github.com/KKudroK/KKudrokMCP/commit/dc41225829a83cf9d4ed0047d24754dc87ae0aa3)입니다.

---

## 주요 기능

- **단일·다중 노드 통합 분석**: 1개 노드 또는 여러 노드의 `kubeDump` 수집본(LiME 물리 메모리, ELF Core, 매니페스트)과 커널 심볼 파일(ISF)을 한 번에 분석해 단일 `analysis.db`(Schema v13)에 저장합니다.
- **Go 런타임 전용 분석 및 커널 연결**: Go 프로세스의 고루틴, 호출 스택, 자료형 해석 객체를 복원하고, 파일 디스크립터(`Sysfd`)를 통해 커널 소켓·파이프·파일과 직접 연결합니다. Rust 및 Native(C/C++) 프로세스의 스레드 스택, 함수 코드 복원(CFG·역어셈블·의사코드)도 함께 지원합니다.
- **객관적 행위 프로비넌스**: 커널 구조체, 활성 시스템 콜, `conntrack` 잔존 흐름, 복호화된 세션, 런타임 객체 등 실제 메모리 근거를 바탕으로 `주체 → 행위(+복원 데이터) → 대상` 관계를 기록합니다. 프로세스, 파일, 소켓에서 확인한 행위를 `start`, `close`, `clone`, `open`, `exec`, `read`, `write`, `send`, `receive`의 아홉 동사로 구분합니다.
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
  "version": 1,
  "cluster": "example",
  "nodes": [
    {
      "kernel_dump": "captures/worker-a/kernel",
      "isf": "symbols/kernel.isf.json",
      "pod_manifests": [
        "captures/worker-a/pod/manifest.json"
      ],
      "pod_core_dirs": [
        "captures/worker-a/pod"
      ]
    },
    {
      "kernel_dump": "captures/worker-b/kernel",
      "isf": "symbols/kernel.isf.json",
      "pod_manifests": [
        "captures/worker-b/pod/manifest.json"
      ],
      "pod_core_dirs": [
        "captures/worker-b/pod"
      ]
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

### 4. 네트워크 IoC 평판 조회

완료한 분석 결과를 선택한 작업 폴더에서 실행하세요. `ioc --key`가 표시하는 숨김 입력창에 VirusTotal API 키를 입력하면 현재 사용자의 OS 자격 증명 저장소에 등록됩니다.

```sh
rrudrok use result
rrudrok ioc --key
rrudrok ioc search
rrudrok show indicators --kind domain
rrudrok show indicators --kind ip
```

`ioc search`는 정규화한 공인 IP와 공개 도메인만 전송합니다. URL에서는 호스트만 사용합니다. 성공 결과는 선택한 `analysis.db`에 한 건씩 저장되며, 다시 검색하면 저장된 지표를 건너뜁니다. VirusTotal에 보고서가 없는 지표는 저장 없이 넘어갑니다. `show indicators`는 관측의 파드, PID, 출처와 저장된 평판을 오프라인에서 읽습니다. [명령과 저장 정책](docs/cli_design_and_reference.md#네트워크-ioc-평판)

---

## 주요 명령어

| 명령 | 설명 |
|---|---|
| `rrudrok init [PATH]` | 편집 가능한 `case.json` 입력 번들 생성 (기본값: `case.json`) |
| `rrudrok analyze` | 단일·다중 노드 메모리를 분석해 `analysis.db` 생성 |
| `rrudrok use <PATH>` | 이후 `show`와 `ioc search`에 사용할 결과 디렉터리 지정 |
| `rrudrok ioc --key` | 터미널에서 숨김 입력으로 VirusTotal API 키 등록 또는 교체 |
| `rrudrok ioc search [-o <PATH>]` | 분석 DB의 미조회 공인 IP와 공개 도메인 평판 조회 및 저장 |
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
  - `kk-agent`는 조회할 때 간단한 JSON 형식을 자동으로 선택합니다. `kkrow show`로 같은 형식을 보려면 `KKROW_JSON_PROFILE`에 `kk-agent` 또는 `rr-agent`를 넣으세요.
    - PowerShell: `$env:KKROW_JSON_PROFILE = 'kk-agent'`
    - Linux/macOS: `KKROW_JSON_PROFILE=kk-agent kkrow show capabilities --json`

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
