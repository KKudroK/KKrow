# rr-agent

rrudrok 분석 결과를 자연어로 조회하는 로컬 CLI다. 분석 판정은 rrudrok이 만들고, 앱은 경로와 승인을 관리한다. 모델은 조회할 항목과 근거 발췌문을 고른다.

## 설치

분석 서버의 Python 3.11 이상과 rrudrok 27204e2(Schema v13, `show` 43개) 기준이다. rr-agent는 rrudrok을 부를 때 `RRUDROK_JSON_PROFILE=rr-agent`를 붙이고, 처음 한 번 `rrudrok show capabilities --json`으로 이 rrudrok에 있는 화면과 조건(--pod/--node/--pid)을 읽는다. 없는 화면은 조회 전에 그 이름으로 거절하고, 서버 상태(`server_status`)에 빠진 화면을 적는다. v10 이하로 분석한 run은 읽지 못하므로 다시 분석한다.

```bash
cd rr-agent
python3 -m venv .venv
. .venv/bin/activate
python -m pip install .
ollama pull qwen3:0.6b
docker build -t rr-codeact-runner:1 sandbox
rr-agent --config ./config.toml --mcp
```

Ollama는 별도로 실행되어 있어야 한다. 기본 주소는 `http://127.0.0.1:11434`다. Docker는 CodeAct를 사용할 때 필요하다. Docker가 없으면 생성 코드를 실행하지 않고 오류를 반환한다. 호스트 실행 대체 경로는 없다.

## 입력 등록

`config.toml`의 경로는 설정 파일 위치를 기준으로 해석한다. 기존 실험 폴더는 복사하지 않고 등록할 수 있다.

```toml
[paths]
rrudrok = "/usr/local/bin/rrudrok"
dumps = "/data/dumps"
runs = "/data/runs"
reports = "/data/reports"
state = "/data/rr-agent"

[cases.worker-a]
case_file = "/evidence/trial/W1/case.json"

[runs.previous-w1]
path = "/home/ubuntu/result-manual-20261120T042357Z"
```

다른 배치라면 실제 경로로 바꾼다. `case.json`은 rrudrok의 기존 입력 계약을 그대로 사용한다. `version`, `cluster`, `nodes`와 노드별 `kernel_dump`, `isf`, `pod_manifests`, `pod_core_dirs`, 필요하면 `daemon_cores`를 갖는다.

자동 등록은 `dumps/<case>/case.json` 또는 다음 구조를 지원한다.

```text
dumps/worker-a/
  kernel/manifest.json
  kernel/memory.lime
  kernel/isf.json             # JSON/XZ 한 개 또는 kernel/isf/ 디렉터리
  pod/pod-a/manifest.json
  pod/pod-a/*.core
```

부트 ID와 입력 귀속은 실제 `rrudrok analyze --check-inputs`로 검사한다. 앱이 임의로 통과 처리하지 않는다. 최종 W1처럼 여러 Pod와 데몬 코어가 있으면 명시적 `case.json` 등록을 사용한다.

## 사용

```text
rr> 덤프 뭐 있어?
rr> /case worker-a
rr> 입력 검사
rr> 분석 시작
[승인 필요] ...
이 작업을 실행할까요? [y/N]
rr> /use previous-w1
rr> 파드 목록
rr> /pod forensics-lab/report-api-6b595c46ff-bs6n8
rr> 레플리카랑 뭐가 달라?
rr> 그 memfd 프로세스가 뭘 했는지 파 봐
rr> 외부 IP 평판 조회해 봐
rr> 보고서 pdf로 만들어 줘
```

분석은 승인 후 별도 작업으로 시작하고 즉시 run 이름을 반환한다. 같은 case의 진행 중이거나 완료된 작업은 재사용한다. CLI를 닫아도 worker는 계속하며, 다시 접속해 `분석 목록`이나 `분석 끝났어?`로 상태를 확인한다. 결과 조회는 `show --json`만 사용한다.

`/case`, `/use`, `/pod`는 대화의 선택을 바꾼다. 새 세션에서는 다시 선택한다. `/clear`로 초기화하고 `/quit`으로 종료한다.

질문의 뜻은 gpt-oss가 판단하고 실행은 코드가 한다. 큰 칸 분류(라우터)와, 결과 분석일 때의 도구 고르기로 나뉜다. 모델이 고를 수 있는 rrudrok `show` 화면 29개와 각 화면의 `kind`·`query`·`section`·`option`은 `agent/manual.py`에 정의한다. 칸과 화면 설명서, 라우터와 도구 고르기 규칙은 프롬프트의 고정 앞부분으로 공유하고, 매번 바뀌는 맥락 메모는 뒤에 붙인다. CodeAct도 같은 화면 설명서를 읽는다.

화면마다 허용된 `option`을 최대 두 개 전달한다. 예를 들어 소켓 필터는 `sockets --filters`, 같은 토큰이 여러 파드에 보였는지는 `secrets --cross-pod --sightings`로 조회한다. 데이터 버퍼·카빙 조각·런타임 객체 화면은 유형과 출처 등 구조화된 메타데이터만 반환한다.

1. 맥락 메모(`agent/memo.py`, 코드): 현재 선택, 직전 질문과 처리, 되물은 말, 직전 화면 항목 최대 10개(`#1`~`#10`, 화면 번호와 같음), 등록 덤프·최근 run, 이전 질문 4개를 1.5KB 이하로 적는다. 도구 결과 원문과 모델이 쓴 문장은 넣지 않는다.
2. 라우터(`agent/router.py`, gpt-oss 1회): 해석 한 줄(`understood`)을 먼저 쓰고 `scope`(project/general/off), 칸(server·analyze·query·ioc·report), 칸 안의 도구(`action`, query는 없음), 가리킨 항목(`refs`, 메모에 있는 번호만), 사용자가 쓴 이름(`mentions`)을 고른다.
3. 검사·매칭(`agent/resolve.py`, 코드): 범위 밖·일반 개념 질문은 도구 없이 고정 안내로 끝낸다. `#번호`는 메모의 실제 항목으로 바꾸고, 덤프·run·Pod 이름은 서버의 실제 목록과 대조한다(정확히 → 대소문자·구분자 무시 → 4자 이상 유일한 앞부분·부분 일치). 맞는 이름이 없거나 여러 개면 실제 목록을 보여 주며 되묻는다. 정확히 같지 않은 이름으로 고른 경우 답 첫 줄에 어떤 이름을 골랐는지 적는다. 파드는 UID로 고른다(`list_pods`). 종료된 파드와 그 자리를 이은 파드가 같은 namespace/name을 쓰기 때문이다. 같은 이름이 여럿이면 rrudrok과 같은 기준(Pod 덤프 있음 → 살아 있는 프로세스 있음)으로 하나를 고르고 그렇게 했다고 적는다.
4. 칸 실행: 서버 관리·분석 실행·외부 IOC·보고서는 라우터가 고른 도구를 코드가 정해진 순서대로 실행한다(예: 입력 검사 → 분석 시작 → 승인).
5. 도구 고르기(`agent/cells/query.py`, 결과 분석일 때만 gpt-oss 1회): 라우터 대화를 그대로 이어 붙인다(같은 고정 앞부분, 메모, 질문, 라우터가 쓴 답 원문, 그리고 짧은 `[도구 고르기]` 요청). 모델 서버는 이미 읽은 부분을 재사용하고 짧은 요청만 새로 읽는다. 모델은 먼저 `screens`(분석기 명령 1~3개와 조건)를 고르고, 그다음 `need`를 정한다(`show`: 고른 명령의 결과를 그대로 보여 주면 답이 되는 질문 / `investigate`: 명령 2개 이상이 필요하고, 한 결과에서 찾은 대상을 다른 결과에서 이어 보거나 여러 결과의 값을 맞춰 이유·순위를 판단해야 하는 질문). 명령이 1개인 investigate는 코드가 show로 바꾼다. 따라 갈 다른 결과가 없기 때문이다(11-29 EC2: "memfd 흔적 있어?"가 CodeAct로 5분). 선택지 이름은 일부러 영어다(11-28 EC2: '분석'이라는 선택지에 21회 중 21회 쏠림). 형식이 깨진 답은 CodeAct로 보낸다. pod 화면인데 파드가 정해지지 않았으면 실제 파드 목록을 보여 주며 되묻는다.
6. 실행과 요약표(`mcp_server/service.py`, `mcp_server/digest.py`, 코드): rrudrok JSON에는 전체 개수가 없다. 그래서 서비스가 rrudrok에 모든 행을 받고(`--all`), 코드가 전체를 센 요약표(개수, 상태·종류별 개수, 파드별 개수, 같은 이름 파드, 조건 없이 본 개수)를 만든 다음, 중요한 순으로 정렬한 행에서 보여 줄 페이지만 잘라 12KB 안에 담는다. 요약표는 잘리지 않는다. 파드 상세처럼 목록 여러 개가 든 결과는 바이트 앞부분이 아니라 긴 목록부터 줄인다.
7. 화면(`agent/screens.py`, 코드): 요약표와 번호 붙은 행 최대 10개. 코드 화면은 함수 하나의 의사코드(최대 120줄)·호출하는 함수·문자열·부르는 곳을 보여 주고, 의사코드는 터미널에서 편집기처럼 색을 입힌다(키워드 파랑, 호출 굵게, 문자열 초록, 숫자 주황, 주석 회색). 같은 이름 함수가 여러 프로세스에 있으면 후보를 번호로 보여 주고, 질문에 프로세스 이름이 있으면 그 프로세스의 함수를 고른다. 번호는 메모의 `#번호`와 같다. show는 여기서 끝나고 답 문장을 쓰는 모델을 부르지 않는다. 화면의 숫자는 모두 rrudrok 값이다.
8. CodeAct(investigate만): 고른 명령을 먼저 조회해 요약표와 근거 목록을 들고 시작하며 최대 4번 반복한다. 마지막 설명 문장은 모델이 쓰고, 숫자·이름이 근거에 없거나 일부만 본 결과에 '모두·전부' 같은 말을 쓰면 버리고 근거 값만 보여 준다.

CLI는 질문을 처리하는 동안 지금 하는 일과 경과 시간을 출력한다(`· 12초 분석기 명령 고르는 중 (모델)`). 한 단계가 20초를 넘기면 20초마다 다시 알린다.

글자나 숫자가 없는 입력(기호만 있는 입력)은 라우터를 부르지 않고 바로 되묻는다.

CLI를 켜면 뒤에서 모델을 올리고(실제 요청과 같은 `num_ctx`), 고정 앞부분(설명서·규칙·예시)을 한 번 읽혀 둔다. 첫 질문이 이 앞부분을 처음부터 읽지 않게 하기 위해서다.

모델 없이 흐름을 확인하려면:

```bash
python cli.py --config ./config.toml --offline --once "덤프 뭐 있어?"
python cli.py --config ./config.toml --offline --run previous-w1 --once "전체 요약"
```

`--offline`은 제한된 규칙 기반 라우터다. Ollama 모델의 성능을 대신 측정하지 않으며 CodeAct를 생성하지 않는다. `--once`에서는 승인이 필요한 작업을 실행하지 않고 미리보기만 출력한다.

## 구현 범위

| 경로 | 구현 |
| --- | --- |
| 서버 관리 | 덤프 등록, run 목록, 디스크와 메모리, 감사 기록, 로그와 보고서 정리 |
| 분석 | 실제 입력 검사, 앱 승인, 백그라운드 worker, 종료 코드, 시간 제한, 재시작 후 상태 조회 |
| 고정 조회 | PDF의 10개 유형, 추가 세부 조회, 페이지 제한, 근거 ID, 원본 결과 해시, 비밀값 가리기 |
| CodeAct | Docker 격리, stdout/stdin 도구 중계, 현재 run에 한정한 읽기, 코드와 결과 해시 기록 |
| IOC | 관측한 공개 지표만 추출, 정확한 전송 목록 승인 후 VT, AbuseIPDB, MalwareBazaar 조회 |
| 보고서 | 저장된 근거로 PDF와 HTML 생성, 근거 검증, 한국어, 파일 해시와 감사 기록 |

`--mcp`는 실제 Python MCP SDK의 stdio 서버에 연결한다. 기본 모드는 동일한 서비스 구현을 프로세스 안에서 호출한다. 두 모드의 승인과 조회 정책은 같다. MCP 서버는 외부 HTTP 포트를 열지 않는다.

`gpt-oss` 모델은 `/api/generate`의 `raw=true`와 final 채널의 Harmony 프롬프트를 사용한다. JSON 스키마는 그대로 전달하며, 모델이 출력한 코드는 기존 CodeAct 검증과 Docker 경로를 거친다. 이 경로는 Ollama가 텍스트를 내장 `python` 호출로 해석하다 HTTP 500을 반환한 문제를 피하기 위한 것이다. 다른 모델은 `/api/chat`을 사용한다. 오류 메시지는 시간 초과, 토큰 잘림, 도구 호출 해석 오류를 구분한다.

2026-11-25 수정은 로컬 회귀 테스트 후 EC2에도 배포했다. 실제 `gpt-oss:20b` 재실험에서 모델 요청 4회가 HTTP 200이었고, Docker 실행과 `sessions` 조회는 성공했다. 후속 생성은 1,024토큰에 걸려 최종 조사를 완료하지 못했다. 토큰·시간·Docker 제한은 유지하며, EC2는 다시 중지했다.

일반 CLI는 서버 자원·목록과 고정 조회를 한국어 문장 및 확인된 필드값으로 표시한다. `--json`은 원래 구조화된 필드를 유지한다. MCP의 정상 INFO 요청 로그는 숨기고 경고·오류는 남긴다.

CodeAct의 최종 `facts`는 이번 조사에서 실제 조회한 근거 ID와 JSON pointer만 지정한다. 앱은 해당 필드의 존재를 검증하고 원본 값을 직접 읽어 표시한다. 모델이 별도로 만든 판정이나 값은 받아들이지 않는다. 빈 조회와 조회 실패·잘린 결과를 구분하며, 신뢰도·미관측·부분 복원 정보는 함께 표시한다. 실패 시 어느 출처·필드 검사에서 탈락했는지 이유를 남긴다. 기존 원문 발췌 및 보고서 요약 검증은 유지한다.

## 승인과 데이터

분석 시작, 정리, 외부 조회는 앱이 구체적 대상을 보여 주고 y/N을 받는다. 승인 대기 중 입력한 자연어와 모델의 “승인됨” 문장은 승인으로 해석하지 않는다. 승인 토큰은 한 번만 사용하며 입력과 정리 대상이 바뀌면 다시 확인한다.

덤프와 분석 결과는 정리 대상이 아니다. 정리는 앱 로그 또는 보고서를 `state/trash/<recovery_id>/`로 옮긴다. 복구가 필요하면 이 디렉터리에서 원래 위치로 돌려놓는다.

IOC API 키는 환경변수로만 전달한다.

```bash
export VIRUSTOTAL_API_KEY='...'
export ABUSEIPDB_API_KEY='...'
export MALWAREBAZAAR_API_KEY='...'
```

파일 업로드는 구현하지 않는다. 내부 IP, 로컬 도메인, 토큰과 URL 경로는 외부 조회에 넣지 않는다. `audit.db`에는 호출 인자, 결과 해시, 가려진 생성 코드를 저장하고, 근거 테이블에는 제한된 조회 결과를 저장한다. API 키는 기록하지 않는다.

기본 CodeAct 제한은 실행 60초, 도구 호출 30회, 질문당 코드 생성 8회, 출력 4KB다. 네트워크, 호스트 마운트, Docker 소켓은 전달하지 않는다. 메모리에서 추출한 페이로드를 실행하거나 역직렬화하지 않는다.

## 검증

```bash
python -m unittest discover -s tests -v
python scripts/evaluate_router.py --config config.toml --offline
python scripts/evaluate_router.py --config config.toml --output evaluations/router-ollama.json
```

RS01·RS07·RS09의 83개 질문에서 정해진 모델 선택을 읽고 화면 보정과 CLI 인자를 오프라인으로 검사할 수 있다. 모델 호출과 실제 덤프 판독은 이 검사 범위 밖이다.

```bash
python scripts/scenario_check.py --offline-plan --set all --out scenario-plan.json
```

실제 run에서 질문 전체를 돌려 화면의 숫자를 rrudrok 원본과 맞춰 보려면(서버에서, 읽기만 함):

```bash
python scripts/scenario_check.py --config config.toml --run RUN_ID --out scenario.json
```

질문 16개(목록·요약·파드·같은 이름 파드·memfd·변조·세션·비밀정보·타임라인·파드로 좁힌 화면·감사·범위 밖·CodeAct)의 경로, 단계별 시간, 확인 항목 통과 여부를 남긴다. 라우터 평가는 질문이 어디로 가는지만 보고, 이 점검은 분석가가 읽는 답이 맞는지를 본다.

라우터 평가 질문(`tests/router_questions.json`)은 그룹별로 채점한다. S/A/Q/I/R은 경로가 분명한 질문, F는 직전 화면을 이어받는 질문, N은 사용자가 쓴 이름을 그대로 받아야 하는 질문, V는 화면 하나로 답할 수 없는 질문, X/G는 범위 밖·일반 지식 질문이다. 결과의 `metrics.by_group`으로 라우터 버전끼리 비교하고, `mean_prompt_tokens`·`mean_total_ms`로 입력 크기와 시간을 비교한다.

실제 로컬 결과를 검사하는 절차와 확인된 환경은 `VALIDATION.md`에 기록한다. 최종 11월 19일 레플리카 W1 원본은 이 폴더에 없으므로, 이전 T2 DB로 확인한 CLI 연결을 최종 실험 재검증으로 해석하지 않는다.

## 파일

`agent/`는 라우터와 다섯 경로, `mcp_server/`는 신뢰 경계와 도구, `sandbox/`는 Docker 실행기다. 보고서 템플릿은 `mcp_server/templates/report.html.j2`, 모델과 외부 조회 설정은 `config.toml`에 있다. 원래 rrudrok Rust 소스는 수정하지 않았다.

## EC2 배포 도구

`deploy/setup_ec2.sh`와 `deploy/preflight.py`는 Ubuntu에서 환경을 확인한다. 설치 스크립트는 기본 읽기 전용이며 `--apply`일 때만 적용한다. Docker는 새 브리지나 iptables 규칙을 만들지 않고, Ollama는 loopback과 CPU 실행으로 제한한다. 기존 K3s의 bundled containerd, 사용자 그룹, 보안 그룹을 변경하지 않는다.

모델 예산은 `--model qwen3:1.7b --ollama-memory 4G --ollama-cpus 2`처럼 명시할 수 있다. 이는 Ollama의 예산이며 CodeAct 컨테이너는 계속 1CPU·512MB다. CPU 서버에서 긴 코드 생성이 필요하면 서버 설정의 `[model] timeout_s = 180`으로 응답 대기를 조정한다. 기본값은 90초이며 정수 1~300초만 허용한다. 컨테이너 실행 시간 제한은 60초다.

`deploy/install_collectors.sh`는 고정 해시의 실제 PodDump·KernelDump를 설치한다. `deploy/build_rrudrok.sh`는 별도로 검증한 f5a46fe 소스와 Rust 1.97.1로 Linux 실행 파일을 빌드한다. 현재 커널의 디버그 패키지가 일반 저장소에 없었던 2026-11-24 배포에는 `deploy/complete_symbols.sh`를 사용했다. 이 파일은 특정 커널과 Canonical 빌드에 고정되어 있으며 패키지 해시와 실행 커널의 Build ID를 모두 검사한다.

`deploy/capture-smoke.sh`는 기존 Pod를 지정하거나 명시적으로 검증용 Pod를 만든 뒤 새 증거 디렉터리에 실제 덤프를 수집한다. 원자적 스냅샷과 전체 물리 메모리 수집 여부를 별도로 기록한다. `deploy/ssm_transfer.py`는 CloudShell의 기존 AWS 권한으로 소스를 분할 전송하고 원격 해시를 확인한다.

분석 완료 후 실제 로컬 모델·MCP·Docker 중계·보고서를 검사한다.

```bash
sudo .venv/bin/python deploy/verify_live.py \
  --config config.server.toml --run RUN_ID \
  --codeact-iterations 8 --output /data/rr-agent/state/live-verification.json
```

이 검사는 새 분석이나 외부 IOC 조회를 시작하지 않는다. 모델의 실패·미검증 결과도 JSON에 보존한다. 측정한 배포 상태와 한계는 `VALIDATION.md`와 프로젝트의 `context/ec2-deployment-context.json`에 기록한다.
