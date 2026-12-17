# kk-agent

kkrow 분석 결과를 자연어로 조회하는 로컬 CLI다. 예전 명령 `rr-agent`로도 같은 앱을 열 수 있다. 분석 판정은 kkrow가 만들고, 앱은 경로와 승인을 관리한다. 모델은 조회할 항목과 근거 발췌문을 고른다.

## 설치

Python 3.11 이상과 Schema v13을 읽는 `kkrow`가 필요하다. 간결한 JSON 응답을 요청할 때는 이전 실행 파일과 호환되도록 `KKROW_JSON_PROFILE`과 `RRUDROK_JSON_PROFILE`에 모두 `rr-agent`를 넣는다. 서비스는 첫 조회 또는 서버 상태 확인 시 `kkrow show capabilities --json`을 읽어 캐시한다. 이 목록으로 설치된 바이너리의 화면과 필터 지원 여부를 검사하고, 빠진 화면은 서버 상태(`server_status`)에 표시한다. 결과 DB는 Schema v13이어야 한다.

```bash
cd mcp/kk-agent
python3 -m venv .venv
. .venv/bin/activate
python -m pip install .
ollama pull gpt-oss:20b   # config.toml의 모델. qwen3:0.6b는 가벼운 시험용
docker build -t rr-codeact-runner:1 sandbox
kk-agent --config ./config.toml --mcp
```

Ollama는 별도로 실행되어 있어야 한다. 기본 주소는 `http://127.0.0.1:11434`다. Docker는 CodeAct를 사용할 때 필요하다. Docker가 없으면 생성 코드를 실행하지 않고 오류를 반환한다. 호스트 실행 대체 경로는 없다.

## 입력 등록

`config.toml`의 경로는 설정 파일 위치를 기준으로 해석한다. 기존 실험 폴더는 복사하지 않고 등록할 수 있다.

```toml
[paths]
kkrow = "/usr/local/bin/kkrow"
dumps = "/data/dumps"
runs = "/data/runs"
reports = "/data/reports"
state = "/data/rr-agent"

[cases.worker-a]
case_file = "/evidence/trial/W1/case.json"

[runs.previous-w1]
path = "/home/ubuntu/result-manual-20261120T042357Z"
```

다른 배치라면 실제 경로로 바꾼다. `case.json`은 KKrow 분석기의 입력 형식을 그대로 사용한다. `version`, `cluster`, `nodes`와 노드별 `kernel_dump`, `isf`, `pod_manifests`, `pod_core_dirs`, 필요하면 `daemon_cores`를 갖는다.

자동 등록은 `dumps/<case>/case.json` 또는 다음 구조를 지원한다.

```text
dumps/worker-a/
  kernel/manifest.json
  kernel/memory.lime
  kernel/isf.json             # JSON/XZ 한 개 또는 kernel/isf/ 디렉터리
  pod/pod-a/manifest.json
  pod/pod-a/*.core
```

부트 ID와 입력 귀속은 실제 `kkrow analyze --check-inputs`로 검사한다. 앱이 임의로 통과 처리하지 않는다. 최종 W1처럼 여러 Pod와 데몬 코어가 있으면 명시적 `case.json` 등록을 사용한다.

## 사용

```text
kkrow> 덤프 뭐 있어?
kkrow> /case worker-a
kkrow> 입력 검사
kkrow> 분석 시작
[승인 필요] ...
이 작업을 실행할까요? [y/N]
kkrow> /use previous-w1
kkrow> 파드 목록
kkrow> /pod forensics-lab/report-api-6b595c46ff-bs6n8
kkrow> 레플리카랑 뭐가 달라?
kkrow> 그 memfd 프로세스가 뭘 했는지 파 봐
kkrow> IOC 목록 보여 줘
kkrow> 보고서 pdf로 만들어 줘
```

분석은 승인 후 별도 작업으로 시작하고 즉시 run 이름을 반환한다. 같은 case의 진행 중이거나 완료된 작업은 재사용한다. CLI를 닫아도 worker는 계속하며, 다시 접속해 `분석 목록`이나 `분석 끝났어?`로 상태를 확인한다. 결과 조회는 `show --json`만 사용한다.

`/case`, `/use`, `/pod`는 대화의 선택을 바꾼다. 새 세션에서는 다시 선택한다. `/clear`로 초기화하고 `/quit`으로 종료한다.

온라인 CLI에서 자연어 질문은 맥락 메모를 읽는 라우터를 먼저 거친다. 라우터는 `query`에서 조회 계획을 함께 고르고, 다른 경로에서는 작업을 고른다. `/use`, `/pod` 같은 CLI 명령은 앱이 처리한다. 모델에 보내는 고정 프롬프트는 `agent/manual.py`의 화면 설명과 `agent/router.py`의 규칙, 예시로 구성한다. 조회 가능한 화면은 `agent/cells/query.py`의 스키마로 제한하고, `mcp_server/rrudrok_cli.py`에서 앱의 조건을 실제 플래그로 변환한다. 설치 바이너리의 기능 목록은 실행 시 검증에 사용한다. 전체 분석기 명령은 [CLI 명세](../../docs/cli_design_and_reference.md)에 있다.

질문의 뜻은 모델이 정한다. 라우터가 한 번의 호출로 칸과 조회 계획(대상 프로세스 `target`, 화면, kind, query, option, 질문 형태 `ask`, 비교할 run `compare`)을 고르고, 코드는 그 계획을 **검사만** 한다. 화면에 없는 조건, 질문과 메모에 없는 검색어, 직전 질문에서 새어 들어온 조건만 빼고, 질문이 직접 말한 화면은 모델의 화면 옆에 더한다.

대상 프로세스(`target`, 12-08)는 모델이 먼저 정한다: 질문에 나온 PID, 이름(`question`), 메모의 `[현재 조사 대상]`(`current`), 직전 화면 번호(`refs`), 특정 프로세스 없음(`none`). 코드는 질문 문구에서 PID나 이름을 다시 읽지 않고, 그 run의 프로세스 행으로 확인한다(`agent/subject.py`). 없거나 여러 노드에 있으면 실제 후보를 보여 주며 되묻고, 하나면 PID, 노드(행위 화면은 프로세스 키)로 모든 화면의 범위를 좁힌다. 한 프로세스가 확인된 턴은 그 프로세스를 `[현재 조사 대상]`으로 남기므로 다음 질문의 "이거", "얘"가 같은 프로세스를 가리킨다. 단어 목록으로 모델의 조건을 지우거나 특정 문장 하나에만 맞춘 규칙으로 계획을 바꾸지 않는다(12-03). `있어?`, `몇 개야?` 질문에는 전체 건수로 첫 줄 답을 먼저 쓴다. 다른 시점과 비교하면(`S0 때보다 늘었어?`) 같은 화면을 두 run에서 읽어 건수를 나란히 보여 준다.

화면마다 허용된 `option`을 최대 세 개 전달한다. 예를 들어 소켓 필터는 `sockets --filters`, 같은 토큰이 여러 파드에 보였는지는 `secrets --cross-pod --sightings`로 조회한다. Kubernetes 네임스페이스 목록은 `pods --group-by-namespace`로 읽는다. `indicators --with-reputation`은 저장된 평판이 있는 지표만 조회한다. 데이터 버퍼, 카빙 조각, 런타임 객체 화면은 유형과 출처 등 구조화된 메타데이터만 반환한다.

1. 맥락 메모(`agent/memo.py`, 코드): 현재 선택, 현재 조사 대상, 직전 질문과 처리, 되물은 말, 직전 화면 항목 최대 10개(`#1`~`#10`, 화면 번호와 같음), 등록 덤프, 최근 run, 이전 질문 4개를 1.5KB 이하로 적는다. 도구 결과 원문과 모델이 쓴 문장은 넣지 않는다.
   메모 앞에는 `[앞 대화]`가 붙는다(12-08): 최근 4턴의 질문, 분석가에게 보인 답 전체, 그 답을 낸 조회(화면, 조건, 건수, 끝까지 읽었는지). 메모는 코드가 푸는 것(`#번호`, 현재 조사 대상, 선택)을, 앞 대화는 모델이 실제로 한 말을 맡는다("이미 완료됐다고?", "그중에 …"). 결과 화면의 행은 넣지 않는다. 글로 쓴 답 없이 화면만 보인 턴은 그렇다고만 적는다. 라우터와 답 쓰는 모델(라우터 대화를 이어 씀)이 함께 본다. 앞 답이나 조회에 나온 검색어는 다음 질문의 조회 계획에서 근거가 있는 값으로 남는다.
2. 라우터(`agent/router.py`, 모델 1회)는 해석 한 줄(`understood`), 범위(`scope`), 네 경로 중 하나, 직전 항목(`refs`), 사용자가 쓴 이름(`mentions`)을 고른다. `query`는 화면 1~3개와 처리 의도(`show`, `explain`, `investigate`)를 `plan`으로 반환한다. 서버 상태나 보고서 생성 등의 작업은 `action`으로 고른다.
3. 검사, 매칭(`agent/resolve.py`, 코드): 범위 밖, 일반 개념 질문은 도구 없이 고정 안내로 끝낸다. `#번호`는 메모의 실제 항목으로 바꾸고, 덤프, run, Pod 이름은 서버의 실제 목록과 대조한다(정확히 → 대소문자, 구분자 무시 → 4자 이상 유일한 앞부분, 부분 일치). 맞는 이름이 없거나 여러 개면 실제 목록을 보여 주며 되묻는다. 정확히 같지 않은 이름으로 고른 경우 답 첫 줄에 어떤 이름을 골랐는지 적는다. 파드는 UID로 고른다(`list_pods`). 종료된 파드와 그 자리를 이은 파드가 같은 namespace/name을 쓰기 때문이다. 같은 이름이 여럿이면 kkrow와 같은 기준(Pod 덤프 있음 → 살아 있는 프로세스 있음)으로 하나를 고르고 그렇게 했다고 적는다.
4. 서버 관리, 분석 실행, 보고서는 선택한 작업에 맞는 도구를 실행한다. 분석을 시작할 때는 입력을 검사하고 승인을 받는다.
5. 조회 계획(`agent/cells/query.py`)에서 화면과 필터를 실제 대상, 질문의 조건에 맞게 검사한다. 계획 선택을 미룬 경우 확인된 범위와 상세 화면 설명으로 한 번 더 계획을 요청한다. 조회 대상이나 조건이 모호하면 실제 후보를 보여 주며 되묻는다. 전송 증거는 동일 목적지의 TCP 연결, 복원 HTTP 요청, 전송 행위를 구분해 조회한다.
6. 실행과 요약표(`mcp_server/service.py`, `mcp_server/digest.py`, 코드): kkrow JSON에는 전체 개수가 없다. 그래서 서비스가 kkrow에서 모든 행을 받고(`--all`), 코드가 전체를 센 요약표(개수, 상태, 종류별 개수, 파드별 개수, 같은 이름 파드, 조건 없이 본 개수)를 만든 다음, 중요한 순으로 정렬한 행에서 보여 줄 페이지만 잘라 12KB 안에 담는다. 검색(`find_rows`)은 쪽수, 전체 시간 한도 없이 끝까지 읽는다(kkrow 호출마다 자체 시간 제한만 있음). 답 쓰는 모델이 행을 직접 읽을 때는 `budget`(바이트)으로 한 번에 더 많은 행(get_result는 최대 1000행)을 받는다. 요약표는 잘리지 않는다. 파드 상세처럼 목록 여러 개가 든 결과는 바이트 앞부분이 아니라 긴 목록부터 줄인다.
7. 화면(`agent/screens.py`)은 `show` 계획의 요약표와 실제 행을 표시한다. 코드 화면은 함수 하나의 의사코드(최대 120줄)와 호출, 문자열을 표시한다. 같은 함수가 여러 프로세스에 있으면 후보를 번호로 보여 준다. 번호는 메모의 `#번호`와 같다. 의사코드 후보를 되물은 직후에는 유일한 PID로도 고를 수 있다.
8. 근거 설명(`agent/query_answer.py`)은 실제 조회한 같은 범위의 근거로 결론을 요청한다. 앱은 인용한 근거 ID, 필드 값, 조회 상태, 건수를 확인하고, 확인된 결론 뒤에 원래 근거를 표시한다. 실패한 조회와 확인된 0건을 구분한다. 직전 의사코드 해설에는 근거가 확인된 복원 줄을 넘긴다.
9. 답(`agent/answer.py`): 모델은 분석가가 볼 화면과 함께, 화면에 보이는 앞의 행 뒤의 행을 맥락이 허락하는 만큼 미리 받아 읽는다(12-08). 질문에 "전부, 모두"가 있어야 10행씩 더 주던 방식은 없앴다. 다 읽지 못한 화면과 kkrow 조회가 끝까지 가지 못한 화면은 모델에게 알리고, 답 아래에도 `※ 지표: 전체 N건 중 M건까지 읽었습니다`처럼 적는다. 결과에 없는 값이 든 답은 그 값을 붙여 다시 쓰게 하고(2번), 그래도 남으면 문장을 지우지 않고 `※ 결과에서 확인되지 않은 값: …`으로 밝혀 보여 준다. 답의 경로, URL은 가리지 않는다(이 서버의 폴더와 비밀값만 가림). 지표 목록도 코드가 쓴 첫 줄("지표 N건, 첫 항목은 …") 대신 모델이 답한다.
10. 조사는 기존 근거의 식별자로 한 차례 추가 조회할 수 있다. CodeAct는 `investigate`에서 확보한 근거를 모델이 읽은 뒤 별도로 요청할 때, 기존 읽기 전용 샌드박스에서 실행한다. 조회의 실행 예산과 최종 근거 검증을 적용한다.

CLI는 질문을 처리하는 동안 지금 하는 일과 경과 시간을 출력한다(`· 12초 분석기 명령 고르는 중 (모델)`). 한 단계가 20초를 넘기면 20초마다 다시 알린다.

글자나 숫자가 없는 입력(기호만 있는 입력)은 라우터를 부르지 않고 바로 되묻는다.

CLI를 켜면 뒤에서 모델을 올리고(실제 요청과 같은 `num_ctx`), 고정 앞부분(설명서, 규칙, 예시)을 한 번 읽혀 둔다. 첫 질문이 이 앞부분을 처음부터 읽지 않게 하기 위해서다.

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
| IOC | 관측한 IP, 도메인, URL, 해시와 DB에 저장된 평판을 `show indicators --json`으로 조회 |
| 보고서 | 저장된 근거로 PDF와 HTML 생성. 핵심 발견 한 줄, 연결 흐름(파드 → 프로세스 → 클러스터 밖 주소), 외부 주소 표, 세션의 질문과 답, 0건이었던 조회와 주의점, 근거 원문, 해시, 감사 기록 순서. 보고서를 만들 때 모델은 부르지 않는다(`mcp_server/report_facts.py`의 고정 코드) |

`--mcp`는 실제 Python MCP SDK의 stdio 서버에 연결한다. 기본 모드는 동일한 서비스 구현을 프로세스 안에서 호출한다. 두 모드의 승인과 조회 정책은 같다. MCP 서버는 외부 HTTP 포트를 열지 않는다.

`gpt-oss` 모델은 `/api/generate`의 `raw=true`로 Harmony 프롬프트를 앱이 직접 쓴다. `[model] reasoning`(기본 `medium`, `off`, `low`, `high`)이 켜져 있으면 앱의 지시는 developer 메시지에, 추론 수준은 system 메시지에 넣고, 모델이 analysis 채널에서 먼저 생각한 뒤(첫 호출, 채널 표시에서 멈춤) final 채널에 스키마에 맞는 JSON을 쓴다(두 번째 호출). `off`는 생각 없이 final 채널부터 쓰는 이전 방식이다. 생각, 앞 질답(최근 4턴), 결과 행이 들어갈 자리가 필요해 `num_ctx` 기본값은 65536이다. JSON 스키마는 답에만 전달하며, 모델이 출력한 코드는 기존 CodeAct 검증과 Docker 경로를 거친다. 이 경로는 Ollama가 텍스트를 내장 `python` 호출로 해석하다 HTTP 500을 반환한 문제를 피하기 위한 것이다. 다른 모델(Qwen 등)은 `/api/chat`을 사용하고, reasoning이 켜져 있으면 `think=true`로 보낸다. 오류 메시지는 시간 초과, 토큰 잘림, 도구 호출 해석 오류를 구분한다.

2026-11-25 수정은 로컬 회귀 테스트 후 EC2에도 배포했다. 실제 `gpt-oss:20b` 재실험에서 모델 요청 4회가 HTTP 200이었고, Docker 실행과 `sessions` 조회는 성공했다. 후속 생성은 1,024토큰에 걸려 최종 조사를 완료하지 못했다. 토큰, 시간, Docker 제한은 유지하며, EC2는 다시 중지했다.

일반 CLI는 서버 자원, 목록과 고정 조회를 한국어 문장 및 확인된 필드값으로 표시한다. `--json`은 원래 구조화된 필드를 유지한다. MCP의 정상 INFO 요청 로그는 숨기고 경고, 오류는 남긴다.

CodeAct의 최종 `facts`는 이번 조사에서 실제 조회한 근거 ID와 JSON pointer만 지정한다. 앱은 해당 필드의 존재를 검증하고 원본 값을 직접 읽어 표시한다. 모델이 별도로 만든 판정이나 값은 받아들이지 않는다. 빈 조회와 조회 실패, 잘린 결과를 구분하며, 신뢰도, 미관측, 부분 복원 정보는 함께 표시한다. 실패 시 어느 출처, 필드 검사에서 탈락했는지 이유를 남긴다. 기존 원문 발췌 및 보고서 요약 검증은 유지한다.

## 승인과 데이터

분석 시작과 정리는 앱이 구체적 대상을 보여 주고 y/N을 받는다. 승인 대기 중 입력한 자연어와 모델의 “승인됨” 문장은 승인으로 해석하지 않는다. 승인 토큰은 한 번만 사용하며 입력과 정리 대상이 바뀌면 다시 확인한다.

덤프와 분석 결과는 정리 대상이 아니다. 정리는 앱 로그 또는 보고서를 `state/trash/<recovery_id>/`로 옮긴다. 복구가 필요하면 이 디렉터리에서 원래 위치로 돌려놓는다.

IOC 질문은 선택한 분석 DB를 읽는다. 지표에 저장된 평판이 있으면 함께 보여 준다. `audit.db`에는 호출 인자, 결과 해시, 가려진 생성 코드를 저장하고, 근거 테이블에는 제한된 조회 결과를 저장한다. API 키는 기록하지 않는다.

기본 CodeAct 제한은 실행 60초, 도구 호출 30회, 질문당 코드 생성 8회, 출력 4KB다. 네트워크, 호스트 마운트, Docker 소켓은 전달하지 않는다. 메모리에서 추출한 페이로드를 실행하거나 역직렬화하지 않는다.

## 검증

분석기 바이너리만으로 Schema v13과 MCP에서 사용하는 화면, 필터 계약을 확인할 수 있다. `mcp/kk-agent`에서 `KKROW_BIN`을 지정하고 실행한다. 결과 DB와 Ollama는 필요 없다.

```bash
KKROW_BIN=/path/to/kkrow python -m unittest tests.test_v13.LiveCapabilityTests
```

```bash
python -m unittest discover -s tests -v
python scripts/evaluate_router.py --config config.toml --offline
python scripts/evaluate_router.py --config config.toml --output evaluations/router-ollama.json
```

RS01, RS07, RS09의 83개 질문에서 정해진 모델 선택을 읽고 화면 보정과 CLI 인자를 오프라인으로 검사할 수 있다. 모델 호출과 실제 덤프 판독은 이 검사 범위 밖이다.

```bash
python scripts/scenario_check.py --offline-plan --set all --out scenario-plan.json
```

실제 run에서 질문 전체를 돌려 화면의 숫자를 kkrow 원본 결과와 맞춰 보려면(서버에서, 읽기만 함):

```bash
python scripts/scenario_check.py --config config.toml --run RUN_ID --out scenario.json
```

질문 16개(목록, 요약, 파드, 같은 이름 파드, memfd, 변조, 세션, 비밀정보, 타임라인, 파드로 좁힌 화면, 감사, 범위 밖, CodeAct)의 경로, 단계별 시간, 확인 항목 통과 여부를 남긴다. 라우터 평가는 질문이 어디로 가는지만 보고, 이 점검은 분석가가 읽는 답이 맞는지를 본다.

라우터 평가 질문(`tests/router_questions.json`)은 그룹별로 채점한다. S/A/Q/I/R은 경로가 분명한 질문, F는 직전 화면을 이어받는 질문, N은 사용자가 쓴 이름을 그대로 받아야 하는 질문, V는 화면 하나로 답할 수 없는 질문, X/G는 범위 밖, 일반 지식 질문이다. 결과의 `metrics.by_group`으로 라우터 버전끼리 비교하고, `mean_prompt_tokens`, `mean_total_ms`로 입력 크기와 시간을 비교한다.

실제 로컬 결과를 검사하는 절차와 확인된 환경은 `VALIDATION.md`에 기록한다. 최종 11월 19일 레플리카 W1 원본은 이 폴더에 없으므로, 이전 T2 DB로 확인한 CLI 연결을 최종 실험 재검증으로 해석하지 않는다.

## 파일

`agent/`는 라우터와 다섯 경로, `mcp_server/`는 신뢰 경계와 도구, `sandbox/`는 Docker 실행기다. 보고서 템플릿은 `mcp_server/templates/report.html.j2`, 모델과 외부 조회 설정은 `config.toml`에 있다. 앱은 KKrow Rust 분석기 소스를 고치지 않고 CLI로만 호출한다.

## EC2 배포 도구

`deploy/setup_ec2.sh`와 `deploy/preflight.py`는 Ubuntu에서 환경을 확인한다. 설치 스크립트는 기본 읽기 전용이며 `--apply`일 때만 적용한다. Docker는 새 브리지나 iptables 규칙을 만들지 않고, Ollama는 loopback과 CPU 실행으로 제한한다. 기존 K3s의 bundled containerd, 사용자 그룹, 보안 그룹을 변경하지 않는다.

모델 예산은 기본 `--model gpt-oss:20b --ollama-memory 16G --ollama-cpus 4`(r7i.xlarge)이며, 시험용으로 `--model qwen3:1.7b --ollama-memory 4G --ollama-cpus 2`처럼 바꿀 수 있다. 이는 Ollama의 예산이며 CodeAct 컨테이너는 계속 1CPU, 512MB다. CPU 서버에서 긴 코드 생성이 필요하면 서버 설정의 `[model] timeout_s = 180`으로 응답 대기를 조정한다. 기본값은 90초이며 정수 1~300초만 허용한다. 컨테이너 실행 시간 제한은 60초다.

`deploy/install_collectors.sh`는 고정 해시의 실제 PodDump, KernelDump를 설치한다. `deploy/build_rrudrok.sh`(파일 이름은 예전 이름 그대로)는 별도로 검증한 f5a46fe 소스와 Rust 1.97.1로 분석기 Linux 실행 파일을 빌드한다. 현재 커널의 디버그 패키지가 일반 저장소에 없었던 2026-11-24 배포에는 `deploy/complete_symbols.sh`를 사용했다. 이 파일은 특정 커널과 Canonical 빌드에 고정되어 있으며 패키지 해시와 실행 커널의 Build ID를 모두 검사한다.

`deploy/capture-smoke.sh`는 기존 Pod를 지정하거나 명시적으로 검증용 Pod를 만든 뒤 새 증거 디렉터리에 실제 덤프를 수집한다. 원자적 스냅샷과 전체 물리 메모리 수집 여부를 별도로 기록한다. `deploy/ssm_transfer.py`는 CloudShell의 기존 AWS 권한으로 소스를 분할 전송하고 원격 해시를 확인한다.

분석 완료 후 실제 로컬 모델, MCP, Docker 중계, 보고서를 검사한다.

```bash
sudo .venv/bin/python deploy/verify_live.py \
  --config config.server.toml --run RUN_ID \
  --codeact-iterations 8 --output /data/rr-agent/state/live-verification.json
```

이 검사는 새 분석이나 외부 IOC 조회를 시작하지 않는다. 모델의 실패, 미검증 결과도 JSON에 보존한다. 측정한 배포 상태와 한계는 `VALIDATION.md`와 프로젝트의 `context/ec2-deployment-context.json`에 기록한다.
