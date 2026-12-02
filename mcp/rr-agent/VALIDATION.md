# 검증 기록

## 2026-11-25 — 한국어 출력·CodeAct 근거 선택 수정

- 일반 출력에서 서버 상태·목록과 고정 조회를 신뢰된 필드값으로 표시한다. `--json` 원본 필드는 유지하며 MCP 정상 INFO 로그는 줄인다.
- CodeAct는 이번 조사에서 성공한 실제 도구 응답의 근거 ID와 JSON pointer를 선택한다. 앱이 원본 값을 렌더링한다. 없는 필드, 위조 ID, 다른 run, 잘린 결과의 전역 부재 주장, 임의 판정은 허용하지 않는다.
- 최종 검증 실패 사유와 실제 코드 실행 상태를 감사 기록에 남긴다. 기존 보고서 발췌 검증과 Docker 격리는 유지한다.
- Windows 제한 밖에서 전체 125개 테스트 통과(36.313초). 실제 모델 결과와 혼동하지 않는다.
- 커밋 `47722f3`을 푸시한 뒤 EC2에 배포했다. 소스 10개 해시가 로컬과 일치했다. 실제 `gpt-oss:20b` CPU·정상 CLI·MCP·Docker로 아래 3개 질문을 확인했다. 모두 종료 0이며 stderr는 비어 있었다.

| 실제 질문 | 결과 | 소요 시간 |
| --- | --- | --- |
| 서버의 남은 디스크 공간 | 한국어 표시, 남은 공간 37.02 GiB / 전체 57.08 GiB | 174.918초 |
| 선택한 결과의 전체 요약 | 근거 ID와 원본 필드값 표시 | 9.426초 |
| 세션·변조 결과 각 1건 조회 | 두 조회와 Docker 실행 후 검증된 원본 값 표시 | 127.114초 |

- 디스크 조회는 재시작 후 첫 질문으로 모델 로딩을 포함한다. 174.918초 전부를 로딩 시간으로 해석하지 않는다.
- CodeAct 감사 기록에서 `get_result(view=sessions, limit=1)`, `get_result(view=drift, limit=1)`, 코드 실행 1회가 모두 `ok`였다. 출력한 `comm` 값은 각각 `k3s-server`, `networkd-dispat`이며 원본과 대조했다. 두 기록 사이의 실행·인과관계를 입증한 결과는 아니다.
- EC2 자동 테스트는 111개 실행, 실패 0개·건너뜀 1개(43.243초)였다. Windows의 125개 테스트 결과와 실행 환경을 구분한다.
- 사용한 데이터는 기존 `lab-move-20261124-20261124T035544Z-85d3cb` DB다. 새 덤프 수집이나 `analyze`는 실행하지 않았다. 30초 응답 목표는 달성하지 못했고, 이 3개 질문 통과가 모든 질문의 안정성을 보장하지 않는다.
- 원본 기록: [실제 CLI·감사 결과](validation/ec2-fix-20261125.json), [소스·원본 값·테스트 확인](validation/ec2-fix-20261125-check.json).
- 검증 후 EC2 콘솔에서 **중지됨**을 확인했다. EBS·스냅샷은 보존했다.

## 2026-11-25 — GPT-OSS HTTP 500 대응

실행 중인 `gpt-oss:20b` 요청은 42초·48토큰에서 HTTP 500으로 끝났고, 재시도도 약 10초에서 실패했다. 직전 Ollama 로그에는 `harmony parser: no reverse mapping found for function name`, `harmonyFunctionName=python`이 있었다. 시간 제한 300초나 출력 상한 1,024토큰을 소진한 실패와 구분한다.

- 모델 이름이 `gpt-oss`일 때 raw generation과 final 채널을 사용하도록 수정했다. 입력 제어 토큰은 무력화하고, 예상하지 않은 native tool 응답·불완전 응답은 실행하지 않는다.
- HTTP 오류는 원문 본문을 노출하지 않고 도구 해석·메모리·문맥·시간 문제로 구분한다. 토큰 잘림도 별도로 표시한다.
- 전체 102개 중 100개가 제한된 환경에서 통과했다. 기존 MCP 2개는 초기화 시간 초과였고, 제한 밖에서 MCP 7개를 다시 실행해 모두 통과했다. 모의 API 테스트이며 실제 모델 실행 성공을 뜻하지 않는다.
- 사용자 요청으로 EC2 `i-0409612d3090105b5`를 재시작하고 소스를 직접 전송했다. 이전 파일은 `router.py.before-raw-20261125T111059Z`로 보존했다. 실제 사용 모듈 경로와 SHA-256 `12891ff0f44b07ed09b39c493c1d899aae17bcd9e529ae467ce4dacff71ce770`이 로컬과 일치했다.
- 동일 질문 `세션과 변조 흔적의 관계를 교차 조사해`를 정상 CLI·MCP로 실행했다. 모델 요청 4회가 모두 HTTP 200이었다. 실제 `get_result(view=sessions, limit=5)`와 CodeAct 1회가 감사 기록에서 `ok`였다.
- 최종 결과는 `error`: 후속 생성이 정확히 1,024토큰에 도달했다. 최초 500과 다른 실패이며 시간 제한은 소진하지 않았다. 전체 약 521초(재부팅 후 모델 로딩 포함). 조사 완료나 정상 대화 속도 달성으로 해석하지 않는다.
- 로그·결과는 EC2 `/data/rr-gptoss-bench/raw-fix-20261125/`, CloudShell `/home/cloudshell-user/rr-gptoss-bench-20261125/raw-fix-result.json`에 보존했다. SSM 실험 ID는 `e1279224-9bf4-4909-94a5-bd3b0edf17a1`이다.
- 실험 후 EC2 콘솔에서 **중지됨**을 다시 확인했다. EBS·스냅샷은 보존했다.

## 2026-11-24

2026-11-24, Windows에서 검증했다. 실제 결과와 모의 검증의 범위를 구분한다.

| 항목 | 결과와 범위 |
| --- | --- |
| 자동 테스트 | 최신 소스 93개 전부 통과, 건너뛴 테스트 0개. Windows 호스트에서 5.231초; 제한된 샌드박스에서는 asyncio 내부 소켓 생성이 차단되어 MCP 2개가 시간 초과됨 |
| Python | 3.12.14, 프로젝트 `.venv`에 설치 |
| 실제 프레임워크 | MCP 1.30.0 stdio, LangGraph 1.2.24 라우팅과 interrupt/resume |
| rrudrok | f5a46feb, v1.0.1. Rust 1.97.1로 offline build 성공 |
| 실제 CLI 조회 | 기존 로컬 DB로 24개 기본 화면과 Pod, process, find, share-host 필터 확인 |
| 서비스 통합 | 14개 조회의 실제 JSON, 마스킹, 근거 저장, 오프라인 에이전트 응답, PDF 생성 통과 |
| MCP 통합 | 실제 별도 서버 프로세스 초기화, 도구 14개, 조회, 승인 거부, 토큰 재사용 차단, 감사 저장, 정상 종료 |
| CLI 통합 | `--mcp --offline --run legacy-t2-20261118 --once "전체 요약"` 성공 |
| 보고서 | 한국어와 긴 문자열 PDF 생성, 텍스트 재추출, 렌더링 확인. 실제 14개 조회 보고서 41페이지도 검토 |
| 라우터 평가 | 30문항의 명시적 오프라인 규칙 기준 27/30. Qwen 모델 정확도가 아님 |

자동 테스트는 승인 전 실행 금지, 입력 변경 후 승인 무효화, 동시 승인 재사용 차단, 경로 탈출, 실제 rrudrok의 비밀 필드와 헤더, 셸 없는 인자 전달, 근거 없는 판정 상향 거부, 맥락 예산, Docker 호출 제한과 정리, IOC 전송 대상, 보고서 근거 검사를 포함한다.

실제 분석 자료는 `lab/results/t2-rrudrok-local/`의 이전 T2 결과다. 최종 11월 19일 레플리카 W1은 로컬에 없다. 이 검증으로 최종 W1을 재분석했다고 주장하지 않는다.

다음 항목은 아직 실제 환경에서 확인하지 않았다.

- 30문항 전체의 실모델 라우팅 정확도
- 외부 IOC 서비스의 실제 응답과 요금 제한
- 3,600초 장시간 작업의 타임아웃과 SSH 연결 종료 상황

인터페이스와 제한은 단위 테스트로 검사했다. 외부 IOC 전송은 실행하지 않았다. 실제 EC2 설치·새 덤프·전체 분석과 모델 검증 결과는 아래에 별도로 기록한다. worker의 장기 실패와 시간 제한은 모의 subprocess로 검사했다.

## 재현

```bash
python -m pip install '.[test]'
python -m unittest discover -s tests -v
python scripts/verify_local.py --config config.local.toml --run legacy-t2-20261118
python scripts/evaluate_router.py --config config.toml --offline
```

`config.local.toml`은 이 PC에만 맞춘 설정이고 배포 묶음에는 넣지 않는다. 다른 환경에서는 README에 따라 실제 rrudrok와 결과 경로를 등록한다. `validation/local-integration.json`은 실제 조회의 출력 형식과 해시를 기록하고, `evaluations/router-offline.json`은 오프라인 평가임을 표시한다.

## 설계에서 구체화한 부분

- MCP와 프로세스 내 호출이 같은 도구 구현을 공유한다. MCP의 앱 제어 통로는 모델 도구 목록에서 제외하고 별도 capability로 보호한다.
- 정리는 삭제 대신 로컬 격리 폴더로 이동하여 되돌릴 수 있게 했다.
- 승인 대기는 앱 메모리에 한정한다. 앱을 재시작하면 이전 승인 토큰은 사용할 수 없다. 이미 시작한 분석 작업 정보는 파일로 남는다.
- 근거 ID가 있다는 이유만으로 모델의 주장을 인정하지 않는다. 현재 모델 설명은 출처에서 복사한 발췌문만 허용하고, 검사에 실패하면 구조화된 원래 결과를 표시한다.
- 라우터 맥락은 코드가 만든 1.5KB 이하 메모(`agent/memo.py`)로 제한한다. 도구 행은 식별 필드만 짧게 잘라 넣고, 아티팩트 원문과 모델 문장은 넣지 않는다. 이름은 모델이 쓴 그대로 받아 코드가 실제 목록과 대조한다. 외부 tracing도 비활성화한다.
- 결과 분석의 도구 고르기는 라우터 대화를 이어 붙인 호출 하나다. 모델은 `need`(show/investigate)와 화면 1~3개만 고르고, 실행할 화면·조건·CodeAct 여부는 코드가 검사해 정한다. 11-28 EC2(0170491): 도구 고르기 1회 10.9초(이전 74.2초)로 줄었지만 21회 모두 `분석`을 골라 라벨 일치가 31/44로 떨어졌다. 선택지 이름과 요청 문장의 '분석' 겹침을 없앤 이번 변경은 아직 EC2에서 측정하지 않았다.

구현에서 확인한 공식 인터페이스는 [Ollama 구조화 출력](https://docs.ollama.com/capabilities/structured-outputs), [LangGraph 승인 중단과 재개](https://docs.langchain.com/oss/python/langgraph/interrupts), [Python MCP SDK](https://github.com/modelcontextprotocol/python-sdk)다.

## EC2 실측 — 2026-11-24

기존 `k8s-go-move-node`(t3.large, 2vCPU·8GB)에 기존 SSM 권한으로 접속했다. Ubuntu 24.04.5, 실행 커널 `7.0.0-1018-aws`이며 새 키나 SSH 인바운드 규칙을 만들지 않았다. Docker·Ollama 0.40.17·rr-agent와 f5a46fe의 Linux rrudrok 1.0.1을 설치했다.

| 항목 | 실제 결과 |
| --- | --- |
| 커널 심볼 | Canonical 원본 빌드 33963950의 ddeb SHA-256과 `.changes` 확인, 실행 커널과 ELF Build ID 일치 후 ISF 생성 |
| 새 수집 | 기존 `lab-move`의 web·internal-api·metrics, 3개 Pod·6개 프로세스와 KernelDump |
| 수집 payload | 1,019,722,816 bytes. 수집 정책 기준 완료, 순차 수집·선택 KernelDump 범위 |
| 입력 검사 | 새 case에서 `--check-inputs` 종료 0. 이 단계의 `payload_hash_verified`는 false |
| 실제 분석 | MCP의 구체적 승인 preview 후 `verify_hashes=true`, 59.85초, 종료 0, DB 생성 |
| MCP·조회 | 실제 별도 stdio 서버, 도구 목록·서버 상태·run·summary·pods 조회 통과 |
| Docker | 실제 생성 코드 실행과 두 번의 결과 중계 통과. UID65534·네트워크 없음·읽기 전용·마운트 없음·512MB·1CPU 확인 |
| 보고서 | 실제 HTML·PDF 생성, 파일 구조·SHA-256·근거 수·목록·감사 조회 통과 |

증거는 `/evidence/rr-agent-smoke-20261124t035302z-6196`, 결과는 `/data/rr-agent/runs/lab-move-20261124-20261124T035544Z-85d3cb`에 있다. 전체 물리 메모리 이미지나 daemon core를 수집한 실험은 아니다. 과거 최종 W1의 재현 결과로 해석하지 않는다.

실측 중 발견한 설치·연결 문제를 수정했다. venv는 ensurepip를 확인하고 복구하며, `payload_hash_verified`의 실제 bool은 마스킹하지 않는다. 한국어 라우팅과 route별 스키마를 보강하고, CodeAct가 stdout을 출력하지 않아도 실제 도구 오류를 다음 단계로 전달한다. helper 호출 방법을 명시하고 같은 코드·관측이 두 번 연속 반복되면 `limited`로 중단한다. 인용 실패와 근거 없는 최종 답변은 계속 거부한다.

Qwen3 0.6B는 한국어 서버·고정 조회를 통과했지만 CodeAct에서 잘못된 선택자를 반복해 8회 한도에 도달했다. 1.7B의 서버·고정 조회도 통과했으나, 코드 생성은 90초 응답 제한에 걸렸다. 4GB·2vCPU·180초 조건의 v6에서는 helper import 오류가 반복되어 운영자가 검증 프로세스를 종료했다. 최종 보완 후 정상 CLI v7도 `TimeoutError`·종료 1로 끝났으며 새 CodeAct 실행 감사 기록은 남기지 못했다. CodeAct의 실모델 조사는 이 EC2에서 안정성 검증을 통과하지 못했다. 원본 실패 로그 v1~v7과 변경 전 설정은 서버에 보존했다.

최종 기본값은 `qwen3:0.6b`, Ollama 3GB·2vCPU·모델 응답 대기 90초다. 이 설정으로 설치 점검 `ready=true`와 정상 모델 CLI의 `전체 요약` 응답 `status=ok`·종료 0을 다시 확인했다. 모델 없는 고정 요약도 통과했다. 기존 Pod 3개는 모두 Running·재시작 0이며 Docker와 Ollama는 실행 중이다. 1.7B 가중치와 실험 설정 백업도 보존했다. CodeAct 컨테이너의 60초·1CPU·512MB 제한은 그대로이며, 모델 응답 제한과 컨테이너 제한은 각 단계별 예산이다. 모델의 최종 `ok`도 출처 발췌·인용 검증을 뜻하며 질문 전체에 대한 답변 품질을 보장하지 않는다.

SSM 터미널에서 실제 결과를 여는 명령은 다음과 같다. 모델 없이 고정 요약을 확인하려면 `--offline --once "전체 요약"`을 붙인다.

```bash
sudo rr-agent --run lab-move-20261124-20261124T035544Z-85d3cb
```
