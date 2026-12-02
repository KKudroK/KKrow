# ServiceAccount 토큰과 API 요청 메모리 분석

`show secrets --detail`은 수집한 PodDump와 KernelDump에서 ServiceAccount 토큰의 발견 위치, 토큰이 포함된 요청 객체와 바이트, 원래 요청을 가리키는 응답 객체를 조회한다. API 서버 감사 로그나 실시간 TokenReview는 입력으로 사용하지 않는다.

```sh
rrudrok use outputs/api-usage-lab/analysis-shared-final
rrudrok show secrets --pod rrudrok-api/retained --kind k8s_sa_jwt --detail
rrudrok show secrets --service-account rrudrok-api/reader --detail
rrudrok show secrets --token <api:token:ID> --detail
rrudrok show secrets --token <api:token:ID> --detail --json
rrudrok show pod rrudrok-api/retained --section secrets
```

기존 `show secrets` 명령에 `--service-account namespace/name`과 `--token ID` 필터를 추가했다. Pod·노드·PID·target 필터와 함께 사용할 수 있으며, 완전한 SA 토큰은 동일한 발견 위치에서 조건을 만족해야 선택된다. `--pod namespace/pod`와 namespace 선택도 지원한다. `--limit`과 `--offset`은 자격 증명 목록에 적용하고, 선택된 토큰의 요청 상세는 누락하지 않는다.

`--detail` 없이 실행하면 기존 자격 증명 출력을 유지한다. `--detail`을 붙이면 각 SA 토큰 아래에 API 요청·응답을 추가한다. `--json --detail`은 기존 배열과 필드를 유지하며 SA 항목에 `api_usage`를 추가한다. 일반 비밀번호·API 키와 미확정 JWT 후보에는 API 결과를 붙이지 않는다. 요청이 없는 토큰과 API 자료가 없는 이전 분석 결과는 구분해서 표시한다. 독립된 `show api-usage` 명령은 제거했으며 `show secrets`와 `show pod --section secrets`(또는 `--section api` 별칭)로 조회한다.

`--json`은 구조화된 값과 메모리 근거를 제공한다. API 요청 영역의 토큰 원문은 마스킹하며 기존 secrets 영역의 원문 표시 정책은 유지한다. 사람용 출력에는 `Limits` 블록을 넣지 않고, 요청·응답 복원 상태와 서버 식별 결과를 해당 필드로 표시한다. 수집 파일 자체와 기존 secrets/session 조회에는 원래 민감 정보가 포함될 수 있다.

## 기존 자격 증명 분석과의 관계

`show secrets`의 자격 증명 발견 기능을 유지하고 SA 토큰 처리부를 공통화했다. `credentials`가 전체 토큰 식별, claim, 발견 위치, 수집 시각의 유효 시간 상태, 명시된 bound Pod UID와의 불일치를 계산한다. API 요청 분석은 Authorization에서 발견한 토큰도 이 공통 처리부에 등록하고, 같은 토큰 ID에 요청과 응답 관계를 추가한다. 자격 증명 상세 조회(`--detail`)와 불일치 분석 체인이 동일한 `api:token:<전체 SHA-256>` ID를 사용한다.

기존 환경변수, 파일 캐시, VFS 잔존물, 런타임 객체, 세션·TTY·carved 자료의 자격 증명 탐색은 유지한다. 경계를 확인한 SA 토큰은 공통 토큰으로 저장하고, 완전한 토큰과 정확히 일치하는 잔존 바이트는 발견 위치를 보강한다. 잘리거나 인접 바이트가 붙어 일치하지 않는 JWT는 `k8s_sa_jwt_candidate`로 구분한다. 후보에는 확정된 토큰 소유 불일치나 확산 판정을 부여하지 않는다. 다른 종류의 비밀번호·API 키 등은 기존 조회에서 계속 제공한다.

다중 노드에서도 전체 토큰 바이트가 일치하는 후보만 공통 토큰에 연결한다. 같은 SA 이름이나 JWT payload만으로 합치지 않는다. Pod 이름으로 bound UID를 추정하지 않는다. 후보만 발견한 노드의 수집 범위와 프로세스 참조도 유지한다.

## 연결 원리

- 전체 토큰 바이트의 SHA-256으로 식별한다. ServiceAccount 이름이나 JWT claim만 같다는 이유로 토큰을 합치지 않는다. claim은 서명 검증을 거친 신원과 구분해 표시한다.
- Go의 전체 문자열, 완전한 Authorization 헤더, 환경변수 값, 전체 복원한 토큰 파일처럼 바이트 경계를 확인할 수 있는 자료를 토큰 식별에 사용한다. 임의 메모리 JWT 정규식 후보는 이미 식별된 토큰과 전체 바이트가 일치할 때 발견 위치를 보강한다. 인접 문자가 붙거나 서명이 잘린 후보는 새 토큰으로 승격하지 않는다.
- Go 타입 정보로 URL, Header map, Request와 Response를 읽는다. 클라이언트 응답의 `Response.Request`가 가리키는 요청 주소로만 응답을 연결한다. 여러 응답이 한 요청을 가리키면 임의로 하나를 선택하지 않는다. `Request.Response`는 redirect 정보이므로 결과 응답으로 사용하지 않는다.
- HTTP/1 원본 버퍼와 HTTP/2 HEADERS/CONTINUATION을 제한된 범위에서 복원한다. HPACK 상태는 연결 후보마다 독립적이며 필요한 동적 테이블이 없으면 값을 추측하지 않는다. 일반 바이트 버퍼의 응답은 인접성만으로 요청과 연결하지 않는다.
- TLS 통신에서도 프로세스 메모리에 남은 평문 타입 객체를 읽을 수 있다. 커널 큐의 TLS 암호문을 HTTP 요청으로 해석하지 않는다. 이번 API 기능은 소켓을 임의 연결하지 않는다.
- API 경로에서 group/version, namespace, resource, name, subresource와 작업을 해석한다. API 형태 URL은 서버 식별 `candidate`이며 같은 경로를 쓰는 일반 서버도 있을 수 있다.
- bound Pod UID와 실제 발견 Pod UID가 다르면 해당 관찰에 불일치를 표시한다. 동일 토큰이 여러 Pod에 있으면 공유 관찰을 표시한다. 토큰 탈취 경로나 주체를 자동 확정하지 않는다.

## 상태와 저장

요청 객체만 있으면 `request`, 명시적인 응답 참조가 있으면 `request+response`다. 객체 관찰 건수는 호출 횟수가 아니다. 같은 호출에서 요청 clone과 원래 객체가 각각 발견될 수 있다. HTTP 상태는 응답 헤더에서 복원하며 응답 본문 전체 수신이나 exec 명령 완료를 뜻하지 않는다. 응답 본문은 이번 Go 객체 분석에서 자동 복원하지 않는다.

토큰의 `exp`/`nbf`를 수집 시각과 비교한 상태는 발견 위치에 저장한다. 과거 요청 시점의 인증 성공 여부나 현재 철회 상태를 재검증하지 않는다. 미지원 Go 버전은 기존 버전 제한을 따르며 원본 버퍼 분석은 별도로 작동한다. 누락된 페이지, 미완성 map, 예산 제한은 JSON의 reasons/evidence에 남는다.

새 저장 결과는 schema 7이다. 기존 schema 2/4/5/6 결과에서 이 기능은 읽기 전용 `unavailable`을 반환한다. 요청·발견 위치는 capture/node/boot/process 범위를 보존하며, 다중 노드 병합에서 입력·프로세스 참조를 노드별로 조정한다. 토큰의 같은 내용은 노드 간 발견 위치를 집계할 수 있지만 서로 다른 수집의 요청·응답은 연결하지 않는다.

## 실제 실험

로컬 QEMU x86-64 별도 overlay에서 Linux 6.8.0-142-generic, K3s v1.36.5+k3s1과 Go 1.26.0 fixture를 실행했다. `rrudrok-api` namespace의 4개 Pod(retained, copied, token-only, natural)와 reader SA를 사용했다. 지정 수집기의 현재 소스를 정적 빌드했으며 PodDump 0.5.0의 source 19개와 KernelDump 1.4.0의 source 20개가 내장 provenance와 일치한다.

- 실제 HTTPS HTTP/1.1·HTTP/2 Pod 조회 200, Secret 조회 403, 다른 audience와 만료 토큰 401.
- 같은 SA의 두 토큰, 다른 Pod에 복사한 동일 토큰, 토큰만 보유한 프로세스.
- 전송하지 않고 만든 요청 객체, 같은 API 경로를 제공하는 HTTPS decoy 200.
- 응답 후 객체를 명시적으로 보존하지 않고 GC를 실행한 자연 상태 대조군.

요청·응답을 보존한 fixture와 자연 상태를 구분했다. 자연 상태에서는 타입 요청 객체가 복원되지 않았지만 토큰 바이트가 남았다. 보존 조건의 결과를 일반적인 회수율로 해석하지 않는다. 독립 oracle·시나리오 코드·Kubernetes 객체·상태 코드는 분석기 입력에 포함하지 않았다. 실험은 snapshot 자료를 해석하며 전체 호출 이력을 재현하지 않는다.

입력은 `outputs/api-usage-lab/case.json`, 최종 결과는 `outputs/api-usage-lab/analysis-shared-final/`, 공통화 검증 보고서는 `outputs/api-usage-lab/shared-credentials/comparison.json`, `query-verification.json`, `test-summary.json`이다. 수집 환경 및 출처 검증은 기존 `outputs/api-usage-lab/lab-verification.json`을 기준으로 한다. 테스트 환경 재현 코드와 설명은 gitignore 된 `tests/api-usage/`에 보존한다.

최종 검증은 토큰 5개, 요청 객체·버퍼 관찰 17건(타입 16, 원본 버퍼 1), 명시적 응답 참조 8건이다. 공통화 후 자격 증명 조회와 API 조회의 토큰 ID 및 불일치 판정 일치를 검증했다. 전체 테스트 209개와 Clippy, Rust 1.85, 포맷 검사를 통과했다. 전체 분석 상태 partial에는 pause 프로세스 4개의 native heap 인식 경고와 Go 프로세스 4개의 객체 순회 예산 경고가 포함된다. HTTP 응답 본문은 전체 복원하지 않았으며 서버 신원은 candidate로 유지한다. 실험 namespace를 삭제하고 전용 VM을 종료했으며 덤프는 보존했다.

[Figma 설명 슬라이드](https://www.figma.com/slides/08LcX8BsZybZ483YiBx6cr)는 기존 20장 뒤의 21~27장이다. 설명 도형과 텍스트는 개별 편집할 수 있고 터미널 화면은 최종 검증 출력의 발췌를 재구성한 이미지다.

공통화 전 동일 덤프의 기존 자격 증명 조회에는 SA JWT 후보 9개와 불일치 4개가 집계되었다. 공통화 후 완전한 SA 토큰 5개와 미확정 후보 4개를 구분하며, 소유 UID 불일치는 두 조회 모두 동일한 토큰 2개다. 일반 자격 증명 4개와 API 요청 17건·응답 연결 8건은 유지한다. 이 차이는 후보를 완전한 토큰으로 집계하거나 서명을 제외한 부분 문자열로 발견 위치를 연결하던 동작을 바로잡은 결과다.

필터 기반 통합 검증은 `outputs/api-usage-lab/secrets-cli/`에 저장했다. 분석 저장 구조는 바꾸지 않아 기존 `analysis-shared-final` 덤프 분석 결과를 그대로 조회한다.

독립 명령 제거 후 검증은 `outputs/api-usage-lab/remove-api-command/`와 `outputs/api-usage-lab/query-verification-secrets.json`에 저장했다. 기존 덤프의 토큰·요청·응답 결과가 제거 전과 동일하며 Pod API 섹션과 `inspect`도 유지한다.

`--target-id`는 저장된 PodDump 대상 ID를 정확히 해석하고 해당 노드·수집·부팅 범위의 토큰 발견 위치와 요청만 선택한다. 같은 시작 시각만 가진 다른 PID나 다른 노드의 대상을 합치지 않는다. 여러 노드에서 ID가 중복되면 `--node` 또는 노드 접두사를 포함한 ID가 필요하다. 대상 ID와 세대 정보를 보존하지 않은 일반 자격 증명 위치는 `--target-id` 결과에서 제외하며, 필터를 생략하면 기존대로 조회된다.
