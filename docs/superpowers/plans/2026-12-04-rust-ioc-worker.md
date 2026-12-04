# Rust 분석 엔진의 네트워크 IoC 조회 기능 구현 계획

> 실행 시 `superpowers:executing-plans` 또는 `superpowers:subagent-driven-development`를 사용한다. 아래 체크박스는 구현과 검증을 마친 시점에 표시한다.

**목표** — 이미 생성된 Kubernetes 메모리 분석 결과에 VirusTotal의 IP·도메인 평판을 덧붙이고, 기존 CLI에서 Pod와 프로세스의 관측 근거와 함께 조회한다.

**아키텍처** — CLI는 사용자 키를 OS 자격 증명 저장소에 등록하고 검색할 분석 결과를 선택한다. 저장 계층은 기존 관측에서 미조회 후보를 읽어 Worker에 전달하고, Worker가 반환한 성공 평판을 같은 `analysis.db`에 기록한다. `AnalysisReader`는 저장된 평판과 각 관측의 출처를 읽기 전용으로 함께 제공한다. 이번 범위는 Rust 엔진과 일반 CLI다. [합의한 아키텍처](https://www.figma.com/design/ckj9xUhzCy3qgMLUSg5tiK/kkudrok_gui?node-id=358-9228)

**기술 기준** — 현재 `main`의 `1ad7214`, Rust 1.85, clap, rusqlite, SQLite Schema v13. 아래 경로는 저장소 루트 기준이다.

## 명령과 저장 계약

| 명령 | 동작 |
|---|---|
| `rrudrok ioc --key` | 터미널 숨김 입력으로 현재 OS 사용자의 키를 등록하거나 교체한다. 분석 DB가 없어도 가능하다. |
| `rrudrok ioc search [-o <결과 디렉터리 또는 DB>]` | `show`와 같은 결과 경로 선택 규칙을 사용한다. 선택된 DB 안에서 기존 성공 결과를 건너뛰고, 남은 IP·도메인만 조회한다. |
| `rrudrok show indicators --kind ip` 또는 `--kind domain` | 기존 관측 행과 저장된 평판을 표시한다. `--kind`는 기존과 같이 한 번에 한 종류를 받는다. |

기존 `analyze`와 `show`는 키·네트워크 없이 실행된다. `indicators`의 원본 값과 출처는 보존한다. `ioc_reputation`의 기본 키는 `(indicator_kind, normalized_value)`다. 성공 결과는 DB 단위로 재사용하며 TTL이나 강제 갱신 옵션은 이번 명령 계약에 없다.

## 1. 사용자 입력 — 키 등록과 분석 DB 선택

**위치** — `crates/rrudrok-cli/src/main.rs`, `src/workspace.rs`, 새 `src/ioc.rs`, `src/ioc/key.rs`, CLI의 `Cargo.toml`, `Cargo.lock`.

- [x] `ioc --key`를 값 없는 플래그로 추가하고 터미널에서만 숨김 입력을 받는다. 빈 입력과 취소는 기존 키를 보존한다. 실행 결과와 인자 오류에서 입력한 값이 출력되지 않는지 검사한다.
- [x] `ioc search [-o PATH]`는 기존 `workspace::resolve_output`의 우선순위(명시한 `-o`, `RRUDROK_OUT`, `rrudrok use`의 선택, 현재 디렉터리의 `analysis.db`)로 선택한 v13 DB를 읽기 전용으로 검증한다. 4단계의 Worker 연결 전에는 검증 후 `ioc_search_unavailable`을 반환한다. `ioc --key`는 DB 없이 동작하고, `ioc --key <값>`과 `ioc --key search`는 거부한다.
- [x] `crossterm`과 `keyring`으로 숨김 입력과 저장을 구현한다. 입력을 숨긴 뒤 프롬프트를 표시하고 Enter로 제출된 값만 저장한다. macOS Keychain, Windows Credential Manager, Linux Secret Service는 Cargo의 대상별 기능으로 선택한다. 등록 서비스와 계정은 각각 `rrudrok`와 `virustotal-api-key`다. 저장소에 접근할 수 없는 세션에는 등록 실패를 표시한다.
- [x] 격리된 테스트 저장소로 등록·읽기·교체, 취소 후 기존 값 유지, 비밀값 출력 부재를 검증한다. Rust 1.85로 macOS 테스트를 실행하고 Linux·Windows 대상의 의존성을 포함해 컴파일을 확인한다. 각 OS의 실제 저장소 등록과 조회는 6단계에서 검증한다.

## 2. 분석 결과 입력 — 기존 관측을 조회 후보로 변환

**위치** — `crates/rrudrok-storage/src/ioc/mod.rs` 신설, `src/lib.rs`에 모듈 연결. 기존 관측 생성 코드는 `src/indicators.rs`에 둔다.

- [ ] 후보 입력은 선택한 DB의 기존 `indicators.indicator_kind`와 `indicator_value`에서 읽는다. 현행 `indicators::materialize_v13`가 소켓·conntrack의 IP와 세션의 HTTP Host·TLS SNI·절대 URL을 기록한다. 이미 분석이 끝난 DB로 입력 테스트를 구성하고 덤프 재분석 없이 후보를 추출한다.
- [ ] `normalize_candidate(kind: &str, value: &str) -> Option<IocKey>`를 Worker와 조회기가 공유한다. `IocKey`는 IP 또는 도메인 종류와 정규화 값만 담는다. IP는 표준 표기, 도메인은 소문자·IDNA ASCII·끝점 제거, URL은 HTTP(S) 파서가 반환한 호스트에 같은 규칙을 적용한다.
- [ ] 공인 유니캐스트 IP와 공개 도메인 형식만 허용한다. 사설·루프백·링크 로컬·멀티캐스트·문서용 IP, 단일 레이블, 특수 용도 도메인과 Kubernetes 서비스 이름을 제외한다. IPv4-mapped IPv6도 IPv4와 같은 판정을 거친다. 도메인 판정은 로컬 공개 접미사 데이터와 관측 가능한 내부 이름을 사용한다. 조직의 공개 도메인을 사설 용도로 쓰는 경우까지 문자열만으로 구별할 수 있다는 가정은 두지 않는다. [IANA IPv4 특수 대역](https://www.iana.org/assignments/iana-ipv4-special-registry/) · [IPv6 특수 대역](https://www.iana.org/assignments/iana-ipv6-special-registry/)
- [ ] 테이블 기반 테스트로 Host, SNI, URL에서 관측한 동일 도메인이 하나의 키가 되는지 확인한다. URL의 사용자 정보·포트·경로·쿼리·fragment, SHA-256, 상대 경로는 전송 값에 들어가지 않아야 한다. 검증 명령은 `cargo test -p rrudrok-storage normalize_candidate`다.

## 3. analysis.db — 평판 스키마와 저장·재실행 정책

**위치** — `crates/rrudrok-storage/sql/ioc_reputation.sql`, `src/ioc/store.rs` 신설. `src/reader/mod.rs`의 완료 상태·버전 검사를 재사용한다.

- [ ] `IocStore::open_for_search(path: &Path)`는 기존 파일을 읽기·쓰기 모드로 열고 **같은 연결에서** v13과 `view_state='complete'`를 확인한다. 없는 경로에 빈 SQLite 파일을 만들지 않는다. 쓰기 불가능한 DB는 HTTP 요청 전에 오류를 반환한다.
- [ ] 저장 단위를 검증한다. `indicators` 한 행은 노드·Pod·프로세스에서 얻은 관측 한 건이고, `ioc_reputation` 한 행은 같은 DB에서 조회에 성공한 고유 지표 한 개다. 두 Pod에서 같은 도메인을 관측한 fixture로 DB에 관측 2행과 평판 1행이 남으며 `source_table`과 `source_key`가 보존되는지 확인한다.
- [ ] 첫 검색에서 선택 테이블 `ioc_reputation`을 멱등하게 생성한다. STRICT 테이블의 열은 `indicator_kind`(ip/domain), `normalized_value`(TEXT), `last_analysis_stats`(유효한 JSON 객체 TEXT), `last_analysis_date`(UTC epoch 초, 제공되지 않으면 NULL), `fetched_at`(UTC epoch 초)로 둔다. 기본 v13 스키마와 `user_version`은 유지한다. 조회 경로에서는 DDL을 실행하지 않는다.
- [ ] `pending_candidates`는 2단계에서 정규화한 지표 키로 중복을 제거하고 성공 결과가 없는 키를 일정한 순서로 반환한다. `save_success`는 한 건씩 짧은 트랜잭션에서 기본 키 충돌 시 기존 성공 행을 보존한다. 네트워크 대기 동안 SQLite 쓰기 잠금을 잡지 않는다. 동시에 실행해도 성공 행은 하나다. 서로 다른 프로세스가 저장 직전에 같은 후보를 요청할 가능성은 남는다.
- [ ] `crates/rrudrok-storage/tests/ioc_reputation_tests.rs`에서 기존 51개 테이블의 v13 fixture, 중복 저장, 악성 0건, 다른 DB의 동일 지표, 불완전·읽기 전용 DB를 검증한다. 검증 명령은 `cargo test -p rrudrok-storage --test ioc_reputation_tests`다.

## 4. IoC Worker — VirusTotal 조회와 검색 명령 실행

**위치** — `crates/rrudrok-storage/src/ioc/worker.rs`, `src/ioc/virustotal.rs`, 해당 크레이트의 `Cargo.toml`, 호출부인 `crates/rrudrok-cli/src/ioc.rs`.

- [ ] Worker는 `IocKey`를 받아 성공·404·인증/권한 오류·한도 초과·일시 오류를 구분하는 조회 함수를 사용한다. 테스트는 이 경계에 모의 응답을 주입한다. 실제 클라이언트는 고정된 HTTPS 호스트에 `GET /api/v3/ip_addresses/{ip}` 또는 `GET /api/v3/domains/{domain}`만 보내고 `x-apikey` 헤더로 인증한다. 타 호스트 리다이렉트를 따르지 않는다. [IP API](https://docs.virustotal.com/reference/ip-info) · [도메인 API](https://docs.virustotal.com/reference/domain-info)
- [ ] 비어 있는 후보 목록은 키 조회나 HTTP 호출 없이 완료한다. 후보가 있으면 순차 처리하며 응답의 종류·ID가 요청과 일치하는지, 판정 집계가 유효한지 확인하고 성공 건만 저장한다. 유효한 악성 0건과 누락된 집계를 구분한다. 원본 응답 전체, 키, Pod 이름, PID는 평판 테이블에 쓰지 않는다.
- [ ] 후보가 있으면 1단계에 등록한 OS 자격 증명 저장소 항목을 사용한다. 키 미등록과 저장소 접근 실패를 구분한다. Linux에서 자격 증명 저장소를 사용할 수 없는 대화형 검색은 이번 실행에 한해 숨김 입력을 허용한다. 비대화형 실행은 입력을 기다리지 않고 종료한다.
- [ ] 404는 기록 없이 다음 후보로 진행한다. 401/403과 429에서는 다음 요청을 중단한다. HTTP 408·타임아웃·일시적 5xx에는 같은 후보를 제한적으로 재시도하고, 재시도가 소진되면 중단한다. **구현 기본안**은 요청 제한 시간 15초, 1초와 2초 대기 후 최대 두 번 재시도다. 실패해도 앞선 성공은 남는다. 종료 요약에는 성공·기존 성공·404·실패·남은 건수 및 중단 사유를 구분한다. [VirusTotal 오류 명세](https://docs.virustotal.com/reference/errors)
- [ ] 1단계의 검색 명령에 Worker를 연결한다. 3단계의 저장 계층이 쓰기 가능한 DB와 미조회 후보를 확인하고, 후보가 있으면 CLI가 키를 읽어 Worker에 전달한다. 전체 후보 처리 완료(404 포함)는 종료 코드 0, 인증·한도·저장 오류나 재시도 소진은 1을 반환한다. 텍스트와 JSON 요약에 중단 사유와 이미 저장한 건수를 함께 표시한다.
- [ ] 모의 VT로 성공→404→429→재실행을 검증한다. 이전 성공은 재요청 0회, 404는 다시 후보가 되고, 429 뒤의 후보는 첫 실행에서 요청 0회여야 한다. 401/403, 잘못된 200 응답, 일시 실패 후 성공, DB 쓰기 실패 후 중단도 확인한다. 검증 명령은 `cargo test -p rrudrok-storage ioc_worker`다.

## 5. 조회기 — show indicators에 저장된 평판 표시

**위치** — CLI의 `src/show.rs`, `src/render.rs`. storage의 `src/reader/{mod.rs,models.rs,queries_k8s.rs,capabilities.rs}`.

- [ ] `IndicatorView`에 선택적 `reputation`을 추가한다. 테이블이 없는 v13 DB도 그대로 읽으며, 테이블이 있으면 지표 종류와 정규화 값으로 성공 결과를 결합한다. 기본 화면에서는 원래 관측 ID·값·출처를 보존한다. 키가 같아도 다른 Pod의 관측 행을 합치지 않는다.
- [ ] `--kind domain`과 `--kind ip`에서는 URL에서만 관측한 호스트도 저장된 평판과 함께 찾을 수 있게 한다. 이때 원본 URL 행의 종류·근거와 외부 조회 대상을 구분해 출력한다. `--kind url`도 그대로 동작해야 한다. 결합과 필터를 **건수 계산과 페이지 분할 전**에 적용해 `--node/--pod/--pid`, `--limit/--offset`, `--all`, JSON의 결과 집합이 일치하도록 한다.
- [ ] 평판 없음은 텍스트에서 `—`, JSON에서는 `reputation` 필드를 생략하고 악성 0건은 숫자 0으로 표시한다. `indicators/v1`의 기존 필드를 보존한다. `show capabilities`에는 선택 확장을 별도로 설명해 기본 51개 테이블의 카탈로그와 실제 DB의 테이블 수를 혼동하지 않도록 한다.
- [ ] `crates/rrudrok-cli/tests/cli_v13_tests.rs`와 storage 조회 테스트에서 복수 Pod 관측, URL 전용 후보, 기존 DB 읽기 전후 바이트 동일, 읽기 전용 이동본, 텍스트/JSON과 페이지 수를 검증한다. 검증 명령은 `cargo test -p rrudrok-cli --test cli_v13_tests`와 `cargo test -p rrudrok-storage`다.

## 6. 통합 검증 — 키 등록부터 오프라인 결과 조회까지

- [ ] 임시 v13 결과로 `ioc --key → use → ioc search → show indicators → ioc search`를 실행한다. 등록한 키는 OS 저장소 대역에서만 발견되고 DB와 출력에는 없는지 확인한다. 모의 VT 요청 기록을 이용해 재실행 때 성공 항목 재전송이 없고, 두 번째 Pod에서도 같은 평판을 볼 수 있는지 확인한다. 다른 디렉터리로 복사한 DB는 키와 네트워크 없이 조회한다.
- [ ] `cargo fmt --all -- --check`, `cargo +1.85.0 check --workspace --locked`, `cargo test --workspace --locked`를 실행한다. 세 OS의 실제 터미널에서 키가 에코되지 않는지와 사용자별 저장소 접근을 확인한다. Linux에서는 Secret Service가 없는 SSH 세션도 별도 사례로 기록한다. 모의 HTTP 검사, 크로스 빌드, 각 OS의 실제 실행 결과를 구분한다.
- [ ] 구현에 맞춰 `README.md`와 `docs/cli_design_and_reference.md`에 세 명령과 재실행·404 정책을 기록한다. 정보 구조가 바뀌는 문서만 수정한다. MCP, GUI, Figma는 이 작업의 변경 대상에서 제외한다.

**완료 기준** — 같은 공인 지표가 여러 출처에 있어도 첫 검색에서 한 번 조회되고, 다시 실행하면 성공 건 외부 요청이 0회다. 기존 DB·원본 관측 근거·오프라인 읽기 계약이 유지되며, 셸 인자·출력·분석 DB 어디에도 API 키가 기록되지 않는다.
