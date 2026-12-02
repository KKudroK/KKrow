# 확보된 메모리와 원문·해석·행위 분리 구조 (Schema v13)

`rrudrok analyze`가 끝나면 원본 덤프(`PodDump`의 프로세스 메모리 파일 Core·매니페스트, `KernelDump`의 커널 물리 메모리 파일 LiME·커널 심볼 파일 ISF)에 들어 있던 바이트, 해석한 구조체·코드·런타임 정보, 객관적 저수준 근거로 묶은 행위 기록이 결과 폴더의 `analysis.db` 한 곳에 저장된다. 이후 `show` CLI와 웹 대시보드(`kkudrok_GUI`)는 원본 덤프 파일이 없는 환경에서도 `analysis.db`만 읽기 전용으로 열어 같은 데이터를 그대로 조회한다. [전체 51개 테이블과 열 목록](schema_catalog.md)

## 1. 51개 STRICT 테이블, 0개 뷰, 단일·다중 노드 통합 구조

Schema v13은 단일 노드 분석과 다중 노드 클러스터 분석이 정확히 같은 **51개 `STRICT` 물리 테이블**을 사용한다.

- **호환 뷰 제거(0개)**: 구버전 스키마를 흉내 내는 가상 뷰나 다중 노드용 `node_local_*` 복제 테이블을 두지 않는다. 모든 노드별 테이블은 `node_id`를 복합 기본 키에 포함해 여러 노드를 한 테이블에서 구분한다.
- **8바이트 Big-Endian 주소(`*_be`)**: 가상 주소와 물리 주소는 문자열이 아니라 8바이트 `BLOB`(큰 자리 바이트부터 저장하는 big-endian 형식)으로 저장한다. 바이트 비교 순서가 실제 메모리 주소 크기 순서와 같아서 범위 검색에 인덱스를 바로 사용한다.
- **내용 주소 지정 저장소(`content_blobs`)**: 원본 메모리 구간(`memory_extents`), ELF 노트(`elf_notes`), 커널 구조체 원문·해석본(`kernel_structures`), 함수 복원 상세(`code_units`), 파일 페이지(`file_extents`), 버퍼(`data_buffers`), 세션 페이로드(`sessions`), 드리프트·복호화 파일(`drift_files`), 소켓 필터 바이트코드(`socket_filters`), 코드 변조 페이지(`code_anomalies`), 카빙 잔존물(`carved_artifacts`)은 모두 SHA-256 해시를 기본 키로 쓰는 `content_blobs` 한 곳에 모아 중복 저장을 없앤다.
- **사용자 옵션 없는 자동 LZ4 압축**: `content_blobs`는 원문 길이가 기준을 넘고 `LZ4`(빠른 무손실 압축 방식)로 줄였을 때 실제로 크기가 작아지는 경우에만 `encoding='lz4'`로 저장하고, 그렇지 않으면 `encoding='raw'`로 둔다. 조회 시 자동으로 압축을 풀어 원문 바이트를 돌려주므로 사용자가 선택할 압축 옵션은 없다.

## 2. 증거 성격에 따른 4계층 분리

Schema v13은 원본 바이트와 해석 결과, 행위 기록을 섞지 않도록 네 층으로 나누어 저장한다.

1. **원문 메모리·입력 인벤토리**: `inputs`, `memory_regions`, `memory_gaps`, `memory_extents`, `elf_notes`, `elf_threads`, `elf_file_mappings`, `content_blobs`에 LiME 물리 메모리 구간, Core 가상 메모리(`PT_LOAD`)·노트(`PT_NOTE`), 수집기 누락 구간, 원래 파일 오프셋(`source_file_offset`)을 그대로 저장한다.
2. **단일 계층 해석 값**: `kernel_type_layouts`, `kernel_structures`, `kernel_field_reads`에 ISF(커널 구조체 배치 지도)로 읽은 값과 스팬 정보를 저장한다. `processes`, `threads`, `vmas`, `code_anomalies`, `namespaces`, `open_files`, `files`, `file_extents`, `pipes`, `sockets`, `socket_owners`, `socket_filters`, `conntrack`, `neighbors`, `data_buffers`, `kernel_log`, `carved_artifacts`에 커널 자원을 기록하고, `code_units`, `code_edges`, `goroutines`, `runtime_objects`, `runtime_roots`, `runtime_links`에 언어 런타임과 복원된 함수를 저장한다.
3. **교차 계층 연결·상태 기록**: `process_candidates`, `resource_bindings`, `pods`, `host_accesses`, `secrets`, `secret_sightings`, `sessions`, `peer_relations`, `drift_files`, `replica_differences`, `indicators`에 여러 계층을 대조한 연결, 근거(`basis`), 출처를 기록한다. MITRE ATT&CK 기법 매핑 테이블은 두지 않는다.
4. **객관적 행위 프로비넌스(`activities`, `activity_evidence`)**: 단순 상태 나열(프로세스가 존재함, FD가 열려 있음, 유휴 소켓)이나 임의의 규칙·휴리스틱을 제외하고, 시스템 콜·커널 입출력 버퍼·물리 변조·실행 스택·복원된 런타임 객체·태그 검증 세션처럼 직접 확인된 저수준 근거가 있을 때만 `[Subject] -> Verb(+Data) -> [Object]` 행위를 기록한다. 각 행위는 `activity_evidence`로 원천 테이블, 키, 실제 메모리 주소(`address_be`), 파일 오프셋, 길이에 연결한다.

## 3. 상태 구분: 진짜 0, 없음, 수집 제외, 읽기/해석 실패, 미지원

값이 비어 있는 이유를 혼동하지 않도록 각 계층에 명시적 상태 열을 둔다.

- **메모리 바이트(`memory_extents.status`)**:
  - `stored`: 실제 바이트가 `content_blobs`에 저장됨.
  - `zero`: 구간 전체가 실제로 `0`바이트임을 확인해 본문 없이 기록함.
  - `policy_excluded`: 수집기 매니페스트(`memory_gaps`)에서 정책상 제외된 영역.
  - `truncated`: 파일 끝 도달 등으로 선언 길이보다 적게 읽힘.
- **커널 구조체·필드(`kernel_structures.status`, `kernel_field_reads.status`)**: `observed`(관찰됨), `partial`(일부만 읽힘), `unreadable`(물리 매핑 없음), `layout_missing`(ISF 자료형 부재), `unsupported_layout`(미지원 커널 배치)로 구분한다.
- **행위 시간축(`temporal_state`)**: 수집 시점에 따라 `residual`(종료 프로세스·닫힌 핸들·잔존 버퍼 등 수집 전 흔적), `retained`(페이지 캐시·변조 파일·연결 유지 상태 등 남아 있는 결과), `in_progress`(수집 순간 실행 중인 시스템 콜·스택·전송 중 큐)의 3단계로 나눈다.

## 4. 소유자 식별과 순차 수집 시차

- **PID 재사용 방지(`process_key`, `process_candidates`)**: PID는 프로세스가 끝나면 다른 프로세스가 다시 쓸 수 있으므로 `<host_pid>:<starttime_ticks>`를 프로세스 키로 사용한다. 대조 과정의 일치·충돌 후보(`matched_verified_ticks`, `ambiguous_pid_reuse`, `candidate_only`)는 `process_candidates`에 남긴다.
- **소켓 1:N 소유(`socket_owners`)**: 하나의 커널 소켓을 여러 프로세스나 여러 FD가 함께 여는 경우 `(node_id, sock_addr_be, process_key, fd)` 복합 기본 키로 모든 소유자를 빠짐없이 저장한다.
- **순차 수집 시차 기록**: Core와 LiME는 동시에 정지해 찍은 단일 스냅샷이 아니므로 `capture_nodes`, `inputs`, `processes`에 수집 시작·종료 나노초 시각(`capture_started_ns`, `capture_ended_ns`)과 귀속 시차 상태(`attribution_skew_state`, `attribution_skew_ns`)를 기록한다.

## 5. 중단 안전성과 읽기 전용 조회 보장

- **원자적 봉인(`view_state`)**: `analyze`는 모든 분석과 행위 생성을 마친 마지막 트랜잭션에서 `analysis_runs.view_state`를 `'building'`에서 `'complete'`로 확정한다. 중간에 중단되어 `'complete'`가 아닌 DB는 `show`가 열기를 거부하고 오류를 반환한다.
- **읽기 전용 불변 조회**: `show` 명령은 항상 읽기 전용(`immutable`·`query_only=ON`)으로 DB를 열며 `-wal`이나 `-shm` 임시 파일을 만들지 않는다. 원본 덤프 없이 `analysis.db` 파일만 다른 폴더로 옮겨 조회해도 모든 `show` 명령과 파일 추출(`show files --save-to`)이 동작하며, 조회 전후 DB 파일의 SHA-256 해시가 변하지 않는다.
