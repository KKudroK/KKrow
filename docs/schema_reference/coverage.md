# rrudrok 기존 분석 결과의 저장 위치

현재 CLI에 정의된 `show` 하위 명령 21개 중 MITRE 기법 매핑을 제공하는 `show attack`을 제외한 **20개 모두**를 새 DB의 지원 범위로 둔다. 같은 제품의 Reader에서 열 수 있는 원문·파일·FD·스레드·메모리 범위도 포함한다. 아래 표는 각 기능이 어떤 DB 기록을 읽을지 정한 설계다. [현재 CLI 명령 소스](../../crates/rrudrok-cli/src/main.rs#L254) · [현재 Reader](../../crates/rrudrok-storage/src/reader.rs#L1081)

| 기존 명령 | `analyze`가 저장하는 값과 조회에 쓰는 표 |
|---|---|
| `show structure` | 자료형·주소·필드로 `kernel_layout`, `kernel_layout_member`, `kernel_structure`, `kernel_member_value`를 읽는다. 각 값과 누락 상태에서 ISF 및 원본 위치로 이동한다. |
| `show summary` | 입력·무결성·분석 범위와 기능별 집계, 경고, 대상 런타임과 지원 상태를 `result`, `feature_result_state`, `runtime_analysis`, `analysis_diagnostic`에서 읽는다. 기존 상세 응답은 `saved_record`에 저장한다. |
| `show nodes` | `capture`, `source_input_detail`, `kernel_context`, `coverage`에서 노드·부팅·커널·수집 시각·범위를 읽는다. |
| `show containers` | 컨테이너 ID와 CRI 목록, 프로세스 및 선택 Core와 연결을 `container_observation`, `cri_observation`, `process_observation`, `runtime_analysis`, `relation_member`에서 읽는다. |
| `show account-chains` | 계정·namespace·Pod·단계별 근거를 `service_account_chain`, `forensic_chain_stage`, `credential_sighting`, `k8s_audit_observation`에서 읽는다. |
| `show image-flows` | 이미지 ID·이름·다이제스트, Pod 귀속, 이미지 요청 및 저장소 후보와 근거를 `image_observation`, `workload_image_flow`, `workload_image_candidate`에서 읽는다. |
| `show pods` | Pod ID·이름·노드·상태 및 컨트롤러 종류·이름·소유 연결을 `pod_observation`, `pod_inventory_detail`, `k8s_object_observation`, `relation_member`에서 읽는다. |
| `show diff` | 두 Pod의 `pod_diff_profile`, `pod_diff_item`을 읽고 저장된 값을 비교한다. 분석 시 계산한 비교 결과와 독립 판정을 `pod_comparison`, `pod_comparison_item`에서 읽는다. |
| `show pod` | `pod_dossier_item`, `pod_dossier_gap`에서 01~10 구간과 API 기록을 고른다. 수집 범위, 프로세스·Go·FD, 소켓·상대, 일반 조사 연결, 자격 증명·API, 세션, 파일 복구, 제어 소켓, 호스트 공유·접근, 누락·잔존 자료를 각 관측·관계 번호로 읽는다. |
| `show memory` | 수집본·프로세스·문자열로 `runtime_object_text`, `runtime_object`, `raw_record`, `raw_field_value`, `saved_record`를 검색한다. 맞는 값의 원문과 위치를 읽고 결과가 빠진 항목의 범위 상태를 표시한다. |
| `show flow` | 함수 이름·언어·호출된 함수로 `runtime_code_unit`, `runtime_function_flow`, `runtime_call_site`, `runtime_call_argument`, 명령·분기·코드 표현을 읽는다. `--depth`는 저장한 호출 관계의 이동 범위를 정한다. |
| `show secrets` | `credential_value`, `credential_sighting`, `credential_claim`, `credential_lineage`에서 값·지문·발견 위치·실제 보유자·원본 귀속을 읽는다. 주장된 계정과 확인된 계정을 따로 표시한다. |
| `show control-sockets` | `unix_socket_name`, `control_connection`, `control_call`에서 경로, 보유자, 요청·응답과 근거를 읽는다. |
| `show share-host` | `namespace_observation`, `task_isolation_observation`, `mount_observation`, `host_access`에서 namespace·호스트 마운트·권한과 실제 접근 근거를 읽는다. |
| `show between` | `network_path`, `network_path_step`, `kernel_conntrack`, `kernel_time_wait`와 관계 범위에서 양쪽 Pod·프로세스·소켓, 요청한 주소, 상대 소켓, 주소 변환, 확인 수준을 읽는다. |
| `show chains` | `forensic_chain`, `forensic_chain_stage`, `forensic_finding_check`에서 조사 연결과 단계별 근거를 읽는다. 감사·권한·계정·이미지·호스트 작업·세션 등의 관측 관계를 유지한다. |
| `show requests` | `runtime_request`, `runtime_session`, `k8s_api_request`, `application_message`에서 HTTP·gRPC 요청, 요청 객체와 소켓의 연결, 요청·응답 원문을 읽는다. |
| `show sessions` | `runtime_session`, `runtime_session_piece`, `runtime_session_decode`, `application_message`, `kernel_tty_buffer`에서 네트워크·터미널·제어·로그 세션의 원문, 복호화 상태, 누락 범위를 읽는다. |
| `show drift` | `file_drift`, `kernel_file`, `kernel_inode`, `file_recovery`, `file_recovery_extent`, `span_piece`에서 파일·삭제 흔적·복구 결과를 읽는다. `--save-to`는 확보한 구간만 내보낸다. |
| `show timeline` | `timeline_entry`에서 종류·시간 범위·노드·Pod·정렬 순서로 사건·상태·잔존 기록을 읽고 관측이나 관계의 근거로 이동한다. |

## Reader에서 추가로 제공하는 자료

- **프로세스·스레드·커널 자원**은 `kernel_process_detail`, `kernel_thread`, `kernel_thread_activity`, `kernel_syscall_buffer`, `kernel_memory_range`, `fd_observation`, `kernel_socket_counters`, `kernel_socket_queue_piece`, `kernel_neighbor`로 조회한다. 종료된 태스크·namespace·파일의 잔존값과 커널 로그는 별도 관측으로 보존한다.
- **Go·Rust·Native 분석**은 런타임과 버전 식별, 지원하는 전용 해석 범위, 분석 문제, 스택·레지스터·인자·환경변수, 코드 명령·복원 표현, 객체 자료형·주소·필드·원본을 저장한다. Core를 읽는 경로와 LiME에서 호스트 데몬의 메모리를 찾아 읽는 경로를 구분한다.
- **원문 조회와 재현**은 `saved_record`, `saved_record_evidence`, `result_artifact`, `source_span`, `span_piece`, `byte_chunk`에서 기존 응답 필드·세부 순서와 실제 복구 바이트를 읽는다. 주소·파일 위치·해시·복구한 크기와 누락을 함께 보존한다. 바이너리나 여러 줄짜리 값을 화면에 표시하는 방법은 조회 층이 정한다.
- **IoC 후보**에는 관측한 IP·도메인·URL·파일 해시를 담는다. 관측 번호나 관계 번호가 출처다. 부분 파일 해시와 전체 파일 해시를 구별한다. 기존 일반 조사 결과는 기법 번호 없이 조회한다.

`--node`, `--pod`, `--pid`, `--target-id`, `--limit`, `--offset`, `--detail`과 개별 조회의 함수·프로토콜·출처·종류 조건은 저장된 대상 번호나 분류 열에 적용한다. `--json` 등 화면 옵션은 같은 값을 표현하는 방식을 선택한다. 배포 전에는 기존 옵션별 결과의 내용·정렬·누락 표시 및 저장된 바이트까지 대조한다.
