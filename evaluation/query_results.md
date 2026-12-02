# 저장된 분석 결과의 조회 검증 (Schema v12)

네 수집본에서 기존 `main` 결과 DB(v10)를 새 CLI로 열었을 때 **88회 중 88회(100%)** 같은 응답을 반환했다. 같은 원본을 Schema v12로 다시 분석한 결과에서는 프로세스·FD·소켓·파일·고루틴·런타임 객체 등 핵심 13개 표의 지정 열 해시가 **52회 중 52회(100%)** 일치했고, 압축 OFF(`v12_raw`)와 자동 LZ4 압축 ON(`v12_lz4`) 사이에서도 **88회 중 88회(100%)**, 같은 입력 반복 실행에서도 **88회 중 88회(100%)** 동일한 JSON 출력을 냈다. [측정 JSON](query_results.json)

| 수집본 | 기존 v10 DB를 새 CLI로 조회 | `main` vs `v12_lz4` 전체 JSON 일치 | `v12_raw` vs `v12_lz4` 일치 | `v12_lz4` 반복 실행 일치 | 핵심 13개 표 지정 열 일치 | Go 객체 → 커널 자원 연결 |
|---|---:|---:|---:|---:|---:|---|
| 네 언어 `four_lang` | 22/22 | 18/22 | 22/22 | 22/22 | 13/13 | PID 66882, FD 1, Go 객체 3개, `head=1 · tail=1` |
| `RS09_S3` | 22/22 | 18/22 | 22/22 | 22/22 | 13/13 | PID 2182, FD 1, Go 객체 1개 (`AF_PACKET` cBPF 48B 별도 확인) |
| `RS01` | 22/22 | 17/22 | 22/22 | 22/22 | 13/13 | PID 3282, FD 1, Go 객체 1개 (공유 소켓 5건) |
| 두 노드 `RS02` | 22/22 | 16/22 | 22/22 | 22/22 | 13/13 | PID 4169, FD 1, Go 객체 1개 (공유 소켓 8건) |

## `main`과 Schema v12 JSON 차이 원인

`main`과 `v12_lz4`의 전체 JSON이 다른 19건(`four_lang` 4, `RS09_S3` 4, `RS01` 5, `RS02` 6)은 기능 누락이 아니라 정렬 결정성 개선과 근거 확장 때문이다.

- `control-sockets`, `share-host`, `share-host.sharing`, `share-host.access`: `main`은 실행마다 바뀌는 실행 ID(`run_id`)와 비결정적 배열 순서로 첫 페이지를 잘랐지만, v12는 결정적 키 정렬과 확장된 접근 경로 근거(`container_path.evidence` 등)를 포함한다. `control_socket_connections` 33건과 `isolation_tasks` 466건의 핵심 관찰값은 네 수집본 모두 100% 일치했고, `host_accesses` 54,686건도 행 수가 동일했다. [반복·핵심 필드 비교 JSON](query_repeat_results.json)
- `secrets`(`RS01`, `RS02`): 시크릿 발견 위치(`sightings`) 배열의 정렬 기준이 결정적으로 고정되었다.
- `pods.controllers`(`RS02`): 클러스터 병합 시 `capture_nodes`와 `control_plane_records` ID 부여가 결정적 순서를 따르도록 바뀌었다.
- `v12_lz4`를 같은 입력으로 두 번 실행(`r1` vs `r2`)한 결과에서는 네 수집본 22개 명령 모두 **88/88 완전 일치**해 `main`의 첫 페이지 비결정성 문제를 해소했다.
- `main` CLI는 Schema v12 DB를 열 때 MITRE 테이블(`attack_evaluations`) 부재로 오류를 반환한다. 반면 수정하지 않은 `kkudrok_GUI`(`main` 브랜치)는 `v12_lz4`와 `v12_raw` 8개 결과 번들 모두에서 모든 엔드포인트가 `HTTP 200`으로 동작했다.
- `service_account_chains`와 `workload_image_flows`는 네 실수집본 모두 `0`건이었으며, 양성 사례는 합성 입력 테스트로만 확인했다.

## CLI·SQLite 조회 시간 (중앙값 / p95)

측정은 WSL2 x86_64(Intel Core Ultra 7 255H, 16 논리 CPU) ext4에서 수행했으며, CLI는 명령별 예열 1회 후 7회, SQL은 연결 캐시 예열 후 101회 실행한 값이다(단위: 밀리초).

| 수집본 | CLI `summary` (`main` → `v12_lz4`) | CLI `structure` (`main` → `v12_lz4`) | CLI `memory` (`main` → `v12_lz4`) | 신규 `memory --address` (`v12_lz4`) | 신규 `memory --resources` (`v12_lz4`) | 신규 `memory --threads` (`v12_lz4`) |
|---|---:|---:|---:|---:|---:|---:|
| `four_lang` | 20.69 / 30.48 → 24.67 / 28.10 | 16.18 / 17.67 → 8.64 / 20.99 | 34.64 / 55.44 → 45.53 / 69.72 | 8.38 / 10.06 | 118.90 / 128.08 | 9.86 / 14.15 |
| `RS09_S3` | 23.79 / 26.39 → 27.72 / 37.94 | 16.80 / 20.75 → 12.78 / 15.44 | 50.54 / 57.18 → 54.61 / 62.61 | 16.67 / 18.04 | 89.22 / 110.83 | 11.80 / 20.86 |
| `RS01` | 14.48 / 15.69 → 17.74 / 22.57 | 14.35 / 16.97 → 11.54 / 16.05 | 43.05 / 51.28 → 43.37 / 50.21 | 7.10 / 13.01 | 161.21 / 176.90 | 7.73 / 8.84 |
| `RS02` | 36.56 / 43.07 → 34.07 / 36.69 | 19.09 / 22.80 → 18.34 / 26.08 | 44.55 / 46.76 → 45.09 / 53.06 | 15.26 / 17.98 | 15.93 / 16.75 | 14.65 / 15.49 |

## 다시 실행하기

```sh
python3 evaluation/compare_queries.py \
  --main-bin /path/to/main/rrudrok --feature-bin /path/to/v12/rrudrok \
  --case four_lang /cases/four_lang/main/out /cases/four_lang/v12_lz4/out \
  --case RS09_S3 /cases/RS09_S3/main/out /cases/RS09_S3/v12_lz4/out \
  --case RS01 /cases/RS01/main/out /cases/RS01/v12_lz4/out \
  --case RS02 /cases/RS02/main/out /cases/RS02/v12_lz4/out \
  --samples 7 --sql-samples 101 --output /results/query_metrics.json
```
