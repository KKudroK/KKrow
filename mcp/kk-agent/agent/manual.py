"""Analyzer manual: what each route and each rrudrok screen does.

The router conversation (routing, the plan, a deferred plan) describes each
screen once, in PLAN_SCREENS. CodeAct writes code against the rows and reads
the field-level VIEW_MANUAL instead. A concept is defined in one place only
(12-08: need was defined two ways and the model read both).

Views follow rrudrok's own `show` commands (Schema v13, rrudrok 27204e2,
`rrudrok show capabilities --json`). Only selectors that rr-agent passes to
rrudrok are described (mcp_server/rrudrok_cli.py COMMANDS). tests/test_v13.py
checks this file against the capabilities of that rrudrok, so a command or a
filter rrudrok drops shows up as a failing test, not as a wrong answer.
To teach the model something new, edit this file, not the examples.
"""
from __future__ import annotations

# The rrudrok `show` commands the model may choose, in the order of the manual.
VIEWS = ("summary", "nodes", "pods", "pod", "diff",
         "processes", "code", "sockets", "between", "sessions",
         "secrets", "drift", "host-accesses", "indicators",
         "activities", "timeline", "log", "find", "conntrack", "buffers",
         "carved", "files", "open-files", "objects", "goroutines",
         "diagnostics", "namespaces", "bindings", "vmas")

# Views that take the selected pod (rrudrok --pod). The others show the whole run.
POD_VIEWS = ("processes", "code", "sockets", "between", "sessions", "secrets", "drift", "host-accesses",
             "indicators", "activities", "timeline", "find", "buffers", "carved",
             "open-files", "objects", "goroutines", "bindings", "vmas")
# A pod picked earlier does not narrow these lists of the whole run.
RUN_VIEWS = ("summary", "nodes", "pods", "diff", "log", "conntrack", "files", "diagnostics", "namespaces")
SELECTORS = ("kind", "query", "section", "option", "comm", "exec_layer", "exclude_namespace", "scope", "destination_scope",
             "destination_ip", "destination_match", "destination_counts", "value_match")

# kind values each screen accepts (rrudrok_cli.COMMANDS says which flag).
CONTAINER_DRIFT_KINDS = ("overlay_upper_artifact", "tmpfs_artifact", "volume_artifact", "encrypted_artifact")
KINDS = {
    "drift": ("memfd_fileless", "identity_mismatch", "host_socket_mount", "modified_exec_vma",
              "unlinked_artifact", *CONTAINER_DRIFT_KINDS, "writable_container_artifact", "temporary_archive",
              "host_persistence_config", "host_build_artifact", "oci_image_document"),
    "secrets": ("k8s_sa_jwt", "env_secret", "runtime_credential", "symmetric_key", "bearer_token",
                "db_credential", "cloud_credential", "tls_private_key"),
    "processes": ("live", "exited_slab", "core_only", "census_only"),
    "sessions": ("http", "grpc", "tls", "k8s_api"),
    "host-accesses": ("held_file", "mapped_mount", "device_node"),
    "indicators": ("ip", "domain", "url", "sha256"),
    # rrudrok 62873ad (12-04): the KAIROS 9 verbs replace the 17 of 27204e2.
    "activities": ("start", "close", "clone", "open", "exec", "read", "write", "send", "receive"),
    "timeline": ("in_progress", "retained", "residual"),
    "code": ("go", "c", "rust"),
    "bindings": ("go", "native", "rust"),
    "diagnostics": ("warning", "error"),
    "namespaces": ("net",),
}
# Verbs of rrudrok 27204e2 that 62873ad dropped, and the KAIROS verb that now
# records the same act. None: no verb does; the screen keeps its query and
# drops the verb (an address someone connected to shows both send and receive).
OLD_VERBS = {"spawn": "clone", "execute": "exec", "load": "open", "modify": "write", "accept": "receive",
             "connect": None, "listen": None, "attach": None, "trace": None, "change_identity": None,
             "enter": None, "delete": None}
# Words that name each kind in a question (lower case). The model chooses
# kinds by meaning; these words only fill a kind the model left out, and tell
# a condition the question names apart from one carried over from the
# previous question ("변조 흔적 전체" after a memfd question kept
# kind=memfd_fileless, 12-01 RS04). They never remove the model's choice
# (12-03: "이미 죽은 프로세스" lost exited_slab). Kind names of one or two
# letters ("c", "ip") count only through these words, and longer English
# names only as whole words ("ip" is not in "zip").
KIND_WORDS = {
    "memfd_fileless": ("memfd", "fileless", "파일리스", "파일 없이", "메모리에서만"),
    "identity_mismatch": ("identity", "masquerad", "위장", "정체", "이름을 바꾼", "이름 바꾼", "이름을 바꿔",
                          "이름이 다른", "이름 불일치", "경로 불일치", "가장한"),
    "host_socket_mount": ("host_socket", "호스트 소켓", "소켓 마운트"),
    "modified_exec_vma": ("exec_vma", "vma", "실행 메모리"),
    "unlinked_artifact": ("unlinked", "삭제", "지워진", "지운", "지웠"),
    "overlay_upper_artifact": ("overlay_upper", "upper", "upperdir", "상위 레이어", "쓰기 레이어"),
    "tmpfs_artifact": ("tmpfs", "dev/shm"),
    "volume_artifact": ("volume_artifact", "볼륨 실행", "볼륨에서 실행"),
    "encrypted_artifact": ("encrypted", "암호화 파일", "암호화된 파일", "랜섬"),
    "writable_container_artifact": ("writable", "쓰기 가능", "구버전 쓰기 흔적"),
    "temporary_archive": ("archive", "압축"),
    "host_persistence_config": ("persistence", "지속성", "자동 실행 설정", "cron", "systemd"),
    "host_build_artifact": ("build_artifact", "빌드 산출물", "이미지 빌드"),
    "oci_image_document": ("oci", "이미지 문서", "image manifest"),
    "k8s_sa_jwt": ("jwt", "serviceaccount", "서비스어카운트", "sa 토큰"),
    "env_secret": ("env_secret", "환경변수", "환경 변수"),
    "runtime_credential": ("runtime_credential", "credential", "런타임 자격"),
    "symmetric_key": ("symmetric", "대칭키", "대칭 키", "암호화 키"),
    "bearer_token": ("bearer", "베어러"),
    "db_credential": ("db_credential", "db 비밀번호", "데이터베이스 비밀번호"),
    "cloud_credential": ("cloud_credential", "클라우드 자격", "aws 키"),
    "tls_private_key": ("private key", "개인키", "개인 키"),
    "live": ("살아 있는 프로세스", "실행 중인 프로세스"),
    "exited_slab": ("종료된 프로세스", "끝난 프로세스", "exited"),
    "core_only": ("코어에만",),
    "census_only": ("census",),
    "http": ("http 요청", "http 세션"),
    "grpc": ("grpc 요청",),
    "tls": ("tls 세션", "복호화된 세션"),
    "k8s_api": ("k8s api", "쿠버네티스 api", "api 서버 요청", "kube api"),
    "held_file": ("held_file", "열고 있는 호스트 파일"),
    "mapped_mount": ("mapped_mount", "호스트 마운트", "호스트 경로 마운트"),
    "device_node": ("device_node", "장치 파일", "디바이스 파일"),
    "ip": ("ip 주소", "아이피", "ip 목록", "ip가", "ip는", "ip를", "공개 ip"),
    "domain": ("도메인",),
    "url": ("url 목록", "주소 목록"),
    "sha256": ("sha256", "해시값", "파일 해시"),
    "start": ("컨테이너 안에서 시작", "컨테이너에서 시작", "kubectl exec"),
    "close": ("프로세스 종료 기록", "exit 기록"),
    "clone": ("spawn", "fork", "자식 프로세스", "프로세스를 띄운", "프로세스를 만든"),
    "exec": ("execve", "실행한 파일", "실행 기록"),
    "open": ("연 파일", "파일을 연", "열어 본", "라이브러리 로드", "불러온 라이브러리"),
    "read": ("읽은 파일", "읽은 데이터"),
    "write": ("쓴 파일", "기록한 파일", "쓴 데이터", "수정한 파일"),
    "send": ("보낸", "전송한", "유출"),
    "receive": ("받은 데이터", "수신한", "접속을 받은", "연결을 받은"),
    "in_progress": ("진행 중이던", "진행 중인"),
    "retained": ("보존된",),
    "residual": ("잔존", "남은 흔적"),
    "go": ("go", "golang"),
    "c": ("c 함수", "c 코드", "네이티브 코드"),
    "rust": ("rust 함수", "rust 코드"),
    "warning": ("경고",),
    "error": ("오류", "에러"),
    "net": ("호스트 네트워크", "hostnetwork", "host network", "네트워크 네임스페이스"),
}

# Words that ground options in the current question. Each key is a name in
# rrudrok_cli.OPTIONS. That module assigns the command-line flags.
# OPTION_WORDS name an option outright: code adds it when the model left it
# out. OPTION_STEMS are short stems that only support an option the model
# chose: an option narrows the rows, and on 12-03 the real router
# (gpt-oss:20b) added unasked options in 5 of 82 questions ("bash 프로세스"
# → --cred-differs), so a chosen option needs one stem in the question. The
# stems are short on purpose, so other wording still counts ("패킷 필터",
# "다른 노드랑", "여러 곳에서").
_TARGET_ONLY = ("수집 대상 파드만", "수집 대상 파드에서만", "target-only", "target_only")
OPTION_WORDS = {
    "sockets": {"filters": ("소켓 필터", "소켓의 필터", "cbpf", "bpf 필터", "패킷 필터", "socket filter"),
                "timewait": ("timewait", "time-wait", "time_wait", "time wait", "타임웨이트", "타임 웨이트")},
    "secrets": {
        "cross_pod": ("여러 파드", "같은 토큰", "같은 자격증명", "파드 간", "cross-pod", "cross_pod"),
        "cross_node": ("여러 노드", "노드 간", "cross-node", "cross_node"),
        "sightings": ("같은 토큰", "같은 자격증명", "어느 파드에", "어디에서 발견", "출현 위치", "sightings"),
    },
    "between": {"cross_node": ("노드끼리", "노드 간", "서로 다른 노드", "cross-node", "cross_node")},
    "processes": {
        "unlinked": ("삭제된 실행 파일", "지워진 실행 파일", "실행 파일이 삭제", "실행 파일이 지워", "unlinked"),
        "cred": ("권한 변경", "권한이 바뀐", "자격증명이 다른", "cred-differs"),
        "target_only": _TARGET_ONLY,
    },
    "activities": {"target_only": _TARGET_ONLY},
    "timeline": {"target_only": _TARGET_ONLY},
    "drift": {"unlinked": ("삭제된", "지워진", "unlinked")},
    "files": {"unlinked": ("삭제된", "지워진", "지운", "삭제한 파일", "삭제 파일", "unlinked"),
              "cached": ("페이지 캐시", "캐시에", "캐시 파일", "cached-only"), "target_only": _TARGET_ONLY},
    "namespaces": {"host": ("호스트 네트워크", "hostnetwork", "host network", "host-only")},
    "indicators": {"with_reputation": ("평판이 있는", "평판이 저장된", "저장된 평판", "악성 지표", "with_reputation", "with-reputation"),
                   "public": ("공인 ip만", "공인 주소만", "public ips only", "scope public"),
                   "distinct": ("중복 값 묶", "중복 없이", "중복 제거", "값별로 묶", "distinct")},
    "bindings": {"socket": ("소켓", "socket"),
                 "object_backed": ("객체에 연결된", "객체와 연결된", "객체가 확인된", "객체 근거가 있는",
                                   "객체에서 소켓", "객체가 소켓과 연결된", "객체가 잡고 있는", "객체가 보유한",
                                   "object-backed", "object_backed가 true", "object_backed=true")},
}
_TARGET_STEMS = ("수집 대상", "수집한 파드", "대상 파드", "target")
OPTION_STEMS = {
    "sockets": {"filters": ("필터", "bpf", "붙은", "붙인", "attach"), "timewait": ("time", "타임", "끊긴", "남은 연결")},
    "secrets": {"cross_pod": ("여러", "다른 파드", "파드 간", "파드들", "같은", "곳"),
                "cross_node": ("노드",),
                "sightings": ("같은", "어디", "어느", "발견", "출현", "곳")},
    "between": {"cross_node": ("노드",)},
    "processes": {"unlinked": ("삭제", "지워", "지운", "unlinked"), "cred": ("권한", "자격", "uid", "cred"), "target_only": _TARGET_STEMS},
    "activities": {"target_only": _TARGET_STEMS},
    "timeline": {"target_only": _TARGET_STEMS},
    "drift": {"unlinked": ("삭제", "지워", "지운", "unlinked")},
    "files": {"unlinked": ("삭제", "지워", "지운", "unlinked"), "cached": ("캐시", "cache"), "target_only": _TARGET_STEMS},
    "namespaces": {"host": ("호스트", "host")},
    "indicators": {"with_reputation": ("평판", "악성", "의심", "virustotal", "reputation", "malicious", "suspicious"),
                   "public": ("공인", "공개", "public"), "distinct": ("중복", "묶", "고유", "한 번씩", "unique")},
    "bindings": {"socket": ("소켓", "socket", "연결")},
}

# Screen titles the analyst reads (screens.TITLES) and words for them. When a
# question names exactly one of these screens and the model chose another,
# code adds the named one next to the model's screens (it replaces only an
# overview such as summary). Titles only, never sentences of a test set.
VIEW_WORDS = {"timeline": ("타임라인", "시간순"), "drift": ("변조 흔적",), "sessions": ("세션",),
              "secrets": ("비밀정보",), "pods": ("파드 목록",), "summary": ("전체 요약",),
              "between": ("통신 관계",), "diff": ("레플리카 비교",), "processes": ("프로세스 목록", "프로세스 계보"),
              "code": ("의사코드", "디스어셈", "pseudocode", "disasm", "함수 목록", "코드 보여", "코드 분석", "코드를 보여"),
              "activities": ("행위 기록", "활동 기록", "한 일 목록"), "indicators": ("지표 목록", "indicator", "ioc", "IOC"),
              "host-accesses": ("호스트 접근",), "sockets": ("소켓 목록", "소켓 상태", "열린 소켓"),
              "log": ("커널 로그", "dmesg", "printk"), "find": ("전체 검색",),
              "conntrack": ("conntrack", "연결 추적"),
              "buffers": ("패킷 버퍼", "버퍼 내용", "버퍼에서"),
              "carved": ("카빙", "carved", "복원된 조각"),
              "files": ("페이지 캐시", "파일 캐시", "파일 목록"),
              "open-files": ("열고 있는 파일", "열린 파일", "open-files"),
              "objects": ("go 객체", "런타임 객체", "힙 객체"),
              "goroutines": ("고루틴", "goroutine"),
              "diagnostics": ("분석 진단", "진단 오류", "diagnostics"),
              "namespaces": ("네임스페이스 목록", "호스트 네트워크", "hostnetwork"),
              "bindings": ("객체 연결", "바인딩", "bindings"),
              "vmas": ("메모리 매핑", "매핑 목록", "vma 목록", "vmas")}
# Screens that take a search word (query), and what the word searches.
QUERY_VIEWS = ("pods", "processes", "code", "sockets", "between", "sessions", "drift", "indicators",
               "activities", "log", "find", "conntrack", "buffers", "carved", "files", "open-files",
               "objects", "goroutines", "diagnostics", "bindings", "vmas")
# Words that ask for the whole run. A pod picked in an earlier question then
# does not narrow this one (it stays picked): "전체 요약 보여 줘" after an
# api-gateway question showed api-gateway's sessions only (12-01 RS01).
WHOLE_RUN_WORDS = ("전체", "모든 파드", "파드 전부", "클러스터", "whole run", "all pods")
# Things rrudrok keeps under another name: (view, search word, why, words in a
# question). Code adds this search next to the question's own words, so both
# screens are shown. An LD_PRELOAD rootkit writes /etc/ld.so.preload, but
# rrudrok keeps the library that file loads, not the file: "ld.so.preload 흔적"
# found 0 rows while /usr/local/lib/libprocesshider.so (writable_container_artifact,
# held by the masquerading bioset) was there, the only .so of 547 rows (12-01 RS01).
RELATED_QUERIES = (
    ("drift", ".so", "LD_PRELOAD로 올라가는 공유 라이브러리",
     ("ld.so.preload", "ld_preload", "ld preload", "preload", "프리로드", "공유 라이브러리", "라이브러리 주입",
      "shared object", "shared librar")),
)
# Screens rrudrok 27204e2 removed, and the screen that now shows the nearest
# thing: (words in a question, view, why). The chains of evidence and Go HTTP
# requests are gone from `show` (12-02). ATT&CK mapping is not a feature of
# rr-agent (12-02 decision): no screen, no notice, no prompt line.
REMOVED_SCREENS = (
    (("연결 근거", "체인", "chains"), "between",
     "이 rrudrok(27204e2)에는 연결 근거(chains) 화면이 없어 통신 관계 화면으로 봅니다"),
    (("go http 요청", "http 요청 목록"), "sessions",
     "이 rrudrok(27204e2)에는 Go HTTP 요청 화면이 없어 세션 화면으로 봅니다"),
)
# What a result question needs, decided by the model: show = the chosen screens
# as they are answer it; investigate = follow or combine evidence (CodeAct).
# English on purpose: the Korean prompt says 분석 everywhere (분석 실행, 분석
# 결과, 분석기 설명서), and a choice named 분석 drew every answer to it.
NEEDS = ("show", "investigate")
MAX_SCREENS = 3
# Parts of the pod dossier (rrudrok `show pod` keys), chosen by rr-agent.
POD_SECTIONS = ("tree", "net", "sessions", "secrets", "drift", "host-access", "activities", "diff")

# The screen guide the router reads (one call decides route and plan). Every
# kind and option carries its meaning, so the model can map other wording to
# it ("이미 죽은" → exited_slab). Names alone ("namespaces=host") left the
# model guessing, and code then threw away whatever did not match a word list
# (12-03: 24 of 45 rephrased questions lost a correct condition).
PLAN_SCREENS = """[화면] 괄호 안은 화면별 조회 조건이다.
현황: summary 전체 건수·분석 상태·수집 노드 / nodes 노드 / pods 관측 파드 목록(기본 범위는 현재 run 전체, group_by=namespace는 관측된 Kubernetes 네임스페이스 목록) / pod 파드 하나의 상세(section) / diff 같은 워크로드 레플리카끼리 차이 / diagnostics 분석 경고·오류·빠진 이유(kind warning, error; query=진단 코드).
프로세스·코드: processes(query=이름 앞부분, kind live=실행 중, exited_slab=종료 후 커널에 남음, core_only=코어에만, census_only=목록에만, option unlinked=실행 파일 삭제, cred=권한 변경). exec_layer(--exec-layer)는 실행 파일 출처로 선택(overlay_lower, overlay_upper, tmpfs, memfd, volume, unlinked, unknown). exec_backing_path는 근거 경로. code 메모리에서 복원한 함수(query=함수 이름 예 main.main; kind go, c, rust). vmas 메모리 매핑(query=경로). goroutines Go 고루틴·스택(query=함수). objects 런타임 객체(query=검색어). bindings 객체와 커널 자원 연결(kind go, native, rust, query=객체 ID, comm=프로세스 이름, option socket=소켓만, object_backed=같은 노드·수집 대상에서 객체가 확인된 연결만).
통신·데이터: sockets 소켓과 소유 프로세스·파드(query=IP나 포트; option filters=소켓에 붙은 cBPF·BPF 패킷 필터, timewait=TIME_WAIT로 남은 연결). conntrack 커널 연결 추적, 끝난 연결 흔적(query=IP나 포트). between 파드·노드 사이 통신 관계(query=상대 파드·IP; option cross_node=서로 다른 노드 사이만). sessions 복원한 요청·세션(kind http, grpc, tls, k8s_api; query=URI·호스트·IP). buffers 소켓·런타임 버퍼(query=텍스트). carved 복원한 프로토콜·본문 조각(query=텍스트).
흔적·자격증명: secrets 자격증명(kind k8s_sa_jwt=SA 토큰, env_secret=환경변수 비밀, runtime_credential=런타임 자격, symmetric_key=대칭키, bearer_token, db_credential=DB 계정·비밀번호, cloud_credential=클라우드·IMDS 자격, tls_private_key=TLS 개인키; option cross_pod=같은 값이 여러 파드에, cross_node=여러 노드에, sightings=값이 발견된 위치). drift 파일 변조 흔적(query=경로, kind overlay_upper_artifact=쓰기 레이어에 추가·수정된 파일, tmpfs_artifact=파드의 메모리 파일, volume_artifact=파드 볼륨의 실행 파일 매핑, encrypted_artifact=암호화 흔적, writable_container_artifact=구버전 쓰기 흔적, memfd_fileless=파일 없이 메모리 실행, identity_mismatch=이름·경로 위장, modified_exec_vma=실행 메모리 변조, unlinked_artifact=삭제 후 남은 파일, host_socket_mount=호스트 소켓 마운트, temporary_archive=임시 압축, host_persistence_config=호스트 자동 실행 설정, host_build_artifact, oci_image_document; option unlinked=링크가 끊긴 것만). files 파일·페이지 캐시(query=경로; option unlinked=삭제된 파일, cached=캐시에 남은 파일). open-files 지금 열려 있는 파일 디스크립터(query=경로). host-accesses 호스트 자원 접근(kind held_file=호스트 파일을 열고 있음, mapped_mount=호스트 경로 마운트, device_node=장치 파일). namespaces: Linux 커널의 격리 네임스페이스(kind net=네트워크; option host=호스트 네임스페이스). indicators: 메모리에서 관측한 IOC 목록과 건수(kind ip, domain, url, sha256; query=지표 값; option public=공인 IP만, distinct=중복 값 묶기, with_reputation=저장된 VirusTotal 평판만, 악성 판정 수 내림차순(동률이면 의심 판정 수 내림차순)). find 모든 색인에서 검색어 하나(query 필수).
행위·시간: activities 누가 무엇을 했는지(query=대상; kind는 동사 9가지: start=컨테이너 안에서 프로세스 시작, close=프로세스 종료, clone=자식 프로세스 생성, open=파일 열기, exec=파일 실행, read=읽기, write=쓰기, send=보냄·내보냄, receive=받음. 접속·연결·삭제·권한 변경·네임스페이스 진입을 나타내는 동사는 없다: 연결은 sockets·conntrack, 삭제된 파일은 files에 남는다). timeline 시간순 행위(kind in_progress=수집 순간 진행 중, retained=남아 있음, residual=잔존 흔적). log 커널 로그(query=검색어).
processes·files·activities·timeline 공통 조건은 option target_only=수집 대상 파드만, exclude_namespace=제외할 네임스페이스 이름 목록."""

ROUTE_MANUAL = """[칸 설명서]
server (서버 관리) — 덤프 안의 내용은 보지 않는다.
- list_dumps: 분석할 수 있게 등록된 덤프(case) 이름 목록. 예: 덤프 뭐 있어, 분석할 수 있는 거.
- list_runs: 이미 돌린 분석 결과(run) 여러 건의 목록(끝난 것·진행 중인 것 모두). 예: 분석 목록, 결과 목록, run 뭐 있어, 어떤 분석을 돌렸는지. 질문에 '목록'이 있으면 get_status가 아니다.
- server_status: 서버 디스크·메모리와 진행 중인 분석 작업 수, rrudrok 버전.
- get_audit: 이 run에서 부른 도구 기록.
- cleanup: 에이전트 로그나 보고서 정리. 먼저 지울 후보 목록을 보여 주고(승인 불필요), 실제로 지울 때만 승인. 덤프와 분석 결과는 지우지 않는다.
analyze (분석 실행) — 새 분석을 시작하거나 run 한 건의 진행을 본다. 끝난 결과의 내용은 읽지 않는다(그건 query).
- start_analysis: 덤프를 새로 분석한다. 입력 검사 후 승인을 받고 시작하며 수 분 걸린다.
- check_case: 분석 전에 입력 파일만 검사한다.
- get_status: 선택된 run 한 건이 어디까지 됐는지 본다(진행 중·끝남·실패, 로그 끝부분). 예: 분석 끝났어?, 아직 돌아가? 분석에서 빠진 범위·오류를 묻는 질문은 query에서 summary 또는 diagnostics를 고른다.
query (결과 조회) — 끝난 run의 결과를 읽는다. 보여 준 함수 한 개를 이어서 설명하는 요청만 action=explain_code. 새 조회 또는 여러 작업이 섞인 요청은 action=null로 조회 계획을 세운다.
report (보고서) — 보고서 파일을 명시적으로 요청할 때만 build_report(PDF/HTML). 만든 보고서 목록은 list_reports."""

VIEW_MANUAL = """[화면 설명서] rrudrok 분석 결과 화면. 화면 하나가 한 가지 대상을 보여 준다.
1단계 현황
- summary: 노드·파드·프로세스·통신·세션·비밀정보·변조·행위·코드 건수, 분석 상태(complete/partial), 수집 노드. 전체 상황이나 개수를 물을 때.
- nodes: 노드별 커널 버전, 수집 정책, 파드·프로세스 수.
- pods: 복원된 파드 목록(이름·네임스페이스·IP·상태 target/active/dead, PodDump 수). 종료된 파드도 포함. query는 파드를 묶는 네임스페이스 이름.
- diagnostics: 분석 단계별 경고·오류와 누락 이유를 본다. kind: warning, error. query는 진단 코드.
- pod: 선택된 파드 하나의 상세. section으로 일부만 본다: tree(프로세스), net(통신 상대·소켓), sessions, secrets, drift, host-access(호스트 접근), activities(행위), diff(레플리카 차이). section 없으면 개요.
- diff: 같은 워크로드의 레플리카끼리 미리 비교해 둔 차이(종류 process/drift/network/secret…, 심각도). 정상 레플리카와 뭐가 다른지 물을 때.
2단계 프로세스·코드
- processes: 이름(query=comm 앞부분), 실행 경로, 부모, 이름 위장(spoofed_comm). kind는 live, exited_slab, core_only, census_only. exec_layer(--exec-layer)는 실행 파일 출처로 고른다(대소문자 무관, 값 전체 일치). 이미지 overlay_lower, 쓰기 레이어 overlay_upper, 메모리 tmpfs·memfd, 볼륨 volume, 삭제 unlinked, 판별 불가 unknown. exec_backing_path는 근거 경로다. 두 필드 모두 미기록이면 null. option은 unlinked(실행 파일 삭제), cred(권한 변경), target_only(수집 대상 파드).
- code: 메모리에서 복원한 함수(Go·C·Rust). query에 함수 이름(예: main.main)을 주면 그 함수의 의사코드·호출하는 함수·문자열을 보여 주고, 없으면 함수 목록. 같은 이름 함수가 여러 프로세스에 있으면 후보를 보여 준다. kind는 언어(go, c, rust).
- vmas: 프로세스의 가상 메모리 매핑 범위와 권한. query는 매핑 경로.
- goroutines: Go 런타임 고루틴과 스택 프레임. query는 함수 이름.
- objects: 복원된 런타임 객체의 유형과 출처 등 구조 메타데이터. query는 검색어.
- bindings: 프로세스 및 런타임 객체의 커널 자원 연결. kind는 런타임(go, native, rust), query는 객체 ID, comm은 프로세스 이름. option socket은 소켓만, object_backed는 같은 노드와 수집 대상에 실제 객체가 기록된 연결만 고른다. 두 조건은 함께 쓸 수 있다.
3단계 통신·데이터
- sockets: 커널 소켓(프로토콜·주소·상태·소유 프로세스와 그 파드). query는 IP 또는 명시된 포트 번호. option: filters(소켓에 부착된 cBPF 등 필터 메타데이터), timewait(TIME_WAIT 소켓).
- conntrack: 커널에 남은 연결 추적 흐름과 상태. query는 IP 또는 명시된 포트 번호.
- between: 파드 간·노드 간 확인된 통신 관계(직접 TCP, conntrack, Service VIP)와 상대. query는 상대 파드 이름·IP. option cross_node는 서로 다른 노드 사이만.
- sessions: 메모리에서 복원한 HTTP·gRPC·TLS 복호화·K8s API 요청. kind: http, grpc, tls, k8s_api. query는 URI·호스트·SNI 검색어.
- buffers: 수집한 소켓·런타임 버퍼의 메타데이터를 좁혀 본다. query는 텍스트 검색어.
- carved: 분리해 복원한 프로토콜·본문 조각의 메타데이터를 본다. query는 텍스트 검색어.
4단계 흔적·자격증명
- secrets: 가려진 자격증명 메타데이터와 출처 파드. kind: k8s_sa_jwt, env_secret, runtime_credential, symmetric_key, bearer_token, db_credential, cloud_credential, tls_private_key. option: cross_pod(여러 파드), cross_node(여러 노드), sightings(발견 위치).
- drift: 파일 변조 흔적. kind는 overlay_upper_artifact(이미지 빌드 뒤 쓰기 레이어에 추가·수정), tmpfs_artifact(파드 메모리 파일, 예 /dev/shm), volume_artifact(파드 볼륨에서 실행용으로 매핑), encrypted_artifact(암호화 흔적, 예 .enc·.locked), writable_container_artifact(구버전 v13 쓰기 흔적). 그 외 memfd_fileless(메모리 실행), identity_mismatch(이름·경로 불일치), host_socket_mount(호스트 소켓 마운트), modified_exec_vma(실행 메모리 변조), unlinked_artifact(삭제 후 남은 파일), temporary_archive, host_persistence_config, host_build_artifact, oci_image_document. query는 경로, option unlinked는 삭제 파일만.
- files: 복원한 파일·페이지 캐시 메타데이터. query는 경로, option: unlinked(삭제 파일), cached(페이지 캐시에 남은 파일), target_only(수집 대상 파드만).
- open-files: 프로세스가 현재 열고 있는 파일 디스크립터와 연결 자원. 과거에 파일을 연 행위는 activities. query는 경로.
- host-accesses: 컨테이너가 호스트 자원에 닿은 경로(호스트 파일을 열고 있음·호스트 경로 마운트·장치 파일), 심각도. kind: held_file, mapped_mount, device_node.
- namespaces: Linux 커널의 격리 네임스페이스 및 소속. kind net은 네트워크 네임스페이스, option host는 호스트 네임스페이스에 한정한다.
- indicators: IoC·지표. 결과에서 뽑은 IP, 도메인, URL, SHA-256과 나온 곳. kind: ip, domain, url, sha256. query는 값 검색어. option public은 공인 IP만, distinct는 같은 값을 묶고, with_reputation은 저장된 VirusTotal 평판이 있는 항목만 고른다. 악성 판정 수는 malicious에서 확인한다.
5단계 행위·시간
- activities: 누가(프로세스) 무엇을 했는지(KAIROS 9가지 동사: start, close, clone, open, exec, read, write, send, receive)와 대상. kind는 동사, query는 대상 이름. 접속·연결·삭제를 나타내는 동사는 없다: 연결은 sockets·conntrack, 삭제된 파일은 files(option unlinked)에 남는다. option target_only는 수집 대상 파드만 고른다.
- timeline: 행위와 수집 시각을 시간순으로. kind: in_progress(수집 순간 진행 중), retained(남아 있음), residual(잔존). option target_only는 수집 대상 파드만 고른다.
- log: 커널 로그(dmesg). query는 메시지 검색어.
- find: 프로세스·파일·소켓·세션·변조·코드·지표 등 색인된 필드에서 검색어 하나를 찾는다. 어느 화면인지 모를 때. query 필수.
조건: kind·query·option은 위에 적힌 화면에만, section은 pod에만 쓴다. option은 최대 3개 배열로 적는다. processes·files·activities·timeline에서 exclude_namespace에는 제외할 네임스페이스 이름을 배열로 넣는다. 파드를 가리킨 질문에는 선택된 파드가 자동으로 붙는다.
주의: 화면에 없다고 실제로 없었다는 뜻이 아니다(수집 범위·잘림). 관측은 실행·성공·인과를 입증하지 않는다."""


CODE_REQUEST_GUIDE = (
    "[직전 의사코드]의 함수를 이어서 묻는 질문(action=explain_code)에만 쓴다. screens는 code 한 화면이다. "
    "kind: operations=줄별 동작, purpose=이 함수가 무슨 함수인지, flow=전체 흐름, branch=참·거짓 경로, excerpt=한 줄 원문. "
    "특정 줄을 물으면 line에 줄 번호를 정수로 쓴다(예: 'L013', '열세 번째 줄' → 13). 줄을 말하지 않았으면 line을 쓰지 않는다. "
    "읽기·대입·호출을 골라 물으면 facets에 read·assignment·call 중 해당하는 값을 쓴다. 원문은 need=show, 설명은 need=explain."
)

# What each intent answers. One definition each (12-08): the app reads the
# screens a check needs, so these name the question, never a list of screens.
INTENT_GUIDE = """  · provenance: 직전 답변이 어떤 메모리 근거로 나왔는지 묻는다. screens=[].
  · process_purpose: 프로세스 하나(또는 같은 이름의 프로세스들)가 무엇을 하는 프로세스인지, 하는 일·역할을 묻는다. 함수 하나가 무슨 함수인지는 여기가 아니라 code 화면이다.
  · process_memory: 프로세스의 메모리에서 복원한 통신 조각(주고받은 요청·본문)을 묻는다. 내용을 보려면 memory_output=preview, 개수나 있는지만 물으면 count. 함수·코드는 여기가 아니라 code 화면이다.
  · network_delivery: 어떤 목적지로 데이터를 실제로 보냈는지(유출됐는지) 묻는다.
  · deleted_files: 삭제된 파일을 묻는다.
  · incident_assessment: 공격·침해가 있었는지, 어떤 공격인지 판단을 묻는다. screens에는 근거로 볼 관측 화면을 최대 3개 쓴다.
  · indicator_inventory: 지표(IoC)가 어디에서 관측됐는지 출처를 묻는다.
  · none: 위 어느 것도 아니다. 화면을 읽어 보여 주거나 설명한다.
  · indicator_status: 현재 run에서 IOC 조회가 됐는지 묻는 요청이다. 관측된 지표와 저장된 평판 수를 각각 확인한다. 예를 들어 지표 목록을 본 뒤 “평판까지 조회됐어?”는 target.from=none, intent=indicator_status, need=show, screens=[]이다. 범위를 지정했다면 indicators 화면에 적는다."""
