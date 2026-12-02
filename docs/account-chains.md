# ServiceAccount 계정 간 메모리 연결 조회

rrudrok show account-chains는 같은 노드와 부팅에서 복원된 서로 다른 ServiceAccount의 API 요청을 대조한다. 원본 토큰은 출력하지 않는다.

    rrudrok show account-chains -o result --service-account namespace/new-account

## 연결 근거

1. 기존 계정 토큰이 Authorization 헤더에 정확히 일치하는 Kubernetes API 요청을 찾는다.
2. 생성 요청의 JSON 본문에서 ServiceAccount 종류와 이름이 복원되고, 같은 요청에 201 응답이 연결되면 생성 요청과 응답을 함께 표시한다.
3. 생성 요청을 복원하지 못한 경우, 기존 계정의 워크로드 생성 요청과 같은 Pod 메모리에서 새 계정 이름을 지정한 serviceAccountName 필드를 찾아 후보로 표시한다. 이 필드가 해당 요청 본문에 속한다는 직접 근거가 없으면 연결 상태를 부분 연결로 유지한다.
4. 새 계정 토큰이 Authorization 헤더에 정확히 일치하는 후속 요청을 표시한다. 연결된 응답이 있으면 그 상태 코드도 표시한다.

두 요청의 노드와 부팅 ID, 계정 네임스페이스, Pod UID를 대조한다. JWT 서명은 검증하지 않는다. 같은 이름을 가진 계정의 생성 및 삭제 이력이 있으면 이름만으로 객체 UID의 연속성을 확정할 수 없다. 메모리의 요청과 응답은 수집 당시 남은 객체이며, 실행 순서를 복원하지 못한 경우 이를 제한 사항으로 표시한다.

이번 T1136.001 덤프에서는 entry-sa의 DaemonSet 생성 POST와 201 응답, 공격자 Pod 메모리의 kube-controller 지정 문자열, kube-controller 토큰이 붙은 검증 Pod의 ConfigMap 조회 GET와 200 응답이 후보 흐름으로 표시된다. ServiceAccount 생성 POST는 복원되지 않아 생성 단계는 미확인으로 남는다.
