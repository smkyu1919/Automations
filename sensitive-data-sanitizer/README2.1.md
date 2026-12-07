# Sensitive Data Sanitizer

**Version 2.1**

AI 활용 및 외부 데이터 공유에 앞서 민감정보를 탐지하고 비식별화하는 오프라인 Python 도구입니다.

CloudTrail 로그, Markdown 문서, 소스코드 및 설정 파일을 대상으로 사전 정의된 필드명, 정규표현식, 문맥 규칙 및 사용자 정의 키워드를 활용하여 인증정보와 내부 식별정보를 치환합니다. LLM 입력·출력, 프롬프트 및 AWS Health 공지처럼 정형 데이터와 비정형 문장이 혼재하는 문서도 검사합니다.

## 1. 주요 기능

| 기능 | 설명 |
| --- | --- |
| 자동 비식별화 | 민감정보 탐지 및 범용 가명 치환 |
| 내부 Endpoint 자동 치환 | LLM Gateway, 내부 도메인, 지정된 호스트 및 비공개 후보 호스트:포트 치환 |
| 일관된 가명 처리 | 동일 실행 내 동일 식별정보에 일관된 매핑 적용 지향 |
| 원본 보존 | 동일 확장자의 가공 파일을 별도 생성 |
| 일괄 처리 | 단일 파일 또는 디렉터리 재귀 처리 |
| 사용자 정의 규칙 | 기밀정보 키워드 추가 지원 |
| 로컬 실행 | 외부 API 호출 및 네트워크 통신 없음 |
| 비정형 식별정보 | 프롬프트, LLM 응답, AWS Health 영향 자원 목록의 지정 문맥 탐지 |
| 기존 가공본 재처리 | 기존 가명 번호 예약 및 옵션을 통한 합성 Account ID 보존 |
| 검토 위치 보고서 | 자동 변경하지 않는 위험 후보의 원본 파일명·줄 번호·유형을 선택적으로 CSV 출력 |

## 2. 실행 환경 및 사용 방법

Python 3.9 이상 및 Python 표준 라이브러리 사용 (별도 패키지 설치 불필요).

실행 명령어는 Windows PowerShell 기준입니다.

### 단일 파일 가공

```powershell
py .\sensitive_sanitize_v2.1.py ".\target\sample.md"
```

결과: `target/sample_sanitized.md`

### 디렉터리 일괄 가공

```powershell
py .\sensitive_sanitize_v2.1.py .\target
```

결과: `target_sanitized/` (원본 디렉터리 구조 유지)

### 출력 경로 지정

```powershell
py .\sensitive_sanitize_v2.1.py .\target --output .\sanitized_v21
```

### 사용자 정의 키워드 적용

```powershell
py .\sensitive_sanitize_v2.1.py .\target --keywords .\keywords.txt
```

`keywords.txt`는 UTF-8 텍스트 파일이며, 고객사명이나 내부 프로젝트명 등 추가 탐지할 문자열을 한 줄에 하나씩 입력합니다. 빈 줄과 `#`으로 시작하는 주석은 무시합니다.

### LLM Gateway 및 내부 Endpoint 직접 지정

일반 공개 도메인 형태의 내부 주소에 포트나 Gateway 명칭이 없으면 자동 식별이 어려울 수 있습니다. `endpoint_hosts.txt`에 호스트명 또는 IP 주소만 한 줄에 하나씩 입력하면 자동 분류에 관계없이 해당 호스트를 치환 대상으로 지정할 수 있습니다. URL 스킴, 경로, 포트를 함께 입력하지 않습니다. 빈 줄과 `#`으로 시작하는 주석은 무시합니다.

```text
inference.demo-company.net
192.0.2.10
```

```powershell
py .\sensitive_sanitize_v2.1.py .\source_target --output .\source_sanitized_v21 --review-report .\source_review_v21.csv --endpoint-hosts .\endpoint_hosts.txt
```

호스트 목록 파일에는 실제 내부 주소가 포함될 수 있으므로 외부에 공유하지 않습니다. 입력 폴더 안에 있더라도 해당 지정 파일 자체는 가공 결과에 복사하지 않습니다.

### 기존 가공본 재검사

```powershell
py .\sensitive_sanitize_v2.1.py .\target_sanitized --preserve-existing-accounts --output .\sanitized_v21 --review-report .\review_v21.csv
```

`--preserve-existing-accounts`는 기존 도구에서 생성한 `100000xxxxxx` 형식의 합성 계정번호를 유지하는 옵션입니다. 해당 형식의 실제 계정번호를 놓칠 수 있으므로 원본 데이터나 원본·가공본 혼합 데이터에는 사용하지 않습니다.

가능하면 최초 원본 데이터를 동일 실행에 함께 넣어 가공하는 것을 권장합니다. 이전 가공본에서 이미 치환된 값과 새로 발견된 원래 값의 관계는 자동 복원하지 않습니다.

### 검토 위치 보고서 생성

```powershell
py .\sensitive_sanitize_v2.1.py .\target --output .\sanitized_v21 --review-report .\review_v21.csv
```

보고서의 `file`, `source_line`, `category`는 원본의 검토 위치를 나타냅니다. 탐지값 원문을 기록하지 않지만 파일명에도 기밀정보가 있을 수 있습니다. 보고서는 입력·출력 디렉터리 밖에 별도로 생성하며, 가공 결과의 잔존 민감정보만을 집계한 보고서는 아닙니다.

### 실행 옵션

| 옵션 | 기능 |
| --- | --- |
| `target` | 입력 파일 또는 디렉터리 |
| `--output` | 새 출력 경로 지정 |
| `--keywords` | 사용자 정의 키워드 파일 지정 |
| `--endpoint-hosts` | 사용자 지정 내부 호스트 목록 파일 (UTF-8, 호스트/IP만 입력) |
| `--preserve-existing-accounts` | 이전 가공본의 합성 계정번호 유지 |
| `--review-report` | 검토 위치 CSV 생성 |
| `--version` | 버전 출력 |
| `--help` | 사용법 출력 |

실행 명령의 스크립트 파일명은 실제 저장된 Python 파일명에 맞게 변경합니다. 기존 출력 경로가 존재하면 덮어쓰지 않습니다.

## 3. 민감정보 탐지 및 조치 기준

### 3.1. 인증 및 접근 정보

| 탐지 대상 | 탐지 기준 | 처리 방식 |
| --- | --- | --- |
| Password, Passphrase | 필드명·변수명 | `REDACTED` |
| Secret Key, API Key, Client Secret | 필드명·변수명 및 일부 고유 패턴 | `REDACTED` |
| Access Key ID | AWS 키 패턴 및 필드명 | `ACCESS_KEY_0001` |
| Access Token, Refresh Token, Session Token | 필드명·변수명 | `REDACTED` |
| Private Key | PEM 개인키 블록 | 전체 블록을 `REDACTED`로 치환 |
| JWT | 토큰 구조 | `REDACTED` |
| GitHub, GitLab, Slack Token | 서비스별 토큰 패턴 | `REDACTED` |
| Google API Key, 일부 API Token | 서비스별 키 패턴 | `REDACTED` |
| Authorization | 필드명 또는 Bearer/Basic 패턴 | 인증값 제거·치환 |
| URL 내 인증정보 | URL 사용자명·비밀번호 패턴 | `REDACTED:REDACTED` |
| DB Connection String, Cookie | 필드명·변수명 | `REDACTED` |
| SAS Signature | URL의 `sig` 패턴 | 서명값 치환 |
| 서명 URL 인증정보 | `X-Amz-Signature`, `X-Amz-Security-Token`, `X-Amz-Credential` 및 일부 Google 서명 URL 파라미터 | 파라미터 값 `REDACTED` 처리 |

### 3.2. 클라우드 및 인프라 식별정보

| 탐지 대상 | 탐지 기준 | 처리 방식 |
| --- | --- | --- |
| AWS Account ID | 필드명, ARN, 독립된 12자리 숫자 | 12자리 대체 숫자 또는 가명 |
| AWS Profile | 필드명, 일부 설명문 및 배열 | `PROFILE_0001` |
| 일부 마스킹된 AWS Account ID | 숫자와 별표로 구성된 12자리 패턴 | `ACCOUNT_PARTIAL_0001` (완전한 ID와 자동 연결하지 않음) |
| AWS ARN | ARN 패턴 및 필드명 | 계정 및 리소스 식별값 치환 |
| IAM Principal ID | 필드명, AIDA·AROA 등 패턴 | `PRINCIPAL_0001` |
| IAM User | 사용자 관련 필드, ARN | `USER_0001` |
| IAM Role | Role 관련 필드, ARN | `ROLE_0001` |
| IAM Policy | Policy 관련 필드, ARN | `POLICY_0001` |
| EC2, VPC, Subnet, Security Group, ENI | 리소스 ID 패턴 및 관련 필드 | `RESOURCE_0001` 등 |
| EBS Volume, Snapshot, AMI | 리소스 ID 패턴 및 관련 필드 | `RESOURCE_0001` 등 |
| TGW, NAT, IGW, Route Table 등 | 리소스 ID 패턴 | `RESOURCE_0001` 등 |
| S3 Bucket, Object Key | 필드명 및 S3 URI | `BUCKET_0001`, `OBJECT_0001`, `RESOURCE_0001` 등 |
| Load Balancer, Lambda, KMS, CloudFormation | 관련 필드 및 ARN | `RESOURCE_0001` 등 |
| Security Group Name | `group_name`, `security_group_name`, Kubernetes ELB 이름 패턴 | `SG_NAME_0001` 등 |
| CloudWatch Alarm Name | `alarm_name`, `alarm_names`, 일부 알람 설명문 | `ALARM_0001` |
| Grafana Workspace | 관련 필드, Workspace ID 패턴 및 영향 자원 목록 | `WORKSPACE_0001` |
| Lambda Function | 관련 필드, ARN 및 영향 자원 목록 | `FUNCTION_0001` 또는 기존 리소스 가명 |
| Cloud9, Batch Environment | 관련 필드 및 영향 자원 목록 | `ENV_0001` |
| Chatbot Configuration | 관련 필드 및 영향 자원 목록 | `CHATBOT_0001` |
| AWS Health 영향 자원 | `affected_resources` 단순 문자열 배열 및 `영향 자원 N개(...)` 문맥 | 유형별 가명 |

### 3.3. 네트워크 및 내부 시스템 정보

| 탐지 대상 | 탐지 기준 | 처리 방식 |
| --- | --- | --- |
| IPv4, IPv6, CIDR | 주소 패턴 및 유효성 검사, 관련 필드 | `IP_0001` |
| MAC Address | 주소 패턴 | `MAC_ADDRESS_0001` |
| Hostname, Server Name | 관련 필드 | `HOST_0001` 또는 리소스 가명 |
| 내부 도메인 | 관련 필드 및 `.internal`, `.corp`, `.local` 등 | `DOMAIN_0001` |
| Endpoint | URL 호스트, 명시적 포트, Gateway 관련 필드, 지정 호스트 | `endpoint-0001.invalid:0` 등 |
| Database Name | 관련 필드 | `RESOURCE_0001` 등 |
| Cluster, Namespace, Pod, Deployment, Service | 관련 필드 | `RESOURCE_0001` 등 |
| Repository, 내부 리소스 경로 | 관련 필드 | `RESOURCE_0001` 등 |
| System / Application Name | `system`, `system_name`, `application_name` 및 일부 프롬프트 예시 | `SYSTEM_0001` 등 |
| AI Gateway 명칭 | 관련 필드 및 `사내 명칭 게이트웨이` 문맥 | `GATEWAY_0001` |
| AI Gateway 접속 주소 | `ai-`, `llm-`, `aimember`, `gateway` 등 호스트 문맥 및 `llm_gateway_url`, `aimember_endpoint`, `base_url`, `endpoint` 등 필드 | `https://endpoint-0001.invalid:0` 등 |
| 별도 Gateway Port 필드 | `llm_gateway_port`, `aimember_port`, `gateway_port` 등 지정 필드의 정수 리터럴 | `0` (가상 포트) |
| URL 내 일부 인증 파라미터 | `api_key`, `token`, `access_token`, `password`, `client_secret` 등 정해진 쿼리 키 | `REDACTED` |
| LLM Model Alias | 모델 관련 필드 및 `모델 별칭:` 선언문 | `MODEL_0001` |
| Incident / Candidate / Event / Evidence ID | 관련 필드, 단순 배열, 접두어 기반 ID 패턴 | `INCIDENT_0001`, `CANDIDATE_0001`, `EVENT_0001`, `EVIDENCE_0001` |
| Recommendation / Request / Trace ID | 관련 필드 및 일부 접두어 패턴 | `REC_0001`, `REQUEST_0001`, `TRACE_0001` 등 |

### 3.3.1. Endpoint 탐지 및 치환 정책 (v2.1)

v2.0에서는 일반 URL이 기본적으로 검토 대상으로만 분류되었습니다. 따라서 `.net`, `.com` 등 일반 도메인을 사용하는 사내 LLM Gateway가 탐지되지 않는 경우가 있었습니다.

v2.1은 전체 입력 파일에서 먼저 대상 호스트를 수집한 후, 같은 호스트가 반복 등장하는 URL 또는 호스트명에 일관된 가명을 적용합니다. 호스트명 비교는 대소문자를 구분하지 않습니다.

| 대상 | 처리 방식 |
| --- | --- |
| Gateway 관련 호스트명, 내부 도메인 URL | 호스트 자동 치환 |
| 공개 주소 예외 목록에 없는 URL의 명시적 포트 | 호스트와 포트를 자동 치환 |
| 일반 도메인 형태의 Endpoint 설정값 | 관련 필드 문맥을 이용하여 호스트 치환 |
| 호스트:포트 형태의 문자열 | 유효한 호스트 및 포트 후보를 탐지하여 치환 (일부 파일명 확장자 제외) |
| 지정 호스트 목록 | `--endpoint-hosts`에 등록한 호스트를 우선 치환 대상으로 지정 |
| 동일 호스트의 반복 출현 | 동일 실행 내 동일 호스트 가명 사용 |
| 이미 생성된 `endpoint-NNNN.invalid` | 기존 번호 예약, 자동 Endpoint 치환 제외 |
| 명시적 원본 포트 | 고정 대체값 `0` 사용, 원본 포트 번호를 보존하지 않음 |
| URL 스킴 및 API 경로 | 기본 유지, 기존 인증정보 및 식별정보 규칙은 계속 적용 |
| 일부 AWS 공식 서비스 Endpoint, 공개 API/문서 주소, localhost 및 예시 도메인 | 신규 Endpoint 규칙의 자동 치환 예외 |
| 기타 명확하지 않은 일반 URL | `URL_OR_ENDPOINT_REVIEW`로 검토 |
| 치환된 Endpoint URL의 쿼리 또는 Fragment | `ENDPOINT_QUERY_REVIEW`로 원본 위치 기록 |

`.invalid`는 실제 접속에 사용하는 도메인이 아니며 `:0`은 운영 포트를 보존하지 않는 의도적인 가상값입니다. 포트별 구분 정보는 유지되지 않습니다. 호스트 가명은 실행 간 영속성을 보장하지 않습니다.

공개 주소 예외는 제한된 목록 및 패턴에 기반합니다. DNS 조회로 실제 공개 여부를 확인하지 않습니다. 목록에 없는 공개 사이트의 명시적 포트나 Endpoint 필드도 가공될 수 있습니다. 반대로 일반 도메인 형태의 내부 주소가 문맥 없이 등장하면 놓칠 수 있습니다. AWS의 고객별 리소스 Endpoint 전체를 공개 예외로 처리하지 않습니다.

### 3.4. 개인정보 및 기업 식별정보

| 탐지 대상 | 탐지 기준 | 처리 방식 |
| --- | --- | --- |
| 사용자명, 성명 | 관련 필드 | `USER_0001` |
| 사번, 고객 ID, 회원 ID | 관련 필드 | `IDENTITY_0001` |
| 이메일 | 관련 필드 및 이메일 패턴 | `PERSONAL_DATA_0001` 또는 `EMAIL_0001` 등 |
| 휴대전화 번호 | 관련 필드 및 국내 전화번호 패턴 | 가명 치환 |
| 주민등록번호 | 관련 필드 및 국내 번호 패턴 | 가명 치환 |
| 생년월일, 주소, 우편번호 | 관련 필드 | 가명 치환 |
| 여권번호, 운전면허번호 | 관련 필드 | 가명 치환 |
| 은행 계좌번호, 카드번호 | 관련 필드 | 가명 치환 |
| 고객사명, 회사명, 프로젝트명 | 관련 필드, 일부 원천데이터 표제 문맥 및 사용자 정의 키워드 | `CUSTOMER_0001`, `PROJECT_0001` 또는 등록 키워드 가명 등 |
| 작업자·변경 수행자 | `actor`, `operator`, `modified_by` 등 및 일부 `작업자 명칭` 문맥 | `USER_0001` |
| 조직명, Tenant | 관련 필드 | `RESOURCE_0001` 등 |
| 사용자 정의 기밀정보 | `keywords.txt`의 문자열 | `CUSTOM_KEYWORD_0001` 등 |

위 가명은 예시입니다. 인증정보 필드와 패턴이 겹칠 경우 우선순위에 따라 치환 범위가 달라집니다. 실제 치환명은 탐지 규칙과 기존 매핑에 따라 달라질 수 있습니다. 필드명 기반 규칙은 모든 비정형 문장이나 배열·중첩 구조를 해석하는 방식이 아닙니다. 일부 명칭은 먼저 식별된 유형의 가명이 재사용될 수 있습니다.

## 4. 탐지 로직

| 탐지 방식 | 설명 |
| --- | --- |
| Field-based Detection | 사전 정의된 필드명 및 변수명 기반 탐지 |
| Pattern-based Detection | 정규표현식을 활용한 ARN, IP, Token 등의 패턴 탐지 |
| Endpoint Detection | URL authority, Gateway 설정 필드, 호스트:포트 및 전체 입력 내 동일 호스트 반복 탐지 |
| Contextual Detection | 문자열 내부 Key-Value, 작업자·자원 변경 이벤트·알람·게이트웨이·원천데이터 표제 등 지정 문맥 탐지 |
| Array Detection | 지정된 필드의 단순 문자열 배열에서 식별값 추출 |
| Resource-list Detection | AWS Health 설명문의 영향 자원 목록에서 이름별 추출 |
| Keyword-based Detection | 사용자가 등록한 기밀 문자열 탐지 (대소문자 무시) |
| Known-value Detection | 앞서 식별한 일부 명칭이 문서에 반복 등장하는 경우 추가 치환 |

필드명은 대소문자와 구분 문자를 정규화하여 검사합니다. 예를 들어 `roleName`, `role_name`, `ROLE_NAME`, `role-name`은 동일한 필드 유형으로 처리할 수 있습니다.

중복 탐지 시 다음 우선순위로 겹치는 치환 범위를 선택합니다.

| 우선순위 | 처리 대상 |
| --- | --- |
| 1 | PEM 개인키 블록 |
| 2 | 인증정보 관련 필드 |
| 3 | 내부 Endpoint 호스트·포트 및 일부 URL 쿼리 인증값 |
| 4 | AWS ARN 패턴 |
| 5 | 고위험 인증정보 및 서명 URL 패턴 |
| 6 | AWS Health 영향 자원 목록 |
| 7 | 사용자 정의 키워드 |
| 8 | 지정 문맥, 문자열 배열 및 일반 식별정보 필드 |
| 9 | 일반 식별정보 패턴 |
| 10 | 이미 식별한 일부 명칭의 반복 등장 |

## 5. 데이터 처리 및 관리 정책

| 관리 기준 | 적용 정책 |
| --- | --- |
| Credential Redaction | 비밀번호, 비밀키, 토큰 등은 `REDACTED` 처리 |
| Pseudonymization | 사용자·리소스 식별정보를 가명으로 치환 |
| Consistent Mapping | 동일 실행의 여러 파일에서 식별값에 일관된 가명 적용 지향 |
| Existing Alias Reservation | 기존 유형별 가명 번호를 먼저 예약하여 신규 가명과 충돌 방지 |
| Evaluation Data Preservation | 비용, 사용률, 보안 현황 및 시각을 일괄 변경하지 않고 검토 대상으로 분리 |
| Structure Preservation | 기존 텍스트 구조 및 확장자 유지 지향 |
| Original Preservation | 원본 파일 수정·삭제 없음 |
| Output Isolation | 별도 파일 또는 디렉터리에 결과 저장 |
| Overwrite Protection | 기존 출력 경로에 덮어쓰기 금지 |
| Offline Processing | 외부 API 호출 및 네트워크 통신 없음 |
| Custom Rules | 사용자 정의 기밀정보 키워드 지원 |
| Review Required | 가공 결과 및 미처리 대상에 대한 수동 검증 필요 |

## 6. 자동 치환 예외 및 검토 대상

다음 패턴은 단독 탐지 시 자동 치환하지 않고 유형별 검토 건수에 집계합니다. 단, 명시적인 필드명이나 다른 치환 규칙에 해당하면 처리될 수 있습니다.

| 대상 | 기본 처리 방식 |
| --- | --- |
| 자동 Endpoint 탐지 기준에 해당하지 않는 일반 URL | 검토 대상 |
| 치환된 Endpoint URL의 쿼리 또는 Fragment | 원본 위치 검토 (`ENDPOINT_QUERY_REVIEW`) |
| UUID | 검토 대상 |
| 카드번호 의심 패턴 | 검토 대상 (Luhn 검사 적용) |
| 여권번호 의심 패턴 | 검토 대상 |
| 국내 유선전화번호 의심 패턴 | 검토 대상 |
| 따옴표 없는 숫자형 식별정보 일부 | 데이터 타입 손상을 피하기 위해 검토 대상으로 분류 (다른 패턴에 해당할 수 있음) |

일부 AWS 공식 도메인, Loopback IP, Null/Boolean, 기존 마스킹 값 및 환경변수 표현식은 해당 예외 규칙에 일치하면 유지됩니다. 다른 규칙에 의해 치환될 가능성은 있습니다.

### 6.1. 업무 기밀 및 평가 데이터 검토

| 검토 대상 | 보고서 유형 | 처리 정책 |
| --- | --- | --- |
| 실제 청구 비용, 단가, 절감액 | `BUSINESS_COST` | 기본 유지, 외부 제공 승인 확인 |
| CPU·메모리 수치, 임계치 | `OPERATING_METRICS` | 기본 유지, 평가 목적 및 공개 범위 확인 |
| 보안그룹 개방, 오래된 접근 키, 미사용 계정 현황 | `SECURITY_POSTURE` | 기본 유지, 보안정보 공개 범위 확인 |
| 날짜 및 작업 시각 | `OPERATION_TIMESTAMP` | 기본 유지, 시간 정보 공개 필요성 검토 |
| 프롬프트, 내부 검증 및 처리 관련 표현 | `INTERNAL_LOGIC` | 기본 유지, 내부 기술정보 공개 가능 여부 검토 |

정량적 평가에 필요한 실제 수치와 실패 사례는 임의로 수정하지 않습니다. 기밀성 검토 후 별도 데이터 가공이 필요할 수 있으며, 이 과정에서 원천데이터·프롬프트·LLM 응답 사이의 수치 및 시간 관계를 유지해야 합니다.

등록되지 않은 고유명사, 내부 테이블명, 비정형 업무 정보는 `keywords.txt` 또는 수동 검토로 보완합니다. 공개 AWS 서비스명 일부는 보존하되 모든 공식 서비스명을 포괄하지는 않습니다.

## 7. 가공 전후 예시

아래는 가상의 CloudTrail 기반 데이터입니다.

**Before**

```json
{
  "category": "iam",
  "event_name": "PutRolePolicy",
  "profile": "demo-ops",
  "change_detail": "roleName=demo-batch-role, policyName=demo-policy",
  "resource_name": "demo-policy",
  "username": "demo-user"
}
```

**After**

```json
{
  "category": "iam",
  "event_name": "PutRolePolicy",
  "profile": "PROFILE_0001",
  "change_detail": "roleName=ROLE_0001, policyName=POLICY_0001",
  "resource_name": "POLICY_0001",
  "username": "USER_0001"
}
```

### 7.1. LLM 입력·출력 및 영향 자원명 치환

**Before**

```text
CloudWatch 알람 상태 변화 확인: demo-batch-errors
LAMBDA / 예정 변경 / 일정 2027-01-01 / 영향 자원 2개(DemoFunctionA, DemoFunctionB)
```

**After**

```text
CloudWatch 알람 상태 변화 확인: ALARM_0001
LAMBDA / 예정 변경 / 일정 2027-01-01 / 영향 자원 2개(FUNCTION_0001, FUNCTION_0002)
```

위 예시는 가상 데이터이며, 실제 번호는 입력 순서와 기존 가명 번호에 따라 달라질 수 있습니다.

### 7.2. LLM Gateway 주소 및 포트 치환 (v2.1)

아래 주소 및 값은 설명용 가상 데이터입니다.

**Before**

```python
llm_gateway_url = "https://ai-inference.demo-company.net:8443/v1/chat/completions"
llm_gateway_port = 8443
expected_url = "https://ai-inference.demo-company.net:8443/v1/chat/completions"
public_url = "https://docs.aws.amazon.com/sagemaker/"
```

**After**

```python
llm_gateway_url = "https://endpoint-0001.invalid:0/v1/chat/completions"
llm_gateway_port = 0
expected_url = "https://endpoint-0001.invalid:0/v1/chat/completions"
public_url = "https://docs.aws.amazon.com/sagemaker/"
```

호스트와 포트만 별도로 치환하므로 API 경로와 코드 구조를 보존하는 데 유리합니다. 다만 기존 범용 치환 규칙을 함께 사용하므로 원본 코드와 동일한 실행 동작을 보장하지 않습니다.

## 8. 지원 파일 형식

| 구분 | 주요 확장자 | 지원 |
| --- | --- | --- |
| 문서 | MD, TXT, RST | O |
| 정형 데이터 | JSON, JSONL, NDJSON, XML | O |
| 설정 파일 | YAML, INI, CONF, ENV, TOML | O |
| 소스코드 | PY, JS, TS, JAVA, GO, C, CPP 등 | O |
| 스크립트 | PS1, SH, BAT, CMD | O |
| IaC | TF, TFVARS, HCL | O |
| 로그 | LOG, OUT | O |
| 웹 | HTML, CSS | O |
| 테이블 데이터 | CSV, TSV | X |
| 오피스 문서 | XLSX, DOCX, PPTX | X |
| 기타 | PDF, 이미지, 압축파일 | X |

일부 의존성·버전 관리 디렉터리 및 지원하지 않는 인코딩의 파일은 제외됩니다. `config.yaml.example`과 같이 마지막 확장자가 지원 목록에 없는 파일은 제외될 수 있으므로 복사본의 파일명을 `config.example.yaml`로 변경하여 처리합니다. 지원하지 않는 파일은 출력에 복사되지 않습니다. 미처리 파일이 있으면 종료 코드는 1입니다.

## 9. 제약사항 및 보안 주의사항

규칙 기반 도구로 모든 민감정보의 탐지 및 제거를 보장하지 않습니다.

미등록 고객사명, 내부 업무 로직 및 비정형 기밀정보는 누락될 수 있습니다.

고엔트로피 기반 자동 치환 및 실행 간 가명 매핑의 영속성은 지원하지 않습니다.

파일명 및 디렉터리명 자체는 치환하지 않습니다.

URL 경로, 쿼리, Fragment 또는 동적으로 조립된 주소에 포함된 모든 기밀정보를 탐지하지는 못합니다. 원본 포트가 별도의 일반 `port` 변수나 코드 표현식으로만 등장하는 경우도 자동 치환 대상이 아닐 수 있습니다. 추가 호스트 목록 및 수동 검토를 사용합니다.

일부 규칙은 일반 값까지 치환할 수 있으며, JSON 데이터 타입과 소스코드 실행 유효성을 보장하지 않습니다. JSON 전체를 파싱해 변환하는 도구가 아니므로 복잡한 이스케이프, 중첩 구조, 비정형 문장은 놓칠 수 있습니다.

검토 전용 패턴과 업무 기밀 검토 후보는 자동 삭제되지 않습니다. `--review-report`는 원본 위치 및 유형을 제공하지만 모든 기밀정보를 식별하거나 결과의 안전성을 인증하지 않습니다.

결과 파일을 외부에 공유하기 전에 원본 대비 잔존 민감정보 및 데이터 구조를 검증해야 합니다.

원본 데이터, 가공 결과, 검토 보고서 및 고객사 정보가 포함된 `keywords.txt` 및 `endpoint_hosts.txt`는 공개 Repository에 게시하지 않는 것을 권장합니다. 가명화는 원본 데이터의 외부 반출 승인이나 법적 익명화를 대체하지 않습니다.

이 도구는 완전한 익명화(Anonymization)가 아닌 규칙 기반 민감정보 정제(Sanitization) 및 가명 처리(Pseudonymization)를 목적으로 합니다.

## 10. 변경 이력

| 버전 | 개선 내용 |
| --- | --- |
| 1.0 | 필드명, 패턴, 키워드 기반 오프라인 자동 비식별화 |
| 2.0 | 비정형 문맥·영향 자원·배열·추적 ID·일부 마스킹 계정번호·서명 URL 처리 확장, 기존 가명 충돌 방지, 검토 위치 보고서 추가 |
| 2.1 | LLM Gateway 및 내부 Endpoint의 호스트·포트 자동 치환, 동일 호스트 반복 탐지, 일부 URL 쿼리 인증값 제거, 공개 주소 예외, 사용자 지정 호스트 목록 지원 |

## 11. 검증 결과 및 운영 권장사항

| 검증 항목 | 결과 |
| --- | --- |
| 실제 제공된 기존 가공 ZIP 내 Gateway 노출 위치 (2개 Python 파일, 4개 URL) | 원본 호스트 미잔존 및 포트 0 치환 확인 |
| 가상 Gateway URL, 별도 포트 필드, IPv4/IPv6 URL, 반복 호스트 | 치환 확인 |
| 일부 AWS 공식 Endpoint, 공개 문서/API URL, localhost, 예시 URL | 유지 확인 |
| 가상 데이터의 비용 및 CPU 수치 | 유지 확인 |
| 기존 비Endpoint 규칙의 가상 회귀 케이스 | v2.0과 동일 출력 확인 |
| 신규 스크립트 Python 문법 검사 | 통과 |

실제 최초 원본 Repository 전체의 문법 및 애플리케이션 실행 검증을 수행한 것은 아닙니다. 가공본은 외부 검토 및 AI 평가 자료용으로 사용하며, 운영 배포용으로 사용하지 않습니다.

GOVP-002 평가 자료 준비 시 최초 원본 소스코드 복사본을 대상으로 다음과 같이 실행합니다.

```powershell
py .\sensitive_sanitize_v2.1.py .\source_target --output .\source_sanitized_v21 --review-report .\source_review_v21.csv
```

`source_sanitized_v21`이 결과 폴더입니다. `source_review_v21.csv`는 원본 파일의 검토 위치를 기록합니다. 기존 출력 경로를 덮어쓰지 않습니다. 검토 대상 URL, 식별번호 및 인증정보를 확인한 뒤 승인된 환경에 결과물을 제공합니다.
