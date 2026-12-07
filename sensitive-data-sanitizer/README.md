# Sensitive Data Sanitizer

AI 활용 및 외부 데이터 공유에 앞서 민감정보를 탐지하고 비식별화하는 오프라인 Python 도구입니다.

CloudTrail 로그, Markdown 문서, 소스코드 및 설정 파일을 대상으로 사전 정의된 필드명, 정규표현식, 사용자 정의 키워드를 활용하여 인증정보와 내부 식별정보를 치환합니다.

## 1. 주요 기능

| 기능 | 설명 |
| --- | --- |
| 자동 비식별화 | 민감정보 탐지 및 범용 가명 치환 |
| 일관된 가명 처리 | 동일 실행 내 동일 식별정보에 일관된 매핑 적용 지향 |
| 원본 보존 | 동일 확장자의 가공 파일을 별도 생성 |
| 일괄 처리 | 단일 파일 또는 디렉터리 재귀 처리 |
| 사용자 정의 규칙 | 기밀정보 키워드 추가 지원 |
| 로컬 실행 | 외부 API 호출 및 네트워크 통신 없음 |

## 2. 실행 환경 및 사용 방법

Python 3.9 이상 및 Python 표준 라이브러리 사용 (별도 패키지 설치 불필요).

실행 명령어는 Windows PowerShell 기준입니다.

### 단일 파일 가공

```powershell
py .\sensitive_sanitizer.py ".\target\sample.md"
```

결과: `target/sample_sanitized.md`

### 디렉터리 일괄 가공

```powershell
py .\sensitive_sanitizer.py .\target
```

결과: `target_sanitized/` (원본 디렉터리 구조 유지)

### 출력 경로 지정

```powershell
py .\sensitive_sanitizer.py .\target --output .\sanitized_v2
```

### 사용자 정의 키워드 적용

```powershell
py .\sensitive_sanitizer.py .\target --keywords .\keywords.txt
```

`keywords.txt`는 UTF-8 텍스트 파일이며, 고객사명이나 내부 프로젝트명 등 추가 탐지할 문자열을 한 줄에 하나씩 입력합니다. 빈 줄과 `#`으로 시작하는 주석은 무시합니다.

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

### 3.2. 클라우드 및 인프라 식별정보

| 탐지 대상 | 탐지 기준 | 처리 방식 |
| --- | --- | --- |
| AWS Account ID | 필드명, ARN, 독립된 12자리 숫자 | 12자리 대체 숫자 또는 가명 |
| AWS Profile | 필드명 | `PROFILE_0001` |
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

### 3.3. 네트워크 및 내부 시스템 정보

| 탐지 대상 | 탐지 기준 | 처리 방식 |
| --- | --- | --- |
| IPv4, IPv6, CIDR | 주소 패턴 및 유효성 검사, 관련 필드 | `IP_0001` |
| MAC Address | 주소 패턴 | `MAC_ADDRESS_0001` |
| Hostname, Server Name | 관련 필드 | `HOST_0001` 또는 리소스 가명 |
| 내부 도메인 | 관련 필드 및 `.internal`, `.corp`, `.local` 등 | `DOMAIN_0001` |
| Endpoint, Database Name | 관련 필드 | `RESOURCE_0001` 등 |
| Cluster, Namespace, Pod, Deployment, Service | 관련 필드 | `RESOURCE_0001` 등 |
| Repository, 내부 리소스 경로 | 관련 필드 | `RESOURCE_0001` 등 |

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
| 고객사명, 회사명, 프로젝트명 | 관련 필드 및 사용자 정의 키워드 | `CUSTOMER_0001`, `COMPANY_0001`, `PROJECT_0001` 등 |
| 조직명, Tenant | 관련 필드 | `RESOURCE_0001` 등 |
| 사용자 정의 기밀정보 | `keywords.txt`의 문자열 | `CUSTOM_KEYWORD_0001` 등 |

위 가명은 예시입니다. 인증정보 필드와 패턴이 겹칠 경우 우선순위에 따라 치환 범위가 달라집니다. 실제 치환명은 탐지 규칙과 기존 매핑에 따라 달라질 수 있습니다. 필드명 기반 규칙은 모든 비정형 문장이나 배열·중첩 구조를 해석하는 방식이 아닙니다.

## 4. 탐지 로직

| 탐지 방식 | 설명 |
| --- | --- |
| Field-based Detection | 사전 정의된 필드명 및 변수명 기반 탐지 |
| Pattern-based Detection | 정규표현식을 활용한 ARN, IP, Token 등의 패턴 탐지 |
| Contextual Detection | `roleName=value`와 같은 문자열 내부 Key-Value 구조 탐지 |
| Keyword-based Detection | 사용자가 등록한 기밀 문자열 탐지 (대소문자 무시) |
| Known-value Detection | 앞서 식별한 일부 명칭이 문서에 반복 등장하는 경우 추가 치환 |

필드명은 대소문자와 구분 문자를 정규화하여 검사합니다. 예를 들어 `roleName`, `role_name`, `ROLE_NAME`, `role-name`은 동일한 필드 유형으로 처리할 수 있습니다.

중복 탐지 시 다음 우선순위로 겹치는 치환 범위를 선택합니다.

| 우선순위 | 처리 대상 |
| --- | --- |
| 1 | PEM 개인키 블록 |
| 2 | AWS ARN 패턴 |
| 3 | 인증정보 관련 필드 |
| 4 | 고위험 인증정보 패턴 |
| 5 | 사용자 정의 키워드 |
| 6 | 일반 식별정보 필드 |
| 7 | 일반 식별정보 패턴 |
| 8 | 이미 식별한 일부 명칭의 반복 등장 |

## 5. 데이터 처리 및 관리 정책

| 관리 기준 | 적용 정책 |
| --- | --- |
| Credential Redaction | 비밀번호, 비밀키, 토큰 등은 `REDACTED` 처리 |
| Pseudonymization | 사용자·리소스 식별정보를 가명으로 치환 |
| Consistent Mapping | 동일 실행에서 동일 유형·값에 일관된 매핑 적용 지향 |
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
| 일반 URL | 검토 대상 |
| UUID | 검토 대상 |
| 카드번호 의심 패턴 | 검토 대상 (Luhn 검사 적용) |
| 여권번호 의심 패턴 | 검토 대상 |
| 국내 유선전화번호 의심 패턴 | 검토 대상 |

일부 AWS 공식 도메인, Loopback IP, Null/Boolean, 기존 마스킹 값 및 환경변수 표현식은 해당 예외 규칙에 일치하면 유지됩니다. 다른 규칙에 의해 치환될 가능성은 있습니다.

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

일부 의존성·버전 관리 디렉터리 및 지원하지 않는 인코딩의 파일은 제외됩니다.

## 9. 제약사항 및 보안 주의사항

규칙 기반 도구로 모든 민감정보의 탐지 및 제거를 보장하지 않습니다.

미등록 고객사명, 내부 업무 로직 및 비정형 기밀정보는 누락될 수 있습니다.

고엔트로피 기반 자동 치환 및 실행 간 가명 매핑의 영속성은 지원하지 않습니다.

파일명 및 디렉터리명 자체는 치환하지 않습니다.

일부 규칙은 일반 값까지 치환할 수 있으며, JSON 데이터 타입과 소스코드 실행 유효성을 보장하지 않습니다.

검토 전용 패턴은 자동 삭제되지 않으며, 별도 상세 검사 보고서를 생성하지 않습니다.

결과 파일을 외부에 공유하기 전에 원본 대비 잔존 민감정보 및 데이터 구조를 검증해야 합니다.

원본 데이터, 가공 결과, 고객사 정보가 포함된 `keywords.txt`는 공개 Repository에 게시하지 않는 것을 권장합니다.

이 도구는 완전한 익명화(Anonymization)가 아닌 규칙 기반 민감정보 정제(Sanitization) 및 가명 처리(Pseudonymization)를 목적으로 합니다.
