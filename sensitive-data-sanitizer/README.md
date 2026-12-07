2. 민감정보 탐지 및 조치 기준
실제 작성된 sensitive_sanitize.py의 소스코드를 다시 확인하여 현재 구현된 기준으로 정리했습니다.
2.1. 인증 및 접근 정보
탐지 대상	탐지 기준	조치 방법
Password	필드명 및 변수명	REDACTED
Secret Key	필드명 및 변수명	REDACTED
Access Key ID	필드명 및 AWS 키 패턴	ACCESS_KEY_0001
API Key	필드명 및 키 패턴	REDACTED
Access Token	필드명 및 변수명	REDACTED
Session Token	필드명 및 변수명	REDACTED
Private Key	PEM 시작·종료 패턴	전체 블록 삭제 후 치환
JWT	토큰 문자열 패턴	REDACTED
GitHub Token	고유 토큰 패턴	REDACTED
GitLab Token	고유 토큰 패턴	REDACTED
Slack Token	고유 토큰 패턴	REDACTED
Google API Key	고유 키 패턴	REDACTED
Authorization	Bearer, Basic 인증 패턴	인증값 치환
URL 인증정보	URL 내 ID 및 Password	인증값 치환
DB Connection String	필드명 및 변수명	REDACTED
Cookie	필드명 및 변수명	REDACTED
SAS Signature	URL 서명 패턴	서명값 치환

2.2. 클라우드 및 인프라 식별정보
탐지 대상	탐지 기준	조치 방법
AWS Account ID	필드명 및 독립된 12자리 숫자	가상의 12자리 숫자
AWS Profile	필드명	PROFILE_0001
AWS ARN	ARN 문자열 패턴	구조 유지 및 식별값 치환
IAM Principal ID	필드명 및 AIDA, AROA 등	PRINCIPAL_0001
IAM User	필드명	USER_0001
IAM Role	필드명	ROLE_0001
IAM Policy	필드명	POLICY_0001
EC2 Instance	필드명 및 ID 패턴	RESOURCE_0001
VPC	필드명 및 ID 패턴	RESOURCE_0001
Subnet	필드명 및 ID 패턴	RESOURCE_0001
Security Group	필드명 및 ID 패턴	RESOURCE_0001
ENI	필드명 및 ID 패턴	RESOURCE_0001
EBS Volume	필드명 및 ID 패턴	RESOURCE_0001
Snapshot / AMI	필드명 및 ID 패턴	RESOURCE_0001
TGW / NAT / IGW	리소스 ID 패턴	RESOURCE_0001
S3 Bucket	필드명 및 S3 URI	BUCKET_0001
S3 Object	필드명 및 S3 URI	가명 치환
Load Balancer	필드명	RESOURCE_0001
Lambda Function	필드명	RESOURCE_0001
KMS Key ID	필드명	RESOURCE_0001
CloudFormation Stack	필드명	RESOURCE_0001

2.3. 네트워크 및 내부 시스템 정보
탐지 대상	탐지 기준	조치 방법
IPv4	정규표현식 및 IP 유효성 검사	IP_0001
IPv6	정규표현식 및 IP 유효성 검사	IP_0001
CIDR	IP 및 서브넷 패턴	IP_0001
MAC Address	MAC 주소 패턴	가명 치환
Hostname	필드명	HOST_0001
내부 도메인	필드명 및 도메인 패턴	DOMAIN_0001
Endpoint	필드명	RESOURCE_0001
Database Name	필드명	RESOURCE_0001
Cluster Name	필드명	RESOURCE_0001
Namespace	필드명	RESOURCE_0001
Pod Name	필드명	RESOURCE_0001
Deployment Name	필드명	RESOURCE_0001
Service Name	필드명	RESOURCE_0001
Repository Name	필드명	RESOURCE_0001
내부 리소스 경로	필드명	RESOURCE_0001

2.4. 개인정보 및 기업 식별정보
탐지 대상	탐지 기준	조치 방법
사용자 이름	필드명	USER_0001
성명	필드명	USER_0001
사번	필드명	IDENTITY_0001
이메일	필드명 및 이메일 패턴	가명 치환
휴대전화 번호	필드명 및 국내 전화번호 패턴	가명 치환
주민등록번호	필드명 및 번호 패턴	가명 치환
생년월일	필드명	가명 치환
거주지 주소	필드명	가명 치환
우편번호	필드명	가명 치환
여권번호	필드명	가명 치환
운전면허번호	필드명	가명 치환
은행 계좌번호	필드명	가명 치환
카드번호	필드명	가명 치환
고객사명	필드명 또는 사용자 정의 키워드	CUSTOMER_0001 등
회사명	필드명 또는 사용자 정의 키워드	COMPANY_0001 등
프로젝트명	필드명 또는 사용자 정의 키워드	PROJECT_0001 등
조직명 및 Tenant	필드명	RESOURCE_0001


3. 민감정보 탐지 로직
현재 소스코드는 크게 다섯 가지 탐지 방식을 사용합니다.
탐지 방식	설명	예시
Field-based Detection	사전 정의된 필드명 기반 탐지	username, password
Pattern-based Detection	정규표현식 기반 탐지	ARN, IP, Access Key
Contextual Detection	문자열 내부의 Key-Value 구조 탐지	roleName=prod-role
Keyword-based Detection	사용자 정의 기밀정보 탐지	keywords.txt
Known-value Detection	앞서 식별한 특정 값이 문서 내 다른 위치에 반복 등장하는지 탐지	내부 Role명 반복 등장

필드명은 대소문자 및 일부 특수문자를 정규화하여 검사합니다.

예를 들어 아래 항목들은 동일한 필드 유형으로 인식합니다.
roleName
role_name
RoleName
ROLE_NAME
role-name


4. 민감정보 처리 및 관리 정책
관리 기준	적용 정책
Credential Redaction	인증정보는 REDACTED로 치환
Pseudonymization	식별정보는 범용 가명으로 치환
Consistent Mapping	동일 실행 내 동일 유형·식별값에 일관된 가명 적용
Structure Preservation	기존 문서 구조 및 파일 형식 유지 지향
Original Preservation	원본 파일 수정 및 삭제 금지
Output Isolation	별도 경로에 가공 파일 생성
Overwrite Protection	기존 결과 파일 덮어쓰기 방지
Offline Processing	외부 API 및 네트워크 통신 미사용
Dependency-free	Python 표준 라이브러리만 사용
Custom Rules	사용자 정의 키워드 추가 지원
Data Minimization	불필요한 식별정보 치환 및 일반 기술정보 유지
Review Required	자동 가공 후 수동 검증 필요

처리 우선순위
01
Private Key
개인키 전체 블록

02
AWS ARN
복합 리소스 식별정보

03
Credential Field
인증정보 관련 필드

04
Credential Pattern
토큰 및 인증정보 패턴

05
Custom Keyword
사용자 정의 기밀정보

06
Identifier Field
사전 정의된 식별정보 필드

07
General Pattern
IP, 이메일, 리소스 ID 등

08
Known Value
이미 식별된 명칭의 반복 등장


여러 탐지 규칙이 동일 문자열에 중복 적용되는 경우 우선순위에 따라 처리합니다.
5. 자동 치환 제외 및 검토 대상
불필요한 데이터 손상을 방지하기 위해 다음 항목은 예외 또는 수동 검토 대상으로 처리합니다.
대상	처리 정책
일반 URL	패턴 탐지 후 자동 치환하지 않음
UUID	탐지 후 자동 치환하지 않음
카드번호 의심 패턴	탐지 후 자동 치환하지 않음
여권번호 의심 패턴	탐지 후 자동 치환하지 않음
일반 유선전화번호 패턴	탐지 후 자동 치환하지 않음
localhost / Loopback IP	유지
일부 AWS 공식 서비스 도메인	유지
Null / Boolean	유지
기존 마스킹 값	유지
환경변수 참조 표현식	유지
일반 설명 및 주석	전체 치환하지 않고 등록된 패턴 중심 검사

단, 카드번호나 여권번호처럼 검토 대상으로 분류된 정보라도 명시적인 민감정보 필드에 포함되어 있다면 자동 치환될 수 있습니다.
6. 지원 파일 형식
구분	확장자	지원 여부
문서	MD, TXT, RST	O
정형 데이터	JSON, JSONL, XML	O
설정 파일	YAML, INI, CONF, ENV, TOML	O
소스코드	Python, Java, JS, Go, C 등	O
스크립트	PowerShell, Shell, BAT	O
IaC	Terraform, HCL, TFVars	O
로그	LOG, OUT	O
웹	HTML, CSS	O
테이블 데이터	CSV, TSV	X
오피스 문서	XLSX, DOCX, PPTX	X
기타	PDF, 이미지, 압축파일	X
