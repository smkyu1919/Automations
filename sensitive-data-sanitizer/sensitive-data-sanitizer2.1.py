#!/usr/bin/env python3
"""Offline rule-based pseudonymizer v2.1. Python 3.9+, standard library only."""
import argparse
import bisect
import csv
import io
import ipaddress
import math
import os
import re
import sys
from collections import Counter
from pathlib import Path

TEXT_EXTS = set('txt log json jsonl ndjson csv tsv xml yaml yml ini cfg conf config env properties py js jsx ts tsx java jsp cs go rb php sh bash zsh ps1 psm1 bat cmd sql tf tfvars hcl toml md rst html htm css scss out lst c cpp h hpp rs kt kts groovy gradle scala pl pem key crt cer pub service rules policy ipynb vb asp aspx configmap'.split())
SPECIAL = {'dockerfile', 'makefile', 'jenkinsfile', 'pipfile', 'credentials', 'config', 'hosts', 'authorized_keys', 'id_rsa', 'id_ed25519', 'id_ecdsa', 'id_dsa', 'nginx.conf'}
SKIP_DIRS = {'.git', '.svn', '.hg', '__pycache__', 'node_modules', '.venv', 'venv', '.terraform'}
HIGH = 'HIGH'; MED = 'MEDIUM'; LOW = 'LOW'

# Keys are normalized: case, underscores, hyphens and dots are ignored.
KEYS = {}
def keygroup(kind, risk, names):
    for name in names.split():
        KEYS[re.sub(r'[^a-z0-9]', '', name.lower())] = (kind, risk)
keygroup('SECRET_OR_CREDENTIAL', HIGH, '''password passwd pwd passphrase db_password database_password root_password admin_password user_password secret secret_key secret_access_key aws_secret_access_key aws_session_token access_token refresh_token id_token session_token auth_token bearer_token api_token token api_key apikey client_secret client_password private_key encryption_key signing_key webhook_secret connection_string database_url authorization credentials credential cookie set_cookie x_api_key access_key_secret shared_secret sas_token''')
keygroup('ACCESS_KEY_ID', MED, 'access_key access_key_id aws_access_key_id aws_access_key accesskeyid')
keygroup('AWS_ACCOUNT_ID', MED, 'account_id account_number aws_account_id recipient_account_id owner_id source_account target_account payer_account_id linked_account_id account')
keygroup('IDENTITY_ARN', MED, 'arn user_arn role_arn resource_arn principal_arn session_issuer_arn policy_arn source_arn target_arn')
keygroup('IDENTITY_ID', MED, 'principal_id principalid user_id userid iam_user_id employee_id employee_number staff_id customer_id member_id identity_id subject_id')
keygroup('USER_OR_PERSON_NAME', MED, 'username user_name iam_username login login_name account_name full_name first_name last_name given_name family_name employee_name customer_name person_name display_name real_name userprincipalname')
keygroup('PERSONAL_DATA', MED, 'email email_address mail phone phone_number mobile mobile_number telephone address street_address home_address postal_address postcode zip_code birth_date date_of_birth dob resident_registration_number rrn ssn passport_number driver_license_number bank_account bank_account_number credit_card card_number')
keygroup('INTERNAL_RESOURCE', MED, '''profile profile_name aws_profile role_name policy_name resource_name resource_id instance_id instance_name bucket bucket_name bucketname function_name cluster_name cluster_id namespace pod_name deployment_name service_name database_name db_name db_instance_identifier db_cluster_identifier vpc_id subnet_id security_group_id group_id network_interface_id volume_id snapshot_id ami_id image_id load_balancer_name target_group_name key_name key_pair_name hosted_zone_id distribution_id repository_name project_name customer company company_name organization org_id tenant_id tenant_name client_id client_name internal_domain hostname host server_name endpoint internal_url source_ip source_ip_address destination_ip destination_ip_address private_ip private_ip_address public_ip public_ip_address ip_address domain domain_name dns_name user_agent invoked_by resource_names account_alias aws_account_alias service_account service_account_name stack_name stack_id stack_set_name certificate_arn kms_key_id key_id object_key s3_key secret_name parameter_name target_name source_name resource_path repository_url ldap_url''')
keygroup('REVIEW_FREE_TEXT', LOW, 'change_detail description comment remarks notes message error_message request_body response_body')
# Explicit identifier fields missing from the initial rules.
keygroup('ALARM_NAME', MED, 'alarm_name alarm_names cloudwatch_alarm_name')
keygroup('SG_NAME', MED, 'group_name security_group_name')
keygroup('SYSTEM_NAME', MED, 'system system_name application_name app_name workload_name')
keygroup('PROFILE_NAME', MED, 'profile profiles profile_name aws_profile')
keygroup('MODEL_NAME', MED, 'model_alias llm_model model_name model_id llm_model_name')
keygroup('GATEWAY_NAME', MED, 'gateway_name ai_gateway llm_gateway gateway_alias')
keygroup('TRACKING_ID', MED, 'incident_id candidate_id source_candidate_id event_id event_ids evidence_id evidence_ids recovery_evidence_id recovery_evidence_ids rec_id recommendation_id request_id correlation_id trace_id ticket_id')
keygroup('WORKSPACE_NAME', MED, 'workspace_id workspace_name grafana_workspace_id')
keygroup('FUNCTION_NAME', MED, 'function_name lambda_function_name function_arn')
keygroup('ENV_NAME', MED, 'environment_id environment_name cloud9_environment_id compute_environment compute_environment_name')
keygroup('CHATBOT_NAME', MED, 'chatbot_name chatbot_configuration_name configuration_name slack_channel_name teams_channel_name')
keygroup('RESOURCE_LIST', MED, 'affected_resources affected_resource resource_names resource_ids')
keygroup('CUSTOMER_NAME', MED, 'customer_name customer company_name company client_name')
keygroup('USER_OR_PERSON_NAME', MED, 'actor actor_name operator operator_name modified_by created_by requested_by status_owner')


# Exact literals plus contextual assignments; regexes intentionally conservative on credentials.
PATTERNS = [
    ('PRIVATE_KEY', HIGH, r'-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----'),
    ('AWS_ACCESS_KEY_ID', MED, r'(?<![A-Z0-9])(?:AKIA|ASIA|A3T[A-Z0-9])[A-Z0-9]{16}(?![A-Z0-9])'),
    ('AWS_PRINCIPAL_ID', MED, r'(?<![A-Z0-9])(?:AIDA|AROA|AIPA|AGPA|ANPA|ANVA|ASCA|APKA)[A-Z0-9]{16,28}(?![A-Z0-9])'),
    ('AWS_ARN', MED, r'\barn:aws(?:-[a-z0-9-]+)?:[a-z0-9-]+:[a-z0-9-]*:[^:\s\"\'`,;<>]*:[^\s\"\'`,;<>\]}]+'),
    ('POSSIBLE_AWS_ACCOUNT_ID', LOW, r'(?<![\w.-])\d{12}(?![\w.-])'),
    ('AWS_RESOURCE_ID', MED, r'\b(?:i|vpc|subnet|sg|sgr|eni|vol|snap|ami|igw|nat|tgw|vpce|rtb|acl|eipalloc|eipassoc|pcx|vgw|cgw|fs|fsap)-[0-9a-fA-F]{8,32}\b'),
    ('AWS_S3_URI', MED, r'\bs3://[a-zA-Z0-9._-]+(?:/[^\s\"\'`,;<>]*)?'),
    ('JWT', HIGH, r'\beyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\b'),
    ('GITHUB_TOKEN', HIGH, r'\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b'),
    ('GITLAB_TOKEN', HIGH, r'\bglpat-[A-Za-z0-9_-]{15,}\b'),
    ('SLACK_TOKEN', HIGH, r'\bxox[baprs]-[A-Za-z0-9-]{10,}\b'),
    ('GOOGLE_API_KEY', HIGH, r'\bAIza[0-9A-Za-z_-]{30,}\b'),
    ('POSSIBLE_API_TOKEN', HIGH, r'\b(?:sk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{20,}|sk_live_[A-Za-z0-9]{15,}|rk_live_[A-Za-z0-9]{15,})\b'),
    ('AUTHORIZATION_HEADER', HIGH, r'(?i)\b(?:bearer|basic)[ \t]+[A-Za-z0-9._~+/=-]{12,}'),
    ('URL_CREDENTIALS', HIGH, r'\b[a-zA-Z][a-zA-Z0-9+.-]*://[^\s/@:]+:[^\s/@]+@'),
    ('POSSIBLE_SAS_SIGNATURE', HIGH, r'(?i)(?:[?&]|\b)sig=[A-Za-z0-9%+/=._-]{16,}'),
    ('EMAIL', MED, r'(?i)(?<![\w.+-])[a-z0-9.!#$%&\'*+/=?^_`{|}~-]+@[a-z0-9-]+(?:\.[a-z0-9-]+)+'),
    ('KOREAN_MOBILE_PHONE', MED, r'(?<!\d)(?:\+82[ -]?(?:10|1[16789])|01[016789])[ .-]?\d{3,4}[ .-]?\d{4}(?!\d)'),
    ('POSSIBLE_KOREAN_LANDLINE', LOW, r'(?<!\d)(?:0(?:2|[3-6][1-5]|70)|\+82[ -]?(?:2|[3-6][1-5]|70))[ -]\d{3,4}[ -]\d{4}(?!\d)'),
    ('POSSIBLE_KOREAN_RRN', MED, r'(?<!\d)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])[- ]?[1-8]\d{6}(?!\d)'),
    ('POSSIBLE_KOREAN_PASSPORT', LOW, r'(?<![A-Z0-9])(?:[MSROD][0-9]{8}|[MSROD][0-9]{3}[A-Z][0-9]{4})(?![A-Z0-9])'),
    ('POSSIBLE_PAYMENT_CARD', LOW, r'(?<!\d)(?:\d[ -]?){12,18}\d(?!\d)'),
    ('IPV4_OR_CIDR', MED, r'(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?:/\d{1,2})?(?![\w.])'),
    ('POSSIBLE_IPV6_OR_CIDR', MED, r'(?<![\w:])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?:/\d{1,3})?(?![\w:])'),
    ('POSSIBLE_INTERNAL_DOMAIN', MED, r'(?i)\b(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+(?:internal|local|corp|lan|intranet|private|localdomain)\b'),
    ('URL_OR_ENDPOINT_REVIEW', LOW, r'(?i)\b(?:https?|ldaps?|ftp|sftp|jdbc:[a-z0-9]+)://[^\s\"\'`<>]+'),
    ('MAC_ADDRESS', MED, r'(?i)(?<![0-9a-f])(?:[0-9a-f]{2}[:-]){5}[0-9a-f]{2}(?![0-9a-f])'),
    ('POSSIBLE_UUID', LOW, r'(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b'),
]
PATTERNS = [(k, r, re.compile(p)) for k,r,p in PATTERNS]
PATTERNS += [(k, MED, re.compile(p)) for k,p in [
    ('SIGNED_URL_SECRET', r'(?i)[?&](?:X-Amz-Signature|X-Amz-Security-Token|X-Amz-Credential|X-Goog-Signature|X-Goog-Credential)=[^&#\s\"\'`<>]+'),
    ('MASKED_ACCOUNT', r'(?<![A-Za-z0-9])\d{1,11}\*{2,11}(?![A-Za-z0-9*])'),
    ('SG_NAME', r'\bk8s-elb-[0-9a-fA-F]{16,64}\b'),
    ('WORKSPACE_NAME', r'\bg-[0-9a-fA-F]{10}\b'),
    ('TRACKING_ID', r'\b(?:incident|candidate|event|evidence|rec)-[0-9a-fA-F]{8,64}\b'),
]]
# Contextual extraction from mixed Markdown, prompt prose and generated text.
CONTEXT_RULES = [(k,re.compile(p,re.M)) for k,p in [
    ('GATEWAY_NAME', r'사내[ \t]+(?P<value>[\w.-]+)[ \t]+게이트웨이'),
    ('PROFILE_NAME', r'항목[ \t]+[\d·,~–-]+은[ \t]+(?P<value>[A-Za-z0-9_.-]+)에서'),
    ('CUSTOMER_NAME', r'(?m)^\*\*원천데이터[^\r\n]*?—[ \t]+(?P<value>[가-힣A-Za-z0-9_.-]+)[ \t]+20\d{2}-\d{2}[ \t]*$'),
    ('RESOURCE_NAME', r'자원 변경 이벤트:[ \t]*(?P<value>[A-Za-z0-9_.-]+)(?=\()'),
    ('USER_OR_PERSON_NAME', r'작업자[ \t]+(?P<value>[A-Za-z0-9_.-]+)(?=[, )"\\]|$)'),
    ('ALARM_NAME', r'CloudWatch 알람 상태 변화 확인:[ \t]*(?P<value>[A-Za-z0-9_.-]+)'),
    ('SYSTEM_NAME', r'(?P<value>[A-Za-z0-9_.-]+)\s+시스템,\s*[A-Za-z0-9_.-]+'),
    ('ALARM_NAME', r'시스템,\s*(?P<value>[A-Za-z0-9_.-]+)(?=\))'),
]]
MODEL_LINE = re.compile(r'(?m)^[-* \t]*모델 별칭[ \t]*:[ \t]*(?P<values>[^\r\n(]+)')
IMPACT_LIST = re.compile(r'(?P<service>[A-Z][A-Z0-9_]*)[ \t]*/[^\r\n]*?영향 자원[ \t]+\d+개\((?P<values>[^)\r\n]+)\)')
ARRAY_FIELDS = re.compile(r'["\'](?P<key>[A-Za-z_][A-Za-z0-9_.-]*)["\'][ \t]*:[ \t\r\n]*\[(?P<values>[^\[\]{}]*?)\]', re.S)
ARRAY_LITERAL = re.compile(r'["\'](?P<value>[^"\'\\\r\n]+)["\']')
TAGGED_ID = re.compile(r'(?<![A-Za-z0-9_])([A-Z][A-Z_]+)_(\d{4,})(?![A-Za-z0-9_])')
PUBLIC_SERVICES = set('AmazonEC2 AmazonRDS AmazonCloudWatch AWSDirectoryService AWSDataTransfer AmazonFSx AmazonRDSOCPULicenseFees AmazonECS AWSSecretsManager AmazonGuardDuty AmazonS3 AWSLambda AmazonEKS AWSCloudTrail AmazonVPC AmazonDynamoDB AWSKMS AmazonSNS AmazonSQS AmazonRoute53 AmazonCloudFront AWSConfig AWSHealth AWSBatch AWSCloudFormation AmazonManagedGrafana'.lower().split())
REVIEW_RULES = [(k,re.compile(p,re.I)) for k,p in [
    ('BUSINESS_COST', r'"(?:[a-z_]*cost[a-z_]*|billed|prev|delta_usd|est_saving_monthly|calendar_effect|line_item_delta|cumulative_opportunity_cost)"\s*:\s*-?\d|\$\s*\d'),
    ('OPERATING_METRICS', r'"(?:cpu_(?:avg|max|min)|mem_(?:avg|max|min)|[a-z_]*threshold[a-z_]*)"\s*:\s*\d'),
    ('SECURITY_POSTURE', r'"(?:open_[a-z_]*count|old_access_key_count|inactive_[a-z_]*count|cidr|port_range|key_age_days|days_inactive)"\s*:'),
    ('OPERATION_TIMESTAMP', r'\b20\d{2}-\d{2}-\d{2}(?:[T ]\d{2}:\d{2})?'),
    ('INTERNAL_LOGIC', r'프롬프트|Fallback|lint|검증 로직|(?:[a-z_]+_daily|billing\.[a-z_]+)'),
]]

QUOTED = re.compile(r'''(?P<q>["'])(?P<key>[A-Za-z_][A-Za-z0-9_.-]{0,100})(?P=q)[ \t\r\n]*[:=][ \t\r\n]*(?P<value>"(?:\\.|[^"\\\r\n])*"|'(?:\\.|[^'\\\r\n])*'|[^\s,;\]{}\r\n]+)''')
BARE = re.compile(r'''(?<![\w./-])(?P<key>[A-Za-z_][A-Za-z0-9_.-]{0,100})[ \t]*[:=][ \t]*(?![=])(?P<value>"(?:\\.|[^"\\\r\n])*"|'(?:\\.|[^'\\\r\n])*'|[^\s,;\]{}"'\r\n]+)''')
XML = re.compile(r'<(?P<key>[A-Za-z_][A-Za-z0-9_.-]{0,100})(?:\s[^<>]*?)?>(?P<value>[^<>\r\n]+)</(?P=key)\s*>', re.I)
ENTROPY_TOKEN = re.compile(r'(?<![A-Za-z0-9_+/=-])[A-Za-z0-9_+/=-]{24,160}(?![A-Za-z0-9_+/=-])')
PLACEHOLDERS = {'', 'null', 'none', 'true', 'false', 'undefined', 'redacted', '[redacted]', '<redacted>', 'masked', '***', '****'}


def key_rule(key):
    norm = re.sub(r'[^a-z0-9]', '', key.lower())
    if norm in KEYS:
        return KEYS[norm]
    # catches MY_APP_PASSWORD etc.; not generic *key (e.g. dictionary key)
    if norm.endswith(('password','passwd','passphrase','secretaccesskey','clientsecret','apikey','accesstoken','refreshtoken','sessiontoken','authtoken','privatekey','signingkey','webhooksecret')):
        return ('SECRET_OR_CREDENTIAL', HIGH)
    if norm.endswith(('accountid','principalid','rolearn','userarn','resourcearn','rolename','policyname','bucketname','hostname','username')):
        return ('INTERNAL_IDENTIFIER', MED)
    return None


def is_placeholder(v):
    s = v.strip().lower()
    return s in PLACEHOLDERS or bool(re.fullmatch(r'\*+|x{4,}|(?:user|role|policy|account|profile|principal|resource|customer|domain|ip|host|tenant)_\d+', s))


def valid(kind, value):
    if kind=='MASKED_ACCOUNT': return len(value)==12
    if kind in ('IPV4_OR_CIDR','POSSIBLE_IPV6_OR_CIDR'):
        try:
            ip = ipaddress.ip_interface(value).ip
            return not (ip.is_unspecified or ip.is_loopback)
        except ValueError:
            return False
    if kind == 'POSSIBLE_PAYMENT_CARD':
        d = [int(x) for x in value if x.isdigit()]
        if not 13 <= len(d) <= 19 or len(set(d)) == 1:
            return False
        return sum(x if i % 2 == 0 else (x*2 if x < 5 else x*2-9) for i,x in enumerate(reversed(d))) % 10 == 0
    return True


def masked(value, risk):
    # No raw values are written by default, even for low-priority findings.
    n = len(value)
    if risk == HIGH or n < 8:
        return '[MASKED]'
    return value[:2] + '***' + value[-2:]


def safe_cell(s):
    # Protect CSV reports opened in Excel from formula execution.
    s = str(s).replace('\x00','').replace('\r','\\r').replace('\n','\\n')
    if s.lstrip().startswith(('=', '+', '-', '@')) or s.startswith(('\t','\r','\n')):
        return "'" + s
    return s


def decode_file(path, max_bytes):
    with path.open('rb') as f:
        data = f.read(max_bytes+1) if max_bytes else f.read()
    if max_bytes and len(data) > max_bytes:
        raise ValueError('file too large; increase --max-mb or use --max-mb 0')
    if data.startswith((b'\xff\xfe', b'\xfe\xff')):
        return data.decode('utf-16')
    if data.startswith(b'\xef\xbb\xbf'):
        return data.decode('utf-8-sig')
    if b'\x00' in data:
        # UTF-16 without BOM: only attempt if zero bytes occur mostly on one parity.
        even = data[::2]; odd = data[1::2]
        for part, enc in ((odd,'utf-16-le'),(even,'utf-16-be')):
            if part and part.count(0)/len(part) > .3:
                return data.decode(enc)
        raise ValueError('binary/NUL-containing file')
    for enc in ('utf-8','cp949'):
        try:
            return data.decode(enc)
        except UnicodeDecodeError:
            pass
    raise ValueError('unsupported text encoding')



# Redact complete blocks, not just their headers.
PEM = re.compile(r'-----BEGIN (?P<t>(?:[A-Z0-9]+ )*PRIVATE KEY)-----[\s\S]*?(?:-----END (?P=t)-----|\Z)')
# Explicit contextual fields embedded in change_detail or prose.
ASSIGN = re.compile(r'''(?<![\w./-])(?P<key>[A-Za-z_][A-Za-z0-9_.-]{0,100})[ \t]*[:=][ \t]*(?![=])(?P<value>[^\s,;\]{}"'`<>]+)''')
TABLE = re.compile(r'(?m)^\s*\|\s*`?(?P<key>[A-Za-z_][A-Za-z0-9_.-]*)`?\s*\|\s*(?P<value>[^|\r\n]+)')
CODE_SUFFIX = {'.py','.js','.ts','.java','.go','.cs','.sh','.ps1','.rb','.php','.cpp','.c','.rs'}
PUBLIC = {'localhost','127.0.0.1','::1','0.0.0.0','0.0.0.0/0','::/0','default','example.com','example.org','example.net','iam.amazonaws.com','ec2.amazonaws.com','s3.amazonaws.com','cloudtrail.amazonaws.com','sts.amazonaws.com','lambda.amazonaws.com','console.amazonaws.com'}
# Not automatically replaced: generic public URLs, free-text fields as a whole,
# UUIDs, entropy-only hits and ambiguous numeric patterns other than account IDs.
REVIEW_ONLY = {'POSSIBLE_UUID','POSSIBLE_PAYMENT_CARD','POSSIBLE_KOREAN_PASSPORT','POSSIBLE_KOREAN_LANDLINE','URL_OR_ENDPOINT_REVIEW'}

# Endpoint detection is independent of generic URL review. No DNS/network access.
_HOST_LABEL = r'[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?'
_HOST = rf'(?:\[[0-9A-Fa-f:.]+\]|{_HOST_LABEL}(?:\.{_HOST_LABEL})*)'
_AUTH = rf'(?P<authority>(?:[^\s/\"\'`<>@?#]+@)?(?P<host>{_HOST})(?::(?P<port>[0-9]{{1,5}}))?)'
URL_AUTHORITY = re.compile(rf'(?i)\b(?:https?|wss?|ldaps?|ftp|sftp|ssh|mysql|postgres(?:ql)?|redis|jdbc:[a-z0-9]+)://{_AUTH}(?![A-Za-z0-9_:@-]|\.[A-Za-z0-9])')
HOST_TOKEN = re.compile(rf'(?<![\w.@-])(?P<host>{_HOST})(?::(?P<port>[0-9]{{1,5}}))?(?![A-Za-z0-9_:@-]|\.[A-Za-z0-9])')
AUTHORITY_FULL = re.compile(_AUTH)
ENDPOINT_FIELD = re.compile(r'''(?<![\w./-])["']?(?P<key>[A-Za-z_][A-Za-z0-9_.-]*)["']?[ \t]*[:=][ \t]*(?![=])(?P<value>"[^"\r\n]*"|'[^'\r\n]*'|[^\s,;\]{}"'`<>]+)''')
ENDPOINT_ALIAS = re.compile(r'(?i)(?<![\w.-])endpoint-(\d{4,})\.invalid(?![\w.-])')
ENDPOINT_QUERY_SECRET = re.compile(r'(?i)(?:[?&])(?:api[_-]?key|access[_-]?token|refresh[_-]?token|auth[_-]?token|token|password|client[_-]?secret|secret|signature)=(?P<value>[^&#\s"\'`<>]+)')
_PUBLIC_ENDPOINTS = {'docs.aws.amazon.com','aws.amazon.com','repost.aws','github.com','api.github.com','raw.githubusercontent.com','pypi.org','files.pythonhosted.org','docs.python.org','python.org','api.openai.com','platform.openai.com','www.openai.com','openai.com','localhost'}
_AWS_PUBLIC_SERVICE = re.compile(r'(?:iam|sts|ec2|s3|cloudwatch|monitoring|logs|cloudtrail|lambda|kms|secretsmanager|ce|health|rds|eks|ecs|pricing|dynamodb|sns|sqs|route53|cloudformation|support|console|signin)(?:[.-][a-z]{2}(?:-gov)?-[a-z]+-\d+)?\.amazonaws\.com(?:\.cn)?')


def endpoint_host(raw):
    return raw.strip('[]').lower()


def valid_endpoint_host(raw):
    host=endpoint_host(raw)
    if ':' in host:
        try: return isinstance(ipaddress.ip_address(host),ipaddress.IPv6Address)
        except ValueError: return False
    if re.fullmatch(r'[0-9.]+',host):
        try: return isinstance(ipaddress.ip_address(host),ipaddress.IPv4Address)
        except ValueError: return False
    return bool(re.fullmatch(rf'{_HOST_LABEL}(?:\.{_HOST_LABEL})*',host))


def public_endpoint(host):
    if host in PUBLIC or host in _PUBLIC_ENDPOINTS or host.endswith(('.invalid','.example','.test')): return True
    if any(host==d or host.endswith('.'+d) for d in ('example.com','example.net','example.org')): return True
    if _AWS_PUBLIC_SERVICE.fullmatch(host): return True
    try: return ipaddress.ip_address(host).is_loopback or ipaddress.ip_address(host).is_unspecified
    except ValueError: return False


def gateway_field(key):
    norm=re.sub(r'[^a-z0-9]','',key.lower())
    if norm in {'endpoint','endpointurl','baseurl','apiendpoint','apiurl','gatewayurl','gatewayendpoint','gatewayhost','gatewayaddress','gatewayport'}: return True
    return any(x in norm for x in ('llm','aimember','aigateway','modelgateway','inferencegateway','chatgpt','lottegpt','gateway')) and norm.endswith(('url','endpoint','host','hostname','address','port','baseurl'))


def endpoint_reason(host,port=None):
    if public_endpoint(host): return False
    if port is not None and 0<=int(port)<=65535: return True
    if host.endswith(('.internal','.local','.corp','.lan','.intranet','.private','.localdomain')): return True
    if re.search(r'(?:^|[.-])(?:ai|llm|aimember|aigateway|llmgateway|modelgateway|inferencegateway|gateway)(?:[.-]|$)',host): return True
    try: return not public_endpoint(host) and bool(ipaddress.ip_address(host))
    except ValueError: return False


def endpoint_fields(text):
    for m in ENDPOINT_FIELD.finditer(text):
        if not gateway_field(m['key']): continue
        a,b=m.span('value'); v=m['value']
        if len(v)>=2 and v[0] in ('"',"'") and v[-1]==v[0]: a+=1; b-=1; v=v[1:-1]
        yield m['key'],v,a,b


class Sanitizer:
    def __init__(self, words, preserve_existing_accounts=False, endpoint_hosts=()):
        self.words=words
        self.mapping={}; self.counts=Counter(); self.reviews=Counter()
        self.names={}
        self.preserve_existing_accounts=preserve_existing_accounts
        self.reserved_accounts=set()
        self.review_rows=set()
        self.endpoint_hosts={endpoint_host(h) for h in endpoint_hosts}
    def discover_endpoints(self,text):
        # Discover all target hosts before any file is rewritten.
        for m in URL_AUTHORITY.finditer(text):
            h=endpoint_host(m['host'])
            if valid_endpoint_host(m['host']) and endpoint_reason(h,m['port']): self.endpoint_hosts.add(h)
        for m in HOST_TOKEN.finditer(text):
            if m['port'] is None or ('.' not in m['host'] and ':' not in m['host']): continue
            h=endpoint_host(m['host'])
            # Do not mistake a source location such as module.py:123 for a socket.
            if h.rsplit('.',1)[-1] in TEXT_EXTS: continue
            if valid_endpoint_host(m['host']) and endpoint_reason(h,m['port']): self.endpoint_hosts.add(h)
        for key,v,_,_ in endpoint_fields(text):
            if re.sub(r'[^a-z0-9]','',key.lower()).endswith('port'): continue
            m=URL_AUTHORITY.match(v) or AUTHORITY_FULL.fullmatch(v)
            if not m: continue
            h=endpoint_host(m['host'])
            # A bare single word could be a Python variable, not a host.
            if '://' not in v and '.' not in h and ':' not in h and m['port'] is None: continue
            if valid_endpoint_host(m['host']) and not public_endpoint(h): self.endpoint_hosts.add(h)
    def endpoint_spans(self,text):
        for m in URL_AUTHORITY.finditer(text):
            if endpoint_host(m['host']) in self.endpoint_hosts:
                yield (*m.span('authority'),'NETWORK_ENDPOINT')
        for m in HOST_TOKEN.finditer(text):
            h=endpoint_host(m['host'])
            if h in self.endpoint_hosts and ('.' in h or ':' in h or m['port'] is not None):
                yield (*m.span(),'NETWORK_ENDPOINT')
        for key,v,a,b in endpoint_fields(text):
            norm=re.sub(r'[^a-z0-9]','',key.lower())
            if norm.endswith('port') and re.fullmatch(r'[0-9]{1,5}',v) and 0<int(v)<=65535:
                yield (a,b,'ENDPOINT_PORT')
            elif not norm.endswith('port'):
                m=AUTHORITY_FULL.fullmatch(v)
                if m and endpoint_host(m['host']) in self.endpoint_hosts:
                    yield (a,b,'NETWORK_ENDPOINT')
        for m in ENDPOINT_QUERY_SECRET.finditer(text):
            if m['value']!='REDACTED' and not any(c in m['value'] for c in '{}\\'): yield (*m.span('value'),'SECRET_OR_CREDENTIAL')
    def reserve(self,text):
        for m in ENDPOINT_ALIAS.finditer(text):
            self.counts['ENDPOINT']=max(self.counts['ENDPOINT'],int(m[1]))
        for m in TAGGED_ID.finditer(text):
            self.counts[m[1]]=max(self.counts[m[1]],int(m[2]))
        if self.preserve_existing_accounts:
            for m in re.finditer(r'(?<!\d)100000\d{6}(?!\d)',text):
                self.reserved_accounts.add(m.group())
                self.counts['ACCOUNT']=max(self.counts['ACCOUNT'],int(m.group())-100000000000)
    def alias(self, kind, value):
        if kind in {'SECRET_OR_CREDENTIAL','PRIVATE_KEY','JWT','GITHUB_TOKEN','GITLAB_TOKEN','SLACK_TOKEN','GOOGLE_API_KEY','POSSIBLE_API_TOKEN','AUTHORIZATION_HEADER','URL_CREDENTIALS','POSSIBLE_SAS_SIGNATURE'}:
            return 'REDACTED'
        tag=kind
        key=(tag,value)
        if key not in self.mapping:
            self.counts[tag]+=1
            self.mapping[key]=f'{tag}_{self.counts[tag]:04d}'
        return self.mapping[key]
    def account(self, value):
        if value in self.reserved_accounts: return value
        token=self.alias('ACCOUNT',value)
        return str(100000000000 + int(token.rsplit('_',1)[1]))
    def identity(self, value, tag='RESOURCE'):
        if TAGGED_ID.fullmatch(value) or is_placeholder(value): return value
        if value in self.names: return self.names[value]
        replacement=self.alias(tag,value)
        self.names[value]=replacement
        return replacement
    def arn(self, value):
        parts=value.split(':',5)
        if len(parts)!=6: return self.alias('ARN',value)
        if parts[4] and parts[4]!='aws': parts[4]=self.account(parts[4])
        res=parts[5]
        if res=='root': return ':'.join(parts)
        # Preserve resource type, not actual names or paths.
        m=re.match(r'^(user|role|policy|assumed-role|federated-user|instance|function|cluster|key|secret|log-group|volume|subnet|vpc|security-group|db|table|stack)([/ :])(.*)$',res)
        if m:
            tag,sep,tail=m.groups()
            typ={'user':'USER','role':'ROLE','policy':'POLICY','assumed-role':'ROLE','federated-user':'USER'}.get(tag,'RESOURCE')
            bits=tail.split('/')
            parts[5]=tag+sep+'/'.join(self.identity(b,typ if j==0 else 'RESOURCE') for j,b in enumerate(bits) if b)
        else: parts[5]=self.identity(res,'RESOURCE')
        return ':'.join(parts)
    def value(self, kind, raw, field=''):
        v=raw.strip(); norm=re.sub(r'[^a-z0-9]','',field.lower())
        if kind=='ENDPOINT_PORT': return '0' if v!='0' else None
        if kind=='NETWORK_ENDPOINT':
            m=AUTHORITY_FULL.fullmatch(v)
            if not m: return None
            host=endpoint_host(m['host'])
            tag=self.alias('ENDPOINT',host).rsplit('_',1)[1]
            # .invalid is a reserved, non-operational domain; 0 is a dummy port.
            return ('REDACTED:REDACTED@' if '@' in v else '')+f'endpoint-{tag}.invalid'+(':0' if m['port'] is not None else '')
        if kind not in ('SECRET_OR_CREDENTIAL','PRIVATE_KEY') and ENDPOINT_ALIAS.fullmatch(v): return None
        if kind=='SIGNED_URL_SECRET' and v.endswith('=REDACTED'): return None
        if not v or is_placeholder(v) or TAGGED_ID.fullmatch(v): return None
        if v.lower() in PUBLIC and kind!='SECRET_OR_CREDENTIAL': return None
        if v.lower() in PUBLIC_SERVICES and norm in ('servicename','systemname','resourcename'): return None
        if v.lower()=='system' and norm=='statusowner': return None
        if v.startswith(('${','{{','<%')) or re.fullmatch(r'<[A-Za-z_ -]+>',v): return None
        if kind=='REVIEW_FREE_TEXT': return None
        if kind in ('AWS_ARN','IDENTITY_ARN') and v.startswith('arn:'): out=self.arn(v)
        elif kind in ('AWS_ACCOUNT_ID','POSSIBLE_AWS_ACCOUNT_ID'): out=self.account(v) if v.isdigit() else self.alias('ACCOUNT',v)
        elif kind=='MASKED_ACCOUNT': out=self.alias('ACCOUNT_PARTIAL',v)
        elif kind in ('ALARM_NAME','SG_NAME','SYSTEM_NAME','PROFILE_NAME','MODEL_NAME','GATEWAY_NAME','TRACKING_ID','WORKSPACE_NAME','FUNCTION_NAME','ENV_NAME','CHATBOT_NAME','RESOURCE_LIST','RESOURCE_NAME','CUSTOMER_NAME'):
            if v.startswith('arn:'): out=self.arn(v)
            else:
                tag={'ALARM_NAME':'ALARM','SG_NAME':'SG_NAME','SYSTEM_NAME':'SYSTEM','PROFILE_NAME':'PROFILE','MODEL_NAME':'MODEL','GATEWAY_NAME':'GATEWAY','WORKSPACE_NAME':'WORKSPACE','FUNCTION_NAME':'FUNCTION','ENV_NAME':'ENV','CHATBOT_NAME':'CHATBOT','RESOURCE_LIST':'RESOURCE','RESOURCE_NAME':'RESOURCE','CUSTOMER_NAME':'CUSTOMER'}.get(kind)
                if kind=='TRACKING_ID':
                    tag=next((t for t in ('CANDIDATE','INCIDENT','EVIDENCE','EVENT','REC','TRACE','REQUEST','CORRELATION','TICKET') if t.lower() in norm or v.lower().startswith(t.lower()+'-')),'TRACKING')
                out=self.identity(v,tag)
        elif kind in ('AWS_ACCESS_KEY_ID','ACCESS_KEY_ID'): out=self.alias('ACCESS_KEY',v)
        elif kind in ('AWS_PRINCIPAL_ID','IDENTITY_ID'): out=self.alias('PRINCIPAL' if 'principal' in norm or kind=='AWS_PRINCIPAL_ID' else 'IDENTITY',v)
        elif kind=='USER_OR_PERSON_NAME': out=self.identity(v,'USER')
        elif kind in ('INTERNAL_RESOURCE','INTERNAL_IDENTIFIER','AWS_RESOURCE_ID'):
            if norm=='invokedby' and v.endswith('.amazonaws.com'): return None
            if v.startswith('arn:'): out=self.arn(v)
            else:
                tag=next((label for needle,label in [('profile','PROFILE'),('rolename','ROLE'),('policyname','POLICY'),('bucket','BUCKET'),('domain','DOMAIN'),('host','HOST'),('ip','IP'),('customer','CUSTOMER'),('company','COMPANY'),('project','PROJECT')] if needle in norm),'RESOURCE')
                if norm=='resourcename' and v in self.names: out=self.names[v]
                elif tag=='IP': out=self.alias('IP',v)
                else: out=self.identity(v,tag)
        elif kind in ('IPV4_OR_CIDR','POSSIBLE_IPV6_OR_CIDR'): out=self.alias('IP',v)
        elif kind=='AWS_S3_URI':
            b,sep,tail=v[5:].partition('/')
            out='s3://'+self.identity(b,'BUCKET')+(sep+self.identity(tail,'OBJECT') if tail else '')
        elif kind=='AUTHORIZATION_HEADER': out=v.split()[0]+' REDACTED'
        elif kind=='URL_CREDENTIALS': out=v.split('://',1)[0]+'://REDACTED:REDACTED@'
        elif kind in ('POSSIBLE_SAS_SIGNATURE','SIGNED_URL_SECRET'): out=v.split('=',1)[0]+'=REDACTED'
        elif kind=='POSSIBLE_INTERNAL_DOMAIN': out=self.identity(v,'DOMAIN')
        else: out=self.alias(kind,v)
        return raw[:len(raw)-len(raw.lstrip())]+out+raw[len(raw.rstrip()):]
    def sanitize(self,text,suffix, collect=False, filename=""):
        candidates=[]
        def add(start,end,kind,field='',priority=20):
            if end<=start: return
            candidates.append((priority,start,end,kind,field))
        for m in PEM.finditer(text): add(m.start(),m.end(),'PRIVATE_KEY',priority=100)
        for a,b,k in self.endpoint_spans(text): add(a,b,k,priority=94)
        # Literal assignment values only. Never automatically replace arbitrary free text.
        for regex in (QUOTED, BARE, XML, ASSIGN, TABLE):
            for m in regex.finditer(text):
                rule=key_rule(m['key']); raw=m['value']; a,b=m.span('value')
                if not rule or rule[0]=='REVIEW_FREE_TEXT': continue
                quoted=len(raw)>=2 and raw[0] in ('"',"'",'`') and raw[-1]==raw[0]
                if quoted: a+=1; b-=1; raw=raw[1:-1]
                if regex in (BARE,ASSIGN) and not quoted:
                    if suffix in CODE_SUFFIX: continue
                    # Avoid consuming escaped source expressions, markdown markers or code syntax.
                    if raw.startswith(('"',"'",'`','[','{','$','<')) or re.search(r'[()\\]',raw): continue
                    if m['key'].lower()=='arn' and raw.startswith('aws'): continue
                if rule[1]!=HIGH and gateway_field(m['key']):
                    url=URL_AUTHORITY.match(raw)
                    if url and public_endpoint(endpoint_host(url['host'])) and endpoint_host(url['host']) not in self.endpoint_hosts: continue
                if raw.strip().startswith(('{','[')) or raw.strip() in ('true','false','null','None'): continue
                # Broad fields may describe code, not a literal secret.
                if regex==TABLE and (' ' in raw.strip() or raw.strip().startswith('`')): continue
                if not quoted and regex==QUOTED and not (rule[0]=='AWS_ACCOUNT_ID' and re.fullmatch(r'\d{12}',raw)):
                    if not collect and re.fullmatch(r'\d+',raw): self.review_rows.add((filename,text.count('\n',0,a)+1,'NUMERIC_IDENTIFIER'))
                    continue
                if not quoted and re.fullmatch(r'-?\d+(?:\.\d+)?',raw) and rule[0]!='AWS_ACCOUNT_ID':
                    if not collect: self.review_rows.add((filename,text.count('\n',0,a)+1,'NUMERIC_IDENTIFIER'))
                    continue
                add(a,b,rule[0],m['key'],95 if rule[1]==HIGH else 65)
        for kind,regex in CONTEXT_RULES:
            for m in regex.finditer(text):
                a,b=m.span('value'); add(a,b,kind,priority=68)
        for m in MODEL_LINE.finditer(text):
            for v in re.finditer(r'[A-Za-z0-9_.:-]+',m['values']):
                add(m.start('values')+v.start(),m.start('values')+v.end(),'MODEL_NAME',priority=68)
        for m in IMPACT_LIST.finditer(text):
            kind={'GRAFANA':'WORKSPACE_NAME','LAMBDA':'FUNCTION_NAME','CLOUD9':'ENV_NAME','BATCH':'ENV_NAME','CHATBOT':'CHATBOT_NAME'}.get(m['service'],'RESOURCE_NAME')
            for v in re.finditer(r'[^,\s]+',m['values']):
                add(m.start('values')+v.start(),m.start('values')+v.end(),kind,priority=72)
        for m in ARRAY_FIELDS.finditer(text):
            rule=key_rule(m['key'])
            if not rule or rule[0] not in ('ALARM_NAME','PROFILE_NAME','TRACKING_ID','RESOURCE_LIST'): continue
            for v in ARRAY_LITERAL.finditer(m['values']):
                a,b=v.span('value'); add(m.start('values')+a,m.start('values')+b,rule[0],m['key'],66)
        if not collect:
            for kind,regex in REVIEW_RULES:
                for m in regex.finditer(text): self.review_rows.add((filename,text.count('\n',0,m.start())+1,kind))
        for kind,risk,pat in PATTERNS:
            for m in pat.finditer(text):
                if not valid(kind,m.group()): continue
                if kind in REVIEW_ONLY:
                    if kind=='URL_OR_ENDPOINT_REVIEW':
                        u=URL_AUTHORITY.match(m.group())
                        if u and (endpoint_host(u['host']) in self.endpoint_hosts or ENDPOINT_ALIAS.fullmatch(u['host'])):
                            if not collect and any(c in m.group()[u.end():] for c in '?#'):
                                self.review_rows.add((filename,text.count('\n',0,m.start())+1,'ENDPOINT_QUERY_REVIEW'))
                            continue
                    if not collect:
                        self.reviews[kind]+=1
                        self.review_rows.add((filename,text.count('\n',0,m.start())+1,kind))
                    continue
                # Ambiguous numbers/phone patterns are lower priority than explicit fields.
                add(m.start(),m.end(),kind,priority=90 if kind=='AWS_ARN' else 80 if risk==HIGH or kind=='SIGNED_URL_SECRET' else 35)
        for word in self.words:
            for m in re.finditer(re.escape(word),text,re.I): add(m.start(),m.end(),'CUSTOM_KEYWORD',priority=70)
        # Choose nonoverlapping spans, then assign aliases in textual order.
        selected=[]
        import bisect as _b
        positions=[]
        for item in sorted(candidates,key=lambda x:(-x[0],-(x[2]-x[1]),x[1])):
            _,a,b,_,_=item; idx=_b.bisect_left(positions,a)
            if idx and selected[idx-1][2]>a: continue
            if idx<len(selected) and selected[idx][1]<b: continue
            selected.insert(idx,item); positions.insert(idx,a)
        if collect:
            for _,a,b,k,f in selected:
                self.value(k,text[a:b],f)
            return text,0
        # Repeat distinctive names in prose and commands (not short/common names).
        for original,repl in sorted(self.names.items(),key=lambda x:-len(x[0])):
            if not re.fullmatch(r'[\w.:-]+',original): continue
            if re.search(r'[가-힣]',original) and repl.startswith('CUSTOMER_') and len(original)>=2:
                pattern=re.escape(original)
            elif len(original)>=5 and (re.search(r'[-_.\d]',original) or repl.startswith(('PROFILE_','USER_','ROLE_','POLICY_','CUSTOMER_','COMPANY_','PROJECT_','MODEL_','GATEWAY_','FUNCTION_','ALARM_','SYSTEM_','CHATBOT_','ENV_','WORKSPACE_','SG_NAME_','CANDIDATE_','INCIDENT_','EVENT_','EVIDENCE_','REC_'))):
                pattern=r'(?<![A-Za-z0-9_.-])'+re.escape(original)+r'(?![A-Za-z0-9_-]|\.[A-Za-z0-9])'
            else: continue
            for m in re.finditer(pattern,text):
                a,b=m.span(); idx=_b.bisect_left(positions,a)
                if idx and selected[idx-1][2]>a or idx<len(selected) and selected[idx][1]<b: continue
                selected.insert(idx,(1,a,b,'KNOWN_NAME','')); positions.insert(idx,a)
        chunks=[]; last=0; n=0
        for _,a,b,k,f in selected:
            raw=text[a:b]; out=self.names.get(raw) if k=='KNOWN_NAME' else self.value(k,raw,f)
            if out is not None and out!=raw:
                chunks.extend((text[last:a],out)); last=b; n+=1
        chunks.append(text[last:])
        return ''.join(chunks),n

def read_text_exact(path):
    b=path.read_bytes()
    if b.startswith((b'\xff\xfe',b'\xfe\xff')): return b.decode('utf-16'),'utf-16'
    if b.startswith(b'\xef\xbb\xbf'): return b.decode('utf-8-sig'),'utf-8-sig'
    if b'\x00' in b: raise ValueError('binary or unsupported encoding')
    for enc in ('utf-8','cp949'):
        try: return b.decode(enc),enc
        except UnicodeDecodeError: pass
    raise ValueError('unsupported encoding')


def main():
    p=argparse.ArgumentParser(description='Offline pseudonymization; creates a separate copy. No network calls.')
    p.add_argument('target',type=Path,help='single text file or folder')
    p.add_argument('--output',type=Path,help='output file (single input) or new output folder')
    p.add_argument('--keywords',type=Path,help='UTF-8 text, one confidential literal per line')
    p.add_argument('--endpoint-hosts',type=Path,help='Optional UTF-8 file of exact confidential hostnames or IPs, one per line; no URL, path or port')
    p.add_argument('--preserve-existing-accounts',action='store_true',help='Only for prior sanitizer outputs: preserve synthetic 100000xxxxxx account IDs')
    p.add_argument('--review-report',type=Path,help='Optional separate CSV of review-only categories and line numbers, without matched values')
    p.add_argument('--version',action='version',version='Sensitive Data Sanitizer 2.1')
    a=p.parse_args(); root=a.target.resolve()
    if not root.exists(): p.error('target not found')
    words=[]
    if a.keywords: words=[x.strip() for x in a.keywords.read_text(encoding='utf-8-sig').splitlines() if x.strip() and not x.lstrip().startswith('#')]
    out=(a.output or (root.with_name(root.stem+'_sanitized'+root.suffix) if root.is_file() else root.with_name(root.name+'_sanitized'))).resolve()
    if out==root or root.is_dir() and root in out.parents: p.error('output must be separate from input')
    if out.exists(): p.error('output already exists; use --output with a new name')
    paths=[root] if root.is_file() else [x for x in root.rglob('*') if x.is_file() and not x.is_symlink() and not any(y.lower() in SKIP_DIRS for y in x.relative_to(root).parts[:-1])]
    if a.review_report:
        a.review_report=a.review_report.resolve()
        if a.review_report.exists() or a.review_report==out or a.review_report==root or root.is_dir() and root in a.review_report.parents or root.is_dir() and out in a.review_report.parents: p.error('review report must be a new path outside input/output directories')
    endpoint_hosts=[]
    if a.endpoint_hosts:
        try: endpoint_hosts=[x.strip() for x in a.endpoint_hosts.read_text(encoding='utf-8-sig').splitlines() if x.strip() and not x.lstrip().startswith('#')]
        except (OSError,UnicodeError): p.error('cannot read --endpoint-hosts file')
        if any(not valid_endpoint_host(x) for x in endpoint_hosts): p.error('--endpoint-hosts requires hostnames or IP addresses only (no scheme, path or port)')
    s=Sanitizer(words,a.preserve_existing_accounts,endpoint_hosts); files=[]; skipped=0; total=0
    for f in sorted(paths):
        if f==Path(__file__).resolve() or a.keywords and f==a.keywords.resolve() or a.endpoint_hosts and f==a.endpoint_hosts.resolve(): continue
        if f.suffix.lower() in ('.csv','.tsv') or f.suffix.lower().lstrip('.') not in TEXT_EXTS and f.name.lower() not in SPECIAL and f.name.lower()!='.env':
            print(f'SKIPPED (unsupported format): {f.name}'); skipped+=1; continue
        try:
            text,enc=read_text_exact(f); s.reserve(text); s.discover_endpoints(text); files.append((f,text,enc))
        except (OSError,UnicodeError,ValueError): print(f'SKIPPED (read failure): {f.name}'); skipped+=1
    for f,text,enc in files:
        s.sanitize(text,f.suffix.lower(),collect=True)
    for f,text,enc in files:
        label=f.name if root.is_file() else str(f.relative_to(root))
        result,n=s.sanitize(text,f.suffix.lower(),filename=label); dest=out if root.is_file() else out/f.relative_to(root)
        dest.parent.mkdir(parents=True,exist_ok=True)
        with dest.open('xb') as fp: fp.write(result.encode(enc))
        total+=n; print(f'OK: {dest.name} | replacements: {n}')
    print(f'Files: {len(files)} | Replacements: {total} | Skipped: {skipped}')
    print('Endpoint host aliases generated:',sum(1 for tag,value in s.mapping if tag=='ENDPOINT'))
    if s.reviews: print('Review-only pattern counts (not automatically changed): '+str(dict(s.reviews)))
    if s.review_rows:
        print('Review locations (not necessarily secrets): '+str(dict(Counter(row[2] for row in s.review_rows))))
    if a.review_report:
        a.review_report.parent.mkdir(parents=True,exist_ok=True)
        with a.review_report.open('x',encoding='utf-8-sig',newline='') as fp:
            w=csv.writer(fp); w.writerow(['file','source_line','category'])
            w.writerows((safe_cell(f),n,k) for f,n,k in sorted(s.review_rows))
        print('Review report:',a.review_report)
    print('Output:',out)
    print('WARNING: Rule-based processing is not proof of complete de-identification. Review before sharing.')
    return 1 if skipped else 0

if __name__=='__main__':
    sys.exit(main())
