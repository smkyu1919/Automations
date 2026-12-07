#!/usr/bin/env python3
"""Offline rule-based pseudonymizer. Python 3.9+, standard library only."""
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

class Sanitizer:
    def __init__(self, words):
        self.words=words
        self.mapping={}; self.counts=Counter(); self.reviews=Counter()
        self.names={}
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
        token=self.alias('ACCOUNT',value)
        return str(100000000000 + int(token.rsplit('_',1)[1]))
    def identity(self, value, tag='RESOURCE'):
        if value in self.names: return self.names[value]
        replacement=self.alias(tag,value)
        self.names[value]=replacement
        return replacement
    def arn(self, value):
        parts=value.split(':',5)
        if len(parts)!=6: return self.alias('ARN',value)
        if parts[4]: parts[4]=self.account(parts[4])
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
        if not v or is_placeholder(v) or re.fullmatch(r'[A-Z][A-Z_]+_\d{4}',v): return None
        if v.lower() in PUBLIC and kind!='SECRET_OR_CREDENTIAL': return None
        if v.startswith(('${','{{','<%')) or re.fullmatch(r'<[A-Za-z_ -]+>',v): return None
        if kind=='REVIEW_FREE_TEXT': return None
        if kind in ('AWS_ARN','IDENTITY_ARN') and v.startswith('arn:'): out=self.arn(v)
        elif kind in ('AWS_ACCOUNT_ID','POSSIBLE_AWS_ACCOUNT_ID'): out=self.account(v) if v.isdigit() else self.alias('ACCOUNT',v)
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
        elif kind=='POSSIBLE_SAS_SIGNATURE': out=v.split('=',1)[0]+'=REDACTED'
        elif kind=='POSSIBLE_INTERNAL_DOMAIN': out=self.identity(v,'DOMAIN')
        else: out=self.alias(kind,v)
        return raw[:len(raw)-len(raw.lstrip())]+out+raw[len(raw.rstrip()):]
    def sanitize(self,text,suffix, collect=False):
        candidates=[]
        def add(start,end,kind,field='',priority=20):
            if end<=start: return
            candidates.append((priority,start,end,kind,field))
        for m in PEM.finditer(text): add(m.start(),m.end(),'PRIVATE_KEY',priority=100)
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
                if raw.strip().startswith(('{','[')) or raw.strip() in ('true','false','null','None'): continue
                # Broad fields may describe code, not a literal secret.
                if regex==TABLE and (' ' in raw.strip() or raw.strip().startswith('`')): continue
                if not quoted and regex==QUOTED and not (rule[0]=='AWS_ACCOUNT_ID' and re.fullmatch(r'\d{12}',raw)): continue
                add(a,b,rule[0],m['key'],85 if rule[1]==HIGH else 65)
        for kind,risk,pat in PATTERNS:
            for m in pat.finditer(text):
                if not valid(kind,m.group()): continue
                if kind in REVIEW_ONLY:
                    if not collect: self.reviews[kind]+=1
                    continue
                # Ambiguous numbers/phone patterns are lower priority than explicit fields.
                add(m.start(),m.end(),kind,priority=90 if kind=='AWS_ARN' else 80 if risk==HIGH else 35)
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
            if len(original)<5 or not re.fullmatch(r'[\w.-]+',original) or (not re.search(r'[-_.\d]',original) and not (len(original)>=6 and repl.startswith(('PROFILE_','USER_','ROLE_','POLICY_','CUSTOMER_','COMPANY_','PROJECT_')))): continue
            for m in re.finditer(r'(?<![\w.-])'+re.escape(original)+r'(?![\w.-])',text):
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
    a=p.parse_args(); root=a.target.resolve()
    if not root.exists(): p.error('target not found')
    words=[]
    if a.keywords: words=[x.strip() for x in a.keywords.read_text(encoding='utf-8-sig').splitlines() if x.strip() and not x.lstrip().startswith('#')]
    out=(a.output or (root.with_name(root.stem+'_sanitized'+root.suffix) if root.is_file() else root.with_name(root.name+'_sanitized'))).resolve()
    if out==root or root.is_dir() and root in out.parents: p.error('output must be separate from input')
    if out.exists(): p.error('output already exists; use --output with a new name')
    paths=[root] if root.is_file() else [x for x in root.rglob('*') if x.is_file() and not x.is_symlink() and not any(y.lower() in SKIP_DIRS for y in x.relative_to(root).parts[:-1])]
    s=Sanitizer(words); files=[]; skipped=0; total=0
    for f in sorted(paths):
        if f==Path(__file__).resolve() or a.keywords and f==a.keywords.resolve(): continue
        if f.suffix.lower() in ('.csv','.tsv') or f.suffix.lower().lstrip('.') not in TEXT_EXTS and f.name.lower() not in SPECIAL and f.name.lower()!='.env':
            print(f'SKIPPED (unsupported format): {f.name}'); skipped+=1; continue
        try:
            text,enc=read_text_exact(f); s.sanitize(text,f.suffix.lower(),collect=True); files.append((f,text,enc))
        except (OSError,UnicodeError,ValueError): print(f'SKIPPED (read failure): {f.name}'); skipped+=1
    for f,text,enc in files:
        result,n=s.sanitize(text,f.suffix.lower()); dest=out if root.is_file() else out/f.relative_to(root)
        dest.parent.mkdir(parents=True,exist_ok=True)
        with dest.open('xb') as fp: fp.write(result.encode(enc))
        total+=n; print(f'OK: {dest.name} | replacements: {n}')
    print(f'Files: {len(files)} | Replacements: {total} | Skipped: {skipped}')
    if s.reviews: print('Review-only pattern counts (not automatically changed): '+str(dict(s.reviews)))
    print('Output:',out)
    print('WARNING: Rule-based processing is not proof of complete de-identification. Review before sharing.')
    return 1 if skipped else 0

if __name__=='__main__':
    sys.exit(main())
