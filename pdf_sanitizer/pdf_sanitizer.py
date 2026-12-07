#!/usr/bin/env python3
"""Offline text-PDF pseudonymization; Python 3.10+, PyMuPDF 1.26+."""
import argparse
import csv
import ipaddress
import json
import re
import sys
import tempfile
from collections import Counter
from pathlib import Path
import pymupdf as pdf

VERSION = '1.3'
# Conservative identifiers; public service names, metrics and costs are not replaced.
RULES = [(kind, re.compile(pattern, flags)) for kind, pattern, flags in [
    ('ACCESS_KEY', r'\b(?:AKIA|ASIA)[A-Z0-9]{16}\b', 0),
    ('SECRET', r'\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|glpat-[A-Za-z0-9_-]{15,}|xox[baprs]-[A-Za-z0-9-]{10,}|AIza[A-Za-z0-9_-]{35}|sk-(?:proj-)?[A-Za-z0-9_-]{20,})\b', 0),
    ('SECRET', r'\beyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\b', 0),
    ('SECRET', r'\b(?:Bearer|Basic)\s+([A-Za-z0-9._~+/=-]{12,})', re.I),
    ('SECRET', r'(?<=[?&])(?:X-Amz-Signature|X-Amz-Security-Token|X-Amz-Credential|sig)=([^&#\s]+)', re.I),
    ('SECRET', r'\b(?:password|passwd|secret[_ -]?(?:access[_ -]?)?key|api[_ -]?key|access[_ -]?token|session[_ -]?token|client[_ -]?secret)\s*[:=]\s*["\']?([^\s,;"\']+)', re.I),
    ('SECRET', r'\b[a-z][a-z0-9+.-]*://([^\s/@:]+:[^\s/@]+)@', re.I),
    ('ACCOUNT', r'(?<![\w.])\d{12}(?![\w.])', 0),
    ('ACCOUNT_PARTIAL', r'(?<!\w)(?:\d{1,10}\*{2,11}|\*{2,11}\d{1,10})(?![\w*])', 0),
    ('PRINCIPAL', r'\b(?:AIDA|AROA|AIPA|AGPA|ANPA|ANVA|ASCA|APKA)[A-Z0-9]{16,28}\b', 0),
    ('RESOURCE', r'\b(?:i|vpc|subnet|sg|sgr|eni|vol|snap|ami|igw|nat|tgw|vpce|rtb|acl|eipalloc|eipassoc|pcx|vgw|cgw|fs|fsap)-[0-9a-f]{8,32}\b', re.I),
    ('RESOURCE', r'\bk8s-elb-[0-9a-f]{16,64}\b', re.I),
    ('RESOURCE', r'\b(?:cvpn-endpoint|cvpn-connection|cvpn-association|cvpn-assoc|cvpn)-[0-9a-f]{8,32}\b', re.I),
    ('WORKSPACE', r'\bg-[0-9a-f]{10}\b', re.I),
    ('TRACKING', r'\b(?:incident|candidate|event|evidence|rec)-[0-9a-f]{8,64}\b', re.I),
    ('EMAIL', r'(?<![\w.+-])[A-Za-z0-9.!#$%&\'*+/=?^_`{|}~-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+', 0),
    ('PHONE', r'(?<!\d)(?:\+82[ -]?(?:10|1[16789])|01[016789])[ .-]?\d{3,4}[ .-]?\d{4}(?!\d)', 0),
    ('RRN', r'(?<!\d)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])[- ]?[1-8]\d{6}(?!\d)', 0),
    ('IP', r'(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?:/\d{1,2})?(?![\w.])', 0),
    ('IP', r'(?<![\w:])(?:[a-f0-9]{0,4}:){2,7}[a-f0-9]{0,4}(?:/\d{1,3})?(?![\w:])', re.I),
    ('DOMAIN', r'\b(?:[a-z0-9][a-z0-9-]*\.)+(?:internal|local|corp|lan|intranet|private|localdomain)\b', re.I),
    ('BUCKET', r'\bs3://([a-zA-Z0-9._-]+)', 0),
]]
ARN = re.compile(r'\barn:aws(?:-[a-z0-9-]+)?:[a-z0-9-]+:[a-z0-9-]*:[^:\s"\']*:[^\s"\'<>;,\]}]+')
LABELS = {
    'iamuser':'USER','iamusername':'USER','username':'USER','user':'USER','사용자':'USER','사용자명':'USER','iam사용자':'USER','iam사용자명':'USER','계정사용자':'USER','사용자id':'USER','iamuserid':'USER','iam사용자id':'USER','사용자이름':'USER','iam유저':'USER','유저명':'USER',
    'accountid':'ACCOUNT','awsaccountid':'ACCOUNT','aws계정id':'ACCOUNT','계정id':'ACCOUNT','계정번호':'ACCOUNT','accountnumber':'ACCOUNT',
    'role':'ROLE','rolename':'ROLE','iamrole':'ROLE','역할명':'ROLE','policyname':'POLICY','iampolicy':'POLICY','정책명':'POLICY',
    'accesskeyid':'ACCESS_KEY','principalid':'PRINCIPAL','profile':'PROFILE','profilename':'PROFILE','프로파일':'PROFILE','프로파일명':'PROFILE',
    'customername':'CUSTOMER','customer':'CUSTOMER','고객사':'CUSTOMER','고객사명':'CUSTOMER','companyname':'CUSTOMER','회사명':'CUSTOMER',
    'systemname':'SYSTEM','system':'SYSTEM','시스템명':'SYSTEM','hostname':'HOST','호스트명':'HOST','servername':'HOST','서버명':'HOST',
    'resourcename':'RESOURCE','resourceid':'RESOURCE','리소스명':'RESOURCE','리소스id':'RESOURCE','instancename':'RESOURCE','instanceid':'RESOURCE','인스턴스명':'RESOURCE',
    'alarmname':'ALARM','알람명':'ALARM','groupname':'SG_NAME','securitygroupname':'SG_NAME','bucketname':'BUCKET','functionname':'FUNCTION','dbinstanceidentifier':'RESOURCE',
    '대상자원':'RESOURCE','대상자원명':'RESOURCE','대상자원이름':'RESOURCE','대상자원id':'RESOURCE',
    '자원':'RESOURCE','자원명':'RESOURCE','자원이름':'RESOURCE','자원id':'RESOURCE','대상명':'RESOURCE','대상이름':'RESOURCE','대상id':'RESOURCE',
    '대상리소스':'RESOURCE','대상리소스명':'RESOURCE','대상리소스id':'RESOURCE','리소스':'RESOURCE','리소스이름':'RESOURCE',
    '영향자원':'RESOURCE','영향받는자원':'RESOURCE','영향받는리소스':'RESOURCE','영향받는리소스명':'RESOURCE','영향리소스':'RESOURCE',
    '관련자원':'RESOURCE','관련자원명':'RESOURCE','관련리소스':'RESOURCE','관련리소스명':'RESOURCE','대상인스턴스':'RESOURCE','대상인스턴스명':'RESOURCE',
    '대상서버':'HOST','대상서버명':'HOST','대상시스템':'SYSTEM','대상시스템명':'SYSTEM','대상계정':'ACCOUNT','대상사용자':'USER',
    'resource':'RESOURCE','resources':'RESOURCE','resourcenames':'RESOURCE','targetresource':'RESOURCE','targetresources':'RESOURCE','targetresourcename':'RESOURCE','targetresourceid':'RESOURCE',
    'targetname':'RESOURCE','targetid':'RESOURCE','affectedresource':'RESOURCE','affectedresources':'RESOURCE','affectedresourcename':'RESOURCE','affectedresourceid':'RESOURCE','relatedresource':'RESOURCE','relatedresources':'RESOURCE',
    'email':'EMAIL','이메일':'EMAIL','phone':'PHONE','전화번호':'PHONE','password':'SECRET','비밀번호':'SECRET','secretaccesskey':'SECRET','apikey':'SECRET','sessiontoken':'SECRET',
}
# Expanded report vocabulary. CHANGE is a context, not a whole-cell alias.
LABELS.update({
    '수행자':'USER','수행인원':'USER','수행인원명':'USER','수행자명':'USER',
    '작업자':'USER','작업자명':'USER','작업인원':'USER','수행계정':'USER',
    '수행사용자':'USER','수행사용자명':'USER','변경자':'USER','요청자':'USER',
    '실행자':'USER','담당자':'USER','담당자명':'USER','처리자':'USER',
    'iamuser명':'USER','iamuser이름':'USER','iam사용자이름':'USER',
    'iam사용자계정':'USER','iam사용자계정명':'USER','iamusername':'USER',
    'actor':'USER','performedby':'USER','operator':'USER','executedby':'USER',
    '대상':'RESOURCE','target':'RESOURCE','대상사용자명':'USER','대상iam사용자':'USER',
    '대상역할':'ROLE','대상역할명':'ROLE','customrole':'ROLE','customrolename':'ROLE',
    'iamrole명':'ROLE','iam역할명':'ROLE','대상iamrole':'ROLE',
    '변경내용':'CHANGE','변경내역':'CHANGE','변경상세':'CHANGE','변경사항':'CHANGE',
    '작업내용':'CHANGE','작업내역':'CHANGE','changedetail':'CHANGE',
    'changedetails':'CHANGE','changecontent':'CHANGE','change':'CHANGE',
    'clientvpnendpointid':'RESOURCE','cvpnendpointid':'RESOURCE','clientvpnid':'RESOURCE',
})
ALIASES = re.compile(r'[A-Z][A-Z_]*_\d{4,}\Z')
IGNORE = {'','-','—','n/a','na','none','null','unknown','redacted','[redacted]','없음','미확인','확인불가','root','iamuser','iamrole','assumedrole','awsservice','localhost','127.0.0.1','0.0.0.0','0.0.0.0/0','::','::/0','::1'}
# Exact public resource types are not identifiers. Avoid treating dates, counts,
# instance types or generic status values as names in broad resource columns.
PUBLIC_RESOURCE = {
    'ec2','amazonec2','rds','amazonrds','s3','amazons3','ebs','amazonebs','eip','elastic ip',
    'alb','nlb','elb','vpc','subnet','security group','sg','iam','iam user','iam role',
    'lambda','aws lambda','cloudwatch','amazoncloudwatch','ecs','eks','aws batch',
    'instance','ec2 instance','rds instance','volume','snapshot','bucket','load balancer',
    'awssecretsmanager','awsdirectoryservice','amazoncloudwatch','amazonecs','amazoneks','amazonfsx','awsdatatransfer',
    'amazonmanagedgrafana','grafana','guardduty','amazonguardduty','amazonvpc','awslambda','awsbatch','amazonroute53','route 53',
    'ec2 인스턴스','rds 인스턴스','ebs 볼륨','보안그룹','보안 그룹','로드 밸런서','탄력적 ip',
    'all','전체','해당없음','해당 없음','미사용','사용','정상','비정상','삭제','생성','변경','자원','리소스',
}
# Keep work-state suffixes separate from the identity (not arbitrary parentheses).
STATUS_WORDS = r'(?:중지\s*요청|중지\s*완료|중지|삭제\s*요청|삭제\s*완료|삭제|생성\s*요청|생성\s*완료|변경\s*요청|변경\s*완료|작업\s*예정|작업\s*완료|재시작\s*요청|재시작|가동\s*중|운영\s*중|사용\s*중|미사용|정상|비정상|stopped|running|pending)'
STATUS_SUFFIX = re.compile(r'\s*[（(]\s*'+STATUS_WORDS+r'\s*[）)]\s*$', re.I)
CHANGE_TOKEN = re.compile(r'(?<![A-Za-z0-9_])(?:[A-Za-z0-9][A-Za-z0-9_.@+-]*[-_.@][A-Za-z0-9_.@+-]+|[A-Za-z0-9]*CustomRole[A-Za-z0-9_.@+-]*)(?![A-Za-z0-9_])',re.I)
ROLE_TOKEN = re.compile(r'(?<![A-Za-z0-9_])[A-Za-z0-9_.@+-]*CustomRole[A-Za-z0-9_.@+-]*(?![A-Za-z0-9_])',re.I)
CONTEXT_LABEL = re.compile(r'(?<![A-Za-z0-9_])(?P<label>IAM\s*(?:User(?:\s*Name)?|Role(?:\s*Name)?|사용자(?:\s*명|\s*이름)?|역할(?:\s*명)?)|Custom\s*Role(?:\s*Name)?|user[_ -]?name|role[_ -]?name|policy[_ -]?name|사용자\s*명|역할\s*명|수행\s*자|작업\s*자)\s*(?:[:=：]\s*|\s+)[\"\']?(?P<value>[A-Za-z0-9][A-Za-z0-9_.@+/-]*|[가-힣]{2,20})(?![A-Za-z0-9_])', re.I)
CHANGE_PUBLIC = {'name','id','user','role','policy','customrole','iam','create','delete','update','attach','detach','true','false','allow','deny','enabled','disabled','success','failed','read-only','read-write','on-demand','multi-az','single-az','aws-managed','customer-managed','in-use','available','not-applicable','사용자','역할','변경','생성','삭제','추가','수정','권한','정책','연결','해제','요청','완료','계정','이름','사용','미사용','중지','대상','명','변경됨','생성됨','삭제됨'}

REVIEW = [('BUSINESS_COST',re.compile(r'\$\s*\d|청구|비용|절감|cost|billing',re.I)),('SECURITY_POSTURE',re.compile(r'0\.0\.0\.0/0|전체\s*개방|미사용\s*계정|오래된\s*(?:key|키)|security group|access key',re.I)),('OPERATING_METRICS',re.compile(r'\b(?:CPU|Memory|threshold)\b|메모리|임계치',re.I))]

def norm(s): return re.sub(r'[^\w가-힣]', '', s.casefold()).replace('_','')
def literal(v):
    # ASCII IDs beside Korean particles must still match; Korean custom names
    # can also appear immediately before a grammatical suffix.
    if v.isascii(): return re.compile(r'(?<![A-Za-z0-9_])'+re.escape(v)+r'(?![A-Za-z0-9_])')
    return re.compile(re.escape(v))
def usable(v): return v.strip().casefold() not in IGNORE and not ALIASES.fullmatch(v.strip())

def lines(page):
    out=[]
    for block in page.get_text('rawdict', flags=pdf.TEXTFLAGS_RAWDICT & ~pdf.TEXT_PRESERVE_IMAGES)['blocks']:
        for line in block.get('lines',[]):
            chars=[]; text=''
            for span in line['spans']:
                for c in span['chars']:
                    text+=c['c']; chars.extend([(c,span)]*len(c['c']))
            if text.strip(): out.append((text,chars,line.get('dir',(1,0))))
    return out

class Mapper:
    def __init__(self, explicit, preserve):
        self.values=dict(explicit); self.count=Counter(); self.preserve=preserve
        self.used=set(explicit.values())
    def alias(self, v, kind):
        if v in self.values: return self.values[v]
        if kind=='SECRET': a='REDACTED'
        else:
            while True:
                self.count[kind]+=1; i=self.count[kind]
                a=str(100000000000+i) if kind=='ACCOUNT' else f'{kind}_{i:04d}'
                if a not in self.used and a!=v: break
        self.values[v]=a; self.used.add(a); return a
    def valid(self,v,kind):
        if not usable(v): return False
        if kind=='ACCOUNT': return bool(re.fullmatch(r'\d{12}',v)) and not (self.preserve and re.fullmatch(r'100000\d{6}',v))
        if kind in ('RESOURCE','USER','ROLE'):
            if v.casefold() in PUBLIC_RESOURCE or v.casefold() in CHANGE_PUBLIC or re.fullmatch(r'\d+\s*명',v): return False
            if re.fullmatch(r'[+-]?\d+(?:[.,]\d+)?%?|\d{4}[-/]\d{1,2}(?:[-/]\d{1,2})?',v): return False
            if re.fullmatch(r'(?:db\.)?[a-z][a-z0-9]*\d[a-z0-9]*\.(?:nano|micro|small|medium|(?:\d+)?x?large|metal(?:-\d+xl)?)',v,re.I): return False
        if kind=='CHANGE': return False
        if kind=='ACCOUNT_PARTIAL': return len(v)==12
        if kind=='IP':
            try:
                ip=ipaddress.ip_interface(v).ip
                return not (ip.is_loopback or ip.is_unspecified)
            except ValueError: return False
        return True
    def discover(self,text):
        # Parse full ARN; replace the identifier parts consistently in all contexts.
        for m in ARN.finditer(text):
            p=m.group().split(':',5)
            if len(p)!=6: continue
            if self.valid(p[4],'ACCOUNT'): self.alias(p[4],'ACCOUNT')
            tail=p[5]; bits=re.split(r'[/ :]',tail)
            if len(bits)>1:
                kind={'user':'USER','role':'ROLE','assumed-role':'ROLE','policy':'POLICY','function':'FUNCTION'}.get(bits[0],'RESOURCE')
                for v in bits[1:]:
                    if usable(v) and not v.isdigit(): self.alias(v,kind)
            elif usable(tail): self.alias(tail,'RESOURCE')
        for kind,pat in RULES:
            for m in pat.finditer(text):
                v=m.group(1) if m.lastindex else m.group()
                if self.valid(v,kind): self.alias(v,kind)
        # Explicit contextual identifiers are discovered without replacing action prose.
        self.discover_context(text)
        # Labeled values, including spaced Korean labels and status suffixes.
        for m in FIELD_LABEL.finditer(text):
            k=LABELS.get(norm(m['label'])); v=m['value']
            if k=='CHANGE': continue
            if k: self.discover_identity(v,k)

    def discover_context(self,text):
        for m in ROLE_TOKEN.finditer(text):
            v=m.group()
            if v.casefold()!='customrole' and self.valid(v,'ROLE'): self.alias(v,'ROLE')
        for m in CONTEXT_LABEL.finditer(text):
            v=m['value']; label=norm(m['label'])
            kind='ROLE' if 'role' in label or '역할' in label else 'POLICY' if 'policy' in label else 'USER'
            if self.valid(v,kind) and not re.fullmatch(r'\d+',v): self.alias(v,kind)

    def discover_identity(self,v,kind):
        v=v.strip(); v=STATUS_SUFFIX.sub('',v).strip()
        if not v or re.fullmatch(r'[（(]\s*'+STATUS_WORDS+r'\s*[）)]',v,re.I): return
        if kind=='CHANGE': self.discover_change(v); return
        # Mixed identity columns can contain prefixed labels, e.g. IAM User: name.
        if CONTEXT_LABEL.search(v):
            self.discover_context(v); return
        if ARN.search(v): return  # ARN components are discovered in the first pass
        # Comma / semicolon separated identities; keep the separators intact.
        if re.search(r'[,;、]',v):
            for part in re.split(r'[,;、]',v): self.discover_identity(part,kind)
            return
        if ROLE_TOKEN.fullmatch(v) and v.casefold()!='customrole': kind='ROLE'
        if self.valid(v,kind): self.alias(v,kind)

    def discover_change(self,text):
        self.discover_context(text)
        # Only identifier-like tokens in change detail; preserve ordinary prose,
        # public region names, API labels, numbers, instance types and states.
        for m in CHANGE_TOKEN.finditer(text):
            v=m.group().rstrip('.')
            if re.fullmatch(r'(?:[a-z]{2}(?:-[a-z]+)+-\d+|\d{4}-\d{2}-\d{2}|\d+(?:\.\d+)+|[A-Z][A-Z_]+_\d{4,})',v,re.I): continue
            if v.lower().startswith(('http','www.','arn:')) or v.casefold() in CHANGE_PUBLIC: continue
            if not re.search(r'[A-Za-z]',v): continue
            if self.valid(v,'RESOURCE'):
                self.alias(v,'ROLE' if ROLE_TOKEN.fullmatch(v) else 'RESOURCE')

# Match known labels exactly, not arbitrary preceding text; support spaces between
# Korean words. Avoid using loose field extraction on prose in change columns.
FIELD_LABEL = re.compile(r'(?<![A-Za-z0-9_가-힣])(?P<label>'+ '|'.join(
    r'[ _-]*'.join(map(re.escape,k)) for k in sorted(LABELS,key=len,reverse=True)
    )+r')\s*[:=：]\s*[\"\']?(?P<value>[^\s,;\"\']+)',re.I)

def cell_parts(ls, box):
    """Return (line index, start, end, text) within a cell, using glyph centers."""
    if not box: return []
    rect=pdf.Rect(box); parts=[]
    for li,(text,chars,_) in enumerate(ls):
        hits=[]
        for i,(c,_) in enumerate(chars):
            b=pdf.Rect(c['bbox']); x=(b.x0+b.x1)/2; y=(b.y0+b.y1)/2
            if rect.x0<=x<rect.x1 and rect.y0<=y<rect.y1: hits.append(i)
        if not hits: continue
        a,b=hits[0],hits[-1]+1
        while a<b and text[a].isspace(): a+=1
        while a<b and text[b-1].isspace(): b-=1
        if a<b: parts.append((li,a,b,text[a:b]))
    return sorted(parts,key=lambda z:(ls[z[0]][1][z[1]][0]['origin'][1],ls[z[0]][1][z[1]][0]['origin'][0]))

def table_discover(page, ls, mapper, notes, pno):
    # Use physical borders first. If there is no recognized header, try
    # text alignment. Tables with unsupported layouts remain review items.
    found_headers=set(); scoped=[]; had_error=False; change_cells=[]
    for strategy in ('lines','text'):
        try:
            tables=page.find_tables(strategy=strategy, min_words_vertical=2).tables
        except Exception:
            had_error=True; continue
        for t in tables:
            rows=t.extract(); headers=t.header.names or []
            if not rows: continue
            kinds=[LABELS.get(norm(h or '')) for h in headers]
            start=0 if t.header.external else 1
            # Some PDFs represent multiline column names as separate rows.
            if not any(kinds) and not t.header.external and len(rows)>=2:
                combined=[(a or '')+(b or '') for a,b in zip(rows[0],rows[1])]
                kinds=[LABELS.get(norm(h)) for h in combined]
                if any(kinds): start=2
            if not any(kinds): continue
            if strategy=='text' and (len(kinds)<2 or len(rows)<=start): continue
            # Avoid double processing the same header region across strategies.
            header_boxes=t.header.cells or []
            active=[]
            for j,kind in enumerate(kinds):
                if not kind: continue
                h=header_boxes[j] if j<len(header_boxes) else None
                hr=pdf.Rect(h or t.bbox)
                if strategy=='text' and any(abs(hr.x0-x)<12 and abs(hr.y0-y)<16 for x,y in found_headers): continue
                found_headers.add((hr.x0,hr.y0)); active.append((j,kind))
            for ri in range(start,len(rows)):
                row=rows[ri]
                for j,kind in active:
                    if j>=len(row) or not row[j]: continue
                    v=row[j].strip()
                    if LABELS.get(norm(v)): continue # repeated header
                    if kind=='CHANGE':
                        change_cells.append(v)
                        notes.add((pno,'CHANGE_DETAIL_IDENTIFIER_REVIEW'))
                        continue
                    if '\n' in v:
                        # Preserve geometry: for a wrapped identifier, redact all
                        # fragments, put one alias at its first fragment. Never
                        # add partial tokens to the global mapping.
                        parts=cell_parts(ls,t.rows[ri].cells[j])
                        # Remove status suffix from the discovery range while leaving
                        # its glyphs untouched. A standalone status is not an ID.
                        trimmed=[]
                        for li,a,b,part in parts:
                            if re.fullmatch(r'[（(]\s*'+STATUS_WORDS+r'\s*[）)]',part,re.I): continue
                            base=STATUS_SUFFIX.sub('',part).rstrip()
                            if base: trimmed.append((li,a,a+len(base),base))
                        parts=trimmed
                        joined=''.join(x[3] for x in parts)
                        if len(parts)==1:
                            mapper.discover_identity(parts[0][3],kind)
                            continue
                        if (2<=len(parts)<=6 and len(joined)<=180 and
                            all(x[3] for x in parts) and
                            all(re.fullmatch(r'[A-Za-z0-9_.:/@+-]+',x[3]) for x in parts) and
                            mapper.valid(joined,kind)):
                            # A known joined value or a trailing separator is
                            # a useful wrapping hint. Otherwise a multiline cell
                            # can be a list; treat each line as its own identifier
                            # and flag the interpretation for visual review.
                            if joined in mapper.values or any(x[3].endswith(('-', '/', ':', '_', '.')) for x in parts[:-1]):
                                alias=mapper.alias(joined,kind)
                                scoped.extend((li,a,b,alias if i==0 else '') for i,(li,a,b,_) in enumerate(parts))
                            else:
                                for li,a,b,part in parts:
                                    mapper.discover_identity(part,kind)
                                    if part in mapper.values:
                                        scoped.append((li,a,b,mapper.values[part]))
                            notes.add((pno,'MULTILINE_IDENTIFIER_VISUAL_REVIEW'))
                        else:
                            for _,_,_,part in parts: mapper.discover_identity(part,kind)
                            notes.add((pno,'MULTILINE_TABLE_CELL_REVIEW'))
                        continue
                    if len(v)>180: notes.add((pno,'LONG_TABLE_CELL_REVIEW')); continue
                    mapper.discover_identity(v,kind)
            if strategy=='text' and active: notes.add((pno,'TEXT_TABLE_VISUAL_REVIEW'))
        # Only attempt text extraction if border detection found no known
        # headers, or if standalone recognized headers remain uncovered.
        if strategy=='lines' and found_headers:
            unmatched=False
            for t,chars,_ in ls:
                if LABELS.get(norm(t)):
                    b=pdf.Rect(chars[0][0]['bbox'])
                    if not any(abs(b.x0-x)<20 and abs(b.y0-y)<20 for x,y in found_headers): unmatched=True
            if not unmatched: break
    if had_error: notes.add((pno,'TABLE_DETECTION_FAILED'))
    for t,chars,_ in ls:
        if LABELS.get(norm(t)):
            b=pdf.Rect(chars[0][0]['bbox'])
            if not any(abs(b.x0-x)<20 and abs(b.y0-y)<25 for x,y in found_headers):
                notes.add((pno,'SENSITIVE_HEADER_UNMATCHED_REVIEW'))
    return scoped,change_cells

def load_map(path):
    if not path: return {}
    data=json.loads(path.read_text(encoding='utf-8-sig'))
    if not isinstance(data,dict): raise ValueError('Mapping must be a JSON object.')
    for k,v in data.items():
        if not isinstance(k,str) or not isinstance(v,str) or not k.strip() or len(k)>500 or '\n' in k or not re.fullmatch(r'[A-Za-z0-9_.@-]{1,100}',v) or k==v:
            raise ValueError('Invalid mapping: use nonempty single-line originals and ASCII aliases.')
    if set(data)&set(data.values()): raise ValueError('Mapping originals and aliases must not overlap.')
    return data

def matches(text, mapping):
    candidates=[]
    for old,new in mapping.items():
        for m in literal(old).finditer(text): candidates.append((m.start(),m.end(),old,new))
    chosen=[]
    for x in sorted(candidates,key=lambda x:(-(x[1]-x[0]),x[0])):
        if not any(x[0]<y[1] and y[0]<x[1] for y in chosen): chosen.append(x)
    return sorted(chosen)

def line_geometry(ls):
    result=[]
    for t,chars,direction in ls:
        a=len(t)-len(t.lstrip()); b=len(t.rstrip())
        if a>=b or direction[0]<.999 or abs(direction[1])>.001:
            result.append(None); continue
        r=pdf.Rect(chars[a][0]['bbox'])
        for c,_ in chars[a+1:b]: r |= pdf.Rect(c['bbox'])
        result.append((a,b,r,chars[a][0]['origin'][1],chars[a][1]['size']))
    return result


def wrapped_matches(ls,mapping):
    """Known values split across nearby glyph lines. Never join whole pages for editing."""
    known={old:new for old,new in mapping.items() if len(old)>=8 and not any(c.isspace() for c in old)}
    if not known: return []
    geom=line_geometry(ls); proposed=[]
    for i,g in enumerate(geom):
        if not g: continue
        chain=[i]; combined=ls[i][0][g[0]:g[1]]; spans=[(0,len(combined),i,g[0])]
        for _ in range(3):
            a,b,r,base,size=geom[chain[-1]]
            candidates=[]
            for j,h in enumerate(geom):
                if h is None or j in chain: continue
                _,_,q,y,fs=h; dy=y-base; dx=q.x0-r.x1
                same=abs(dy)<=max(1.0,size*.2) and -.5<=dx<=max(1.5,size*.5)
                below=(size*.5<=dy<=max(size,fs)*1.8 and
                       min(r.x1,q.x1)-max(r.x0,q.x0)>0 and
                       (abs(q.x0-r.x0)<=max(size,fs)*1.5 or abs(q.x1-r.x1)<=max(size,fs)*1.5))
                if same or below: candidates.append((0 if same else 1,abs(dx) if same else dy,abs(q.x0-r.x0),j))
            if not candidates: break
            _,_,_,j=min(candidates); a,b,*_=geom[j]; start=len(combined)
            combined+=ls[j][0][a:b]; spans.append((start,len(combined),j,a)); chain.append(j)
            for x,y,old,new in matches(combined,known):
                hits=[(li,offset+max(x,l)-l,offset+min(y,r)-l) for l,r,li,offset in spans if x<r and y>l]
                if len(hits)<2 or any(b-a<1 for _,a,b in hits): continue
                if hits[-1][0]!=j: continue
                proposed.append((len(old),hits,new))
    accepted=[]; used=[]
    for _,hits,new in sorted(proposed,key=lambda x:-x[0]):
        if any(i==j and a<d and c<b for i,a,b in hits for j,c,d in used): continue
        used.extend(hits)
        accepted.extend((i,a,b,new if k==0 else '') for k,(i,a,b) in enumerate(hits))
    return accepted


def apply_jobs(p,ls,mapper,scoped,notes,stats):
    n=p.number+1; jobs=[]
    wrapped=wrapped_matches(ls,mapper.values)
    if wrapped: notes.add((n,'WRAPPED_KNOWN_IDENTIFIER_REVIEW'))
    scoped=wrapped+list(scoped)
    for li,(t,chars,direction) in enumerate(ls):
        for kind,pat in REVIEW:
            if pat.search(t): notes.add((n,kind))
        local=[]
        for idx,a,b,new in scoped:
            if idx==li and not any(a<y[1] and y[0]<b for y in local):
                local.append((a,b,t[a:b],new))
        global_hits=[x for x in matches(t,mapper.values) if not any(x[0]<y[1] and y[0]<x[1] for y in local)]
        for a,b,old,new in sorted(set(local+global_hits)):
            if direction[0]<.999 or abs(direction[1])>.001: raise ValueError(f'Rotated/vertical sensitive text on page {n}; manual redaction needed.')
            cells=chars[a:b]; rect=pdf.Rect(cells[0][0]['bbox'])
            for c,_ in cells[1:]: rect |= pdf.Rect(c['bbox'])
            if rect.is_empty or rect.width<.5: raise ValueError(f'Invalid sensitive text coordinates on page {n}.')
            c,span=cells[0]; baseline=c['origin'][1]
            erase=pdf.Rect(rect.x0+.01,rect.y0+rect.height*.25,rect.x1-.01,rect.y1-rect.height*.25)
            if erase.is_empty: erase=rect
            p.add_redact_annot(erase,fill=False,cross_out=False)
            jobs.append((rect,baseline,span['size'],span['color'],new)); stats['replacements']+=1
    if jobs:
        p.apply_redactions(images=pdf.PDF_REDACT_IMAGE_NONE,graphics=pdf.PDF_REDACT_LINE_ART_NONE,text=pdf.PDF_REDACT_TEXT_REMOVE)
        for rect,base,size,color,new in jobs:
            if not new: continue
            width=pdf.get_text_length(new,fontname='helv',fontsize=1)
            size=min(size,rect.width/max(width,.01))
            if size<5: notes.add((n,'SMALL_ALIAS_FONT_VISUAL_REVIEW'))
            rgb=tuple(((color>>shift)&255)/255 for shift in (16,8,0))
            p.insert_text((rect.x0,base),new,fontname='helv',fontsize=size,color=rgb,overlay=True)
        stats['pages_changed']+=1
    return bool(jobs)


def residuals(doc,mapper):
    for p in doc:
        t=p.get_text(); compact=''.join(t.split())
        for old,new in mapper.values.items():
            exact=bool(literal(old).search(t))
            contiguous=old in t
            compact_hit=len(old)>=12 and not any(c.isspace() for c in old) and old in compact
            if exact or compact_hit:
                yield p.number+1,old,new,('EXACT' if exact else 'EMBEDDED' if contiguous else 'COMPACT_ONLY')


def write_failure(out,failures,show_values):
    import hashlib
    path=out.with_suffix('.blocked.csv')
    with path.open('x',encoding='utf-8-sig',newline='') as f:
        w=csv.writer(f); w.writerow(['page','match_type','alias','fingerprint','original_length']+(['original_value'] if show_values else []))
        for n,old,new,kind in failures:
            # The optional raw field is local-only; neutralize spreadsheet formula prefixes.
            raw=("'"+old if old.startswith(('=','+','-','@','\t','\r','\n')) else old)
            w.writerow([n,kind,new,hashlib.sha256(old.encode()).hexdigest()[:12],len(old)]+([raw] if show_values else []))
    return path

def run(args):
    src=args.input.resolve(); out=(args.output or src.with_name(src.stem+'_sanitized.pdf')).resolve()
    report=out.with_suffix('.review.csv')
    if src.suffix.lower()!='.pdf' or not src.is_file(): raise ValueError('Input must be an existing PDF.')
    if out.suffix.lower()!='.pdf' or src==out or any(p.exists() for p in (out,report,out.with_suffix('.blocked.csv'))): raise ValueError('Choose a new PDF output path (no overwrite).')
    out.parent.mkdir(parents=True,exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='.pdf_sanitize_',dir=out.parent) as td:
        process(args,src,out,report,Path(td)/'result.pdf')

def process(args,src,out,report,tmp):
    explicit=load_map(args.mapping); mapper=Mapper(explicit,args.preserve_existing_accounts)
    notes=set(); stats=Counter(); page_lines=[]; scoped_by_page={}; changes=[]
    with pdf.open(src) as doc:
        if doc.needs_pass: raise ValueError('Encrypted PDF: create an authorized decrypted local copy first.')
        if not doc.page_count: raise ValueError('Empty PDF.')
        for p in doc:
            n=p.number+1; ls=lines(p); page_lines.append(ls)
            if not ls: notes.add((n,'NO_EXTRACTABLE_TEXT'))
            if p.get_image_info(): notes.add((n,'IMAGE_OR_CHART_VISUAL_REVIEW'))
            if any(a.type[0]==pdf.PDF_ANNOT_REDACT for a in (p.annots() or [])): raise ValueError('Existing redaction annotations: apply or remove them in a local copy first.')
            if p.first_widget: raise ValueError('Interactive PDF forms are not supported; export a static PDF first.')
            for t,_,_ in ls:
                mapper.used.update(re.findall(r'\b[A-Z][A-Z_]*_\d{4,}\b|\b\d{12}\b',t))
        if not any(page_lines): raise ValueError('No extractable text. Image-only PDF needs local OCR or manual redaction.')
        if any('-----BEGIN' in t and 'PRIVATE KEY-----' in t for ls in page_lines for t,_,_ in ls):
            raise ValueError('Private key block detected; manually remove the entire block before proceeding.')
        # Explicit mapping is authoritative. Learn typed names from ARN / context first.
        for ls in page_lines:
            for t,_,_ in ls: mapper.discover(t)
        # Learn identity columns before free-form change descriptions.
        if not args.no_tables:
            for p,ls in zip(doc,page_lines):
                scoped_by_page[p.number],cells=table_discover(p,ls,mapper,notes,p.number+1)
                changes.extend(cells)
        for v in changes: mapper.discover_change(v)
        for ls in page_lines:
            for t,_,_ in ls:
                for m in FIELD_LABEL.finditer(t):
                    if LABELS.get(norm(m['label']))=='CHANGE': mapper.discover_change(t[m.start('value'):])
        if args.keywords:
            for s in args.keywords.read_text(encoding='utf-8-sig').splitlines():
                s=s.strip()
                if s and not s.startswith('#') and usable(s): mapper.alias(s,'KEYWORD')
        # Never silently replace an already-present alias with a different identity.
        for old,new in mapper.values.items():
            if old!=new and new in mapper.values and mapper.values[new]!=new: raise ValueError('Overlapping alias mapping; revise explicit map.')
        for p,ls in zip(doc,page_lines):
            apply_jobs(p,ls,mapper,scoped_by_page.get(p.number,[]),notes,stats)
            for a in list(p.annots() or []): p.delete_annot(a)
        # Strip auxiliary content that could retain source identifiers; links/bookmarks are intentionally removed.
        doc.set_toc([])
        doc.scrub(attached_files=True,embedded_files=True,hidden_text=True,javascript=True,metadata=True,xml_metadata=True,remove_links=True,thumbnails=True,clean_pages=True,redactions=False)
        doc.save(tmp,garbage=4,deflate=True,clean=True)
    try:
        # Retry only coordinate-backed matches on the saved text layer, never
        # disable the conservative compact residual gate.
        for _ in range(2):
            retry=tmp.with_name('retry.pdf'); changed=False
            with pdf.open(tmp) as checked:
                failures=list(residuals(checked,mapper))
                if not failures: break
                for n in sorted({x[0] for x in failures}):
                    p=checked[n-1]
                    changed |= apply_jobs(p,lines(p),mapper,[],notes,stats)
                if changed: checked.save(retry,garbage=4,deflate=True,clean=True)
            if not changed: break
            retry.replace(tmp)
        with pdf.open(tmp) as checked:
            failures=list(residuals(checked,mapper))
            if failures:
                path=write_failure(out,failures,args.show_residual_values)
                print(f'Local diagnostic: {path}',file=sys.stderr)
                raise ValueError(f'Original identifier remains on page {failures[0][0]}; {len(failures)} residual candidates; no final PDF published.')
            for p in checked:
                if '\ufffd' in p.get_text(): notes.add((p.number+1,'TEXT_ENCODING_REVIEW'))
        with report.open('x',encoding='utf-8-sig',newline='') as f:
            w=csv.writer(f); w.writerow(['page','review_type']); w.writerows(sorted(notes))
        tmp.rename(out)
    finally:
        if tmp.exists(): tmp.unlink()
    print(f'Pages: {len(page_lines)} | Changed: {stats["pages_changed"]} | Replacements: {stats["replacements"]}')
    print(f'Review entries: {len(notes)} | PDF: {out} | Review: {report}')
    print('REVIEW REQUIRED: check all pages visually, especially images, tables, wrapped identifiers and unknown names. Not a guarantee of anonymity.')

def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('input',type=Path); ap.add_argument('--output',type=Path)
    ap.add_argument('--mapping',type=Path,help='Local JSON object: original -> alias; never upload it.')
    ap.add_argument('--keywords',type=Path,help='Local UTF-8 list, one literal per line.')
    ap.add_argument('--preserve-existing-accounts',action='store_true',help='Only for previously pseudonymized account IDs.')
    ap.add_argument('--no-tables',action='store_true',help='Disable table header based detection.')
    ap.add_argument('--show-residual-values',action='store_true',help='Include original values in local blocked CSV only; treat as confidential.')
    args=ap.parse_args()
    try: run(args)
    except Exception as e:
        # Do not print arbitrary exception payloads from PDF parsing (may contain original data).
        print('ERROR: '+(str(e) if isinstance(e,ValueError) and str(e).startswith(('Input must','Choose a new','Encrypted PDF','Empty PDF','No extractable','Private key','Interactive PDF','Existing redaction','Rotated/vertical','Invalid sensitive','Original identifier','Mapping must','Invalid mapping','Mapping originals','Overlapping alias')) else type(e).__name__),file=sys.stderr)
        return 1
    return 0
if __name__=='__main__': sys.exit(main())
