"""Account-scoped acquisition exclusions. Never mutate Gmail or existing EML."""
from __future__ import annotations

import contextlib
import email.parser
import email.policy
import fnmatch
import hashlib
import json
import re
import subprocess
import sys
import unicodedata
from html.parser import HTMLParser

from .core import ArchiveError, connection, get_state, set_state, load_config

KEY='sync_exclusion_rules'
MAX_RULES=128
MAX_PATTERN=512
MAX_RAW=48*1024*1024
MAX_TEXT=256*1024
MAX_PARTS=512
MAX_DEPTH=24
FIELDS=('sender','subject','body')
OPERATORS=('starts','ends','contains','equals','wildcard','regex')


class Incomplete(ValueError):
    """No exclusion may be inferred from incomplete or ambiguous input."""


def validate_rules(value):
    if not isinstance(value,list) or len(value)>MAX_RULES:
        raise ValueError('Invalid exclusion rules')
    result=[]
    for rule in value:
        if not isinstance(rule,dict) or set(rule)!={'field','operator','pattern','case_sensitive','enabled'}:
            raise ValueError('Invalid exclusion rules')
        pattern=rule['pattern']
        if (rule['field'] not in FIELDS or rule['operator'] not in OPERATORS or
                not isinstance(pattern,str) or not pattern.strip() or len(pattern)>MAX_PATTERN or
                '\x00' in pattern or type(rule['case_sensitive']) is not bool or type(rule['enabled']) is not bool):
            raise ValueError('Invalid exclusion rules')
        if rule['operator']=='regex':
            try:re.compile(pattern,0 if rule['case_sensitive'] else re.IGNORECASE)
            except (re.error,RecursionError,OverflowError):
                raise ValueError('Invalid exclusion regular expression') from None
        result.append(dict(rule))
    return result


def read_rules(db):
    return validate_rules(json.loads(get_state(db,KEY,'[]')))


def save_rules(cfg,rules,*,expected_revision=None):
    from .setup import exclusive
    rules=validate_rules(rules)
    with exclusive(cfg.db_path.parent/'gmail-sync.lock'):
        if cfg.config_source is not None:
            cfg=load_config(cfg.config_source)
        if cfg.restore_pending:
            raise ArchiveError('Reauthorize the restored Google account first')
        with contextlib.closing(connection(cfg)) as db:
            db.execute('BEGIN IMMEDIATE')
            if db.execute("SELECT 1 FROM requests WHERE state IN ('QUEUED','RUNNING') LIMIT 1").fetchone():
                raise ArchiveError('Wait for queued or running operations')
            previous=read_rules(db)
            if expected_revision is not None and rule_revision(previous)!=expected_revision:
                raise ValueError('Exclusion rules changed; reload the page')
            if previous!=rules:
                set_state(db,KEY,json.dumps(rules,ensure_ascii=False,separators=(',',':')))
                set_state(db,'labels_policy_dirty',1)
                set_state(db,'full_verified_cycles',0)
            db.commit()


def active(rules):
    return [r for r in rules if r['enabled']]


def normalized(value):
    return unicodedata.normalize('NFC',value)


def _literal(rule,text):
    pattern=normalized(rule['pattern'])
    text=normalized(text)
    if not rule['case_sensitive']:
        pattern,text=pattern.casefold(),text.casefold()
    op=rule['operator']
    if op=='starts':return text.startswith(pattern)
    if op=='ends':return text.endswith(pattern)
    if op=='contains':return pattern in text
    if op=='equals':return text==pattern
    if op=='wildcard':
        # Only * and ? are special; square brackets are literal.
        return fnmatch.fnmatchcase(text,pattern.replace('[','[[]'))
    raise ValueError('Unknown exclusion operator')


# Isolate the stdlib regex engine. Its backtracking has no native timeout;
# the subprocess is killed/reaped by subprocess.run on deadline. Only bounded
# JSON is passed on stdin; no mail or pattern text appears in argv or logs.
_REGEX_PROGRAM = (
    "import json,re,sys\n"
    "rows=json.load(sys.stdin)\n"
    "print(json.dumps([i for i,p,t,c in rows if re.search(p,t,0 if c else re.IGNORECASE)]))\n"
)


def matching_rules(rules,fields):
    hits=[]
    regex=[]
    total=0
    for index,rule in enumerate(rules):
        if not rule['enabled'] or rule['field'] not in fields:
            continue
        text=fields[rule['field']]
        if not isinstance(text,str) or len(text)>MAX_TEXT:
            raise Incomplete('Exclusion evaluation incomplete')
        if rule['operator']=='regex':
            text=normalized(text)
            total+=len(text.encode('utf-8'))
            if total>2*1024*1024:
                raise Incomplete('Exclusion evaluation incomplete')
            regex.append((index,rule['pattern'],text,rule['case_sensitive']))
        elif _literal(rule,text):
            hits.append(index)
    if hits:
        # OR semantics: an independently established literal match is sufficient.
        return hits
    if regex:
        try:
            result=subprocess.run([sys.executable,'-I','-c',_REGEX_PROGRAM],
                                  input=json.dumps(regex),text=True,capture_output=True,timeout=1,check=True,env={})
            indices=json.loads(result.stdout)
            allowed={r[0] for r in regex}
            if not isinstance(indices,list) or any(type(i) is not int or i not in allowed for i in indices):
                raise ValueError('Invalid result')
            return sorted(set(indices))
        except (OSError,ValueError,subprocess.SubprocessError):
            raise Incomplete('Exclusion evaluation incomplete') from None
    return []


def header_fields(message):
    # A decoded From header contains display name and mailbox. Literal equality
    # applies to the complete decoded value, not just its addr-spec.
    result={}
    for field,name in [('sender','From'),('subject','Subject')]:
        value=message.get(name)
        if value is not None and getattr(value,'defects',()):
            raise Incomplete('Exclusion evaluation incomplete')
        result[field]=str(value or '')
    return result


def metadata_fields(doc):
    payload=doc.get('payload')
    headers=payload.get('headers') if isinstance(payload,dict) else None
    if not isinstance(headers,list):
        return {}
    values={}
    for item in headers:
        if not isinstance(item,dict) or not isinstance(item.get('name'),str) or not isinstance(item.get('value'),str):
            return {}
        name=item['name'].lower()
        if name not in ('from','subject'):
            continue
        value=item['value']
        if name in values or len(value)>MAX_TEXT or '\r' in value or '\n' in value:
            return {}
        values[name]=value
    try:
        # Parse decoded headers consistently with RAW without allowing injection.
        data='\r\n'.join(name+': '+value for name,value in values.items()).encode('utf-8')+b'\r\n\r\n'
        msg=email.parser.BytesParser(policy=email.policy.default).parsebytes(data,headersonly=True)
        fields=header_fields(msg)
        return {key:fields[key] for key,name in [('sender','from'),('subject','subject')] if name in values}
    except (ValueError,UnicodeError,RecursionError):
        return {}


class _HTMLText(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.skip=0
        self.parts=[]
        self.size=0

    def handle_starttag(self,tag,attrs):
        if tag in ('script','style','template'):
            self.skip+=1
        elif tag in ('br','p','div','li','tr') and not self.skip:
            self.handle_data('\n')

    def handle_endtag(self,tag):
        if tag in ('script','style','template') and self.skip:
            self.skip-=1

    def handle_data(self,data):
        if not self.skip:
            self.size+=len(data)
            if self.size>MAX_TEXT:
                raise Incomplete('Exclusion evaluation incomplete')
            self.parts.append(data)


def raw_fields(raw,*,body):
    if len(raw)>MAX_RAW:
        raise Incomplete('Exclusion evaluation incomplete')
    try:
        message=email.parser.BytesParser(policy=email.policy.default).parsebytes(raw,headersonly=not body)
        fields=header_fields(message)
        if not body:
            return fields
        plain,html=[],[]
        count=0
        total=0
        stack=[(message,0)]
        while stack:
            part,depth=stack.pop()
            count+=1
            if count>MAX_PARTS or depth>MAX_DEPTH or part.defects:
                raise Incomplete('Exclusion evaluation incomplete')
            if part.get_content_disposition()=='attachment' or part.get_filename() or part.get_content_maintype()=='message':
                continue
            if part.is_multipart():
                stack.extend((child,depth+1) for child in reversed(list(part.iter_parts())))
                continue
            kind=part.get_content_type()
            if kind not in ('text/plain','text/html'):
                continue
            value=part.get_content(errors='strict')
            if not isinstance(value,str) or part.defects:
                raise Incomplete('Exclusion evaluation incomplete')
            total+=len(value)
            if total>MAX_TEXT:
                raise Incomplete('Exclusion evaluation incomplete')
            if kind=='text/plain':
                plain.append(value)
            else:
                parser=_HTMLText()
                parser.feed(value)
                parser.close()
                if parser.skip:
                    raise Incomplete('Exclusion evaluation incomplete')
                html.append(''.join(parser.parts))
        fields['body']='\n'.join(plain or html)
        if len(fields['body'])>MAX_TEXT:
            raise Incomplete('Exclusion evaluation incomplete')
        return fields
    except (ValueError,LookupError,UnicodeError,TypeError,RecursionError):
        raise Incomplete('Exclusion evaluation incomplete') from None


def matches_raw(rules,raw):
    return matching_rules(rules,raw_fields(raw,body=any(r['enabled'] and r['field']=='body' for r in rules)))


def rule_revision(rules):
    return hashlib.sha256(json.dumps(rules,sort_keys=True,ensure_ascii=False).encode()).hexdigest()


def record_exclusion(db,msg_id,rules):
    set_state(db,'rule_excluded:'+msg_id,rule_revision(rules))
    db.commit()
