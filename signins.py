"""Read local evidence and correlate sign-ins. Uses only the Python standard library."""
import hashlib
import ipaddress
import json
import re
import xml.etree.ElementTree as ET
from datetime import datetime, timezone

RULES = {
    "rebound": ("Success after repeated failures", "High", "Five failures since the previous success for the same host, account and IP, then a success within ten minutes.", "Verify the successful session with the account owner and review MFA activity."),
    "localburst": ("Repeated local sign-in failures", "Medium", "Five interactive or unlock failures for one account on one Windows host within five minutes, with a local or missing source address.", "Check whether the account owner was signing in or unlocking this device at the time."),
    "spread": ("Failures across accounts", "Medium", "Four distinct accounts recorded failures from one IP on one host within ten minutes.", "Check whether the IP is a shared gateway or a client with stale credentials."),
    "burst": ("Repeated sign-in failures", "Medium", "Five failures for one account and IP on the same host within five minutes.", "Check nearby sign-ins and whether the user recently changed their password.")
}

def digest(*parts):
    return hashlib.sha256(json.dumps(parts, ensure_ascii=False).encode()).hexdigest()

def utc(value):
    if not isinstance(value,str) or not re.fullmatch(r'\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,7})?(?:Z|[+-]\d\d:\d\d)',value):
        raise ValueError("Expected an ISO timestamp with UTC or an offset.")
    return datetime.fromisoformat(value.replace("Z","+00:00")).astimezone(timezone.utc).isoformat(timespec="microseconds").replace("+00:00","Z")

def field(value, limit=256):
    if not isinstance(value,str) or not value.strip() or len(value)>limit or any(ord(c)<32 for c in value):
        raise ValueError("Invalid or missing text field.")
    return value.strip()

def ip(value):
    if value in (None, "", "-"): return None
    addr=ipaddress.ip_address(field(value,80))
    if isinstance(addr,ipaddress.IPv6Address) and addr.ipv4_mapped: addr=addr.ipv4_mapped
    return str(addr)

def read_records(data,name,kind):
    if len(data)>4*1024*1024: raise ValueError("File exceeds 4 MiB.")
    if kind=="xml":
        # Refuse DTDs before XML expansion, including UTF-16 Event Viewer exports.
        if data.startswith((b'\xff\xfe',b'\xfe\xff')): text=data.decode('utf-16')
        else: text=data.decode('utf-8-sig')
        if re.search(r'<!\s*(DOCTYPE|ENTITY)',text,re.I) or '\x00' in text: raise ValueError("Unsupported XML declaration or encoding.")
        try: root=ET.fromstring(text)
        except ET.ParseError as e: raise ValueError("Invalid XML: "+str(e)) from e
        for node in root.iter(): node.tag=node.tag.split('}')[-1]
        if root.tag not in ('Event','Events'): raise ValueError("Expected Event Viewer Events or Event XML.")
        rows=[root] if root.tag=='Event' else root.findall('Event')
    else: rows=data.decode('utf-8-sig').splitlines()
    if len(rows)>10000: raise ValueError("Import limit is 10,000 lines or XML events.")
    events=[]; skipped=0; ignored=0; warnings=[]
    file_id=hashlib.sha256(data).hexdigest()
    for n,row in enumerate(rows,1):
        if kind!='xml' and not row.strip(): continue
        try:
            if kind=='xml':
                sys=row.find('System')
                if sys is None: raise ValueError("Missing System element.")
                code=sys.findtext('EventID')
                provider=sys.find('Provider')
                if code not in ('4624','4625') or sys.findtext('Channel')!='Security' or provider is None or provider.get('Name')!='Microsoft-Windows-Security-Auditing':
                    ignored+=1; continue
                fields={v.get('Name'):v.text for v in row.findall('EventData/Data')}
                host=field(sys.findtext('Computer')).lower(); record=field(sys.findtext('EventRecordID'),20)
                if not re.fullmatch(r'[0-9]{1,20}',record): raise ValueError("Invalid EventRecordID.")
                clock=sys.find('TimeCreated')
                if clock is None: raise ValueError("Missing TimeCreated.")
                raw_time=clock.get('SystemTime'); stamp=utc(raw_time)
                user=field(fields.get('TargetUserName'))
                domain=fields.get('TargetDomainName')
                if domain and domain!='-': user=field(domain)+'\\'+user
                source_ip=ip(fields.get('IpAddress')); outcome='success' if code=='4624' else 'failure'
                key=digest('win',host,record,stamp); ref='Security #'+record
                logon=fields.get('LogonType') or ''; audit_id=code; family='Windows Security'
                context={k:fields[k] for k in ('Status','SubStatus','WorkstationName','AuthenticationPackageName','LogonProcessName') if fields.get(k) not in (None,'','-')}
            else:
                obj=json.loads(row)
                if not isinstance(obj,dict): raise ValueError("Expected a JSON object.")
                host=field(obj.get('host','unidentified-'+file_id[:12])).lower()
                user=field(obj.get('user')); stamp=utc(obj.get('timestamp')); source_ip=ip(obj.get('ip'))
                outcome=obj.get('outcome')
                if outcome not in ('success','failure'): raise ValueError("Invalid outcome.")
                key=digest('file',file_id,n); ref='Line '+str(n); logon=''; audit_id=''; family='JSONL'; context={}
            events.append((key,stamp,host,user,source_ip,outcome,name,ref,audit_id,logon,family,json.dumps(context)))
        except (ValueError,TypeError,OverflowError,RecursionError) as e:
            skipped+=1
            if len(warnings)<5: warnings.append(f"Record {n}: {e}")
    return events,dict(skipped=skipped,ignored=ignored,warnings=warnings)

def correlate(rows):
    pairs={}; sources={}; local={}; found=[]
    def emit(rule,event,evidence):
        ids=[e['eid'] for e in evidence]
        found.append((digest(rule,*ids),rule,event['stamp'],event['host'],event['account'],event['ip'],json.dumps(ids)))
    for e in rows:
        addr=ipaddress.ip_address(e['ip']) if e['ip'] else None
        t=datetime.fromisoformat(e['stamp'].replace('Z','+00:00')).timestamp()
        if addr is None or addr.is_loopback or addr.is_unspecified:
            if e['family']=='Windows Security' and e['outcome']=='failure' and e['logon'] in ('2','7','11','13') and e['account'].split('\\')[-1]!='-':
                group=(e['host'],e['account'].casefold())
                recent=[x for x in local.get(group,[]) if t-x[0]<=300]
                if len(recent)==4: emit('localburst',e,[x[1] for x in recent]+[e])
                local[group]=(recent+[(t,e)])[-5:]
            continue
        key=(e['host'],e['account'].casefold() if e['family']=='Windows Security' else e['account'],e['ip'],e['family'])
        p=pairs.setdefault(key,{'success':[],'burst':[]})
        recent=[x for x in p['success'] if t-x[0]<=600]
        if e['outcome']=='success':
            if len(recent)==5: emit('rebound',e,[x[1] for x in recent]+[e])
            p['success']=[]; continue
        p['success']=(recent+[(t,e)])[-5:]
        burst=[x for x in p['burst'] if t-x[0]<=300]
        if len(burst)==4: emit('burst',e,[x[1] for x in burst]+[e])
        p['burst']=(burst+[(t,e)])[-5:]
        scope=(e['host'],e['ip'],e['family'])
        active=[x for x in sources.get(scope,[]) if t-x[0]<=600]
        new=([x for x in active if x[1]!=key[1]]+[(t,key[1],e)])[-4:]
        if len(active)<4 and len(new)==4: emit('spread',e,[x[2] for x in new])
        sources[scope]=new
    return found
