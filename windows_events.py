"""Read the local Security channel with Windows' built-in event query utility."""
import os
from pathlib import Path
import subprocess
import xml.etree.ElementTree as ET

class CollectionError(Exception):
    def __init__(self, message, detail=''):
        super().__init__(message)
        self.detail = detail

def decode_output(raw):
    if raw.startswith((b'\xff\xfe', b'\xfe\xff')):
        return raw.decode('utf-16', 'replace')
    if b'\0' in raw[:80]:
        return raw.decode('utf-16-le', 'replace')
    return raw.decode('utf-8-sig', 'replace')

def query(xpath, newest, limit):
    exe = Path(os.environ['SystemRoot']) / 'System32' / 'wevtutil.exe'
    command = [str(exe), 'qe', 'Security', '/q:'+xpath, '/rd:'+str(newest).lower(),
               '/c:'+str(limit), '/f:xml', '/e:Events', '/uni:true']
    try:
        result = subprocess.run(command, capture_output=True, timeout=25,
                                creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
    except FileNotFoundError as e:
        raise CollectionError('Windows event query utility is missing. Import a Security XML export to continue.', str(e)) from e
    except subprocess.TimeoutExpired as e:
        raise CollectionError('Windows did not respond within 25 seconds. Check whether Event Viewer can open the Security log, then retry.') from e
    if result.returncode:
        detail = decode_output(result.stderr).strip() or decode_output(result.stdout).strip()
        denied = result.returncode in (5, 1314) or 'access is denied' in detail.lower()
        message = ('This Windows account cannot read the Security log. Use an account with read access or import an authorized XML export.'
                   if denied else 'Windows could not query the Security channel. Open Event Viewer → Windows Logs → Security and check the diagnostic below.')
        raise CollectionError(message, f'Windows exit code {result.returncode}\n{detail}')
    data = decode_output(result.stdout).strip()
    if not data: return []
    try:
        root = ET.fromstring(data)
        if root.tag != 'Events':
            raise ValueError('Expected an Events envelope.')
        events = list(root)
        if any(e.tag.split('}')[-1] != 'Event' for e in events): raise ValueError('Unexpected XML element.')
        return events
    except (ET.ParseError, ValueError) as e:
        raise CollectionError('The event query returned unreadable XML. This poll will be retried.', str(e)) from e

def record_id(event):
    try:
        return int(event.findtext('{*}System/{*}EventRecordID'))
    except (ValueError, TypeError) as e:
        raise CollectionError('A Windows event had no valid record number. The checkpoint was preserved.') from e

def read_batch(after):
    latest = query('*', True, 1)
    upper = record_id(latest[0]) if latest else -1
    reset = after >= 0 and upper < after
    initial = after < 0 or reset
    gap = False
    records = []
    if latest and upper != after:
        if not initial:
            oldest = query('*', False, 1)
            gap = bool(oldest and record_id(oldest[0]) > after + 1)
        limits = f'EventRecordID <= {upper}'
        if not initial: limits += f' and EventRecordID > {after}'
        records = query(f'*[System[(EventID=4624 or EventID=4625) and {limits}]]', initial, 201)
    capped = len(records) > 200
    selected = records[:200]
    if initial: selected.reverse()
    cursor = record_id(selected[-1]) if capped and not initial else upper
    return dict(events=[ET.tostring(e,encoding='unicode') for e in selected],cursor=cursor,
                capped=capped,initial=initial,gap=gap,reset=reset)
