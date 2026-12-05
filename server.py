import argparse
from contextlib import closing
import json
import mimetypes
import os
from pathlib import Path
import sqlite3
import sys
import threading
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from windows_events import read_batch, CollectionError
from signins import read_records, RULES
from store import connect, init, ingest, alerts, case, review, now

ROOT=Path(__file__).resolve().parent
ASSETS={'/':'index.html','/ui.js':'ui.js','/style.css':'style.css',
        '/tracefold-mark-v1.png':'tracefold-mark-v1.png','/favicon.ico':'favicon.ico'}
MAX_FILE=4*1024*1024

class Monitor:
    def __init__(self,path,enabled):
        self.path=path;self.stop=threading.Event();self.wake=threading.Event()
        self.info={'enabled':enabled,'state':'Starting' if enabled else 'Off','lastPoll':None,'lastSuccess':None,'detail':'','message':('Opening the local Security log.' if enabled else 'Launch Start-Windows-Live.cmd to collect sign-ins from this PC.'),'coverage':''}

    def poll(self,db):
        checkpoint=db.execute("SELECT value FROM settings WHERE key='cursor'").fetchone()
        batch=read_batch(int(checkpoint[0]) if checkpoint else -1)
        # Parse individually to avoid the uploaded-file size limit across a batch.
        rows=[];skipped=0
        for xml in batch['events']:
            parsed,stats=read_records(xml.encode(),'Local Windows collector','xml');rows.extend(parsed);skipped+=stats['skipped']+stats['ignored']
        counts=ingest(db,'work',rows,batch['cursor'])
        notes=[]
        if batch['initial'] and batch['capped']: notes.append('Initial snapshot covered the latest 200 matching events.')
        if batch['gap'] or batch['reset']: notes.append('The Security channel rolled over or reset. Earlier records may be missing.')
        if skipped: notes.append(f'{skipped} records unsupported in this batch.')
        coverage=' '.join(notes) or self.info['coverage']
        polled=now()
        self.info=dict(enabled=True,state='Running',lastPoll=polled,lastSuccess=polled,detail='',message=f"{counts['added']} new events in the latest poll.",coverage=coverage)
        return batch['capped'] and not batch['initial']

    def run(self):
        while not self.stop.is_set():
            fast=False
            try:
                with closing(connect(self.path)) as db: fast=self.poll(db)
            except (OSError,ValueError,KeyError,TypeError,sqlite3.Error,CollectionError) as e:
                self.info={**self.info,'state':'Error','lastPoll':now(),'message':str(e),'detail':getattr(e,'detail','')}
            self.wake.wait(1 if fast else 30)
            self.wake.clear()

class Server(ThreadingHTTPServer):
    daemon_threads=True

class Handler(BaseHTTPRequestHandler):
    def log_message(self,*args): pass
    def output(self,status,data,ctype='application/json; charset=utf-8'):
        if not isinstance(data,bytes): data=json.dumps(data,ensure_ascii=False).encode()
        self.send_response(status); self.send_header('Content-Type',ctype);self.send_header('Content-Length',str(len(data)))
        self.send_header('Cache-Control','no-store');self.send_header('X-Content-Type-Options','nosniff')
        self.send_header('Content-Security-Policy',"default-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'")
        self.send_header('Referrer-Policy','no-referrer');self.end_headers();self.wfile.write(data)

    def handle_request(self,write):
        origin='http://'+self.server.authority
        if self.headers.get('Host')!=self.server.authority or self.headers.get('Origin',origin)!=origin or self.headers.get('Sec-Fetch-Site')=='cross-site':
            return self.output(403,{'error':'Local workspace only.'})
        url=urlsplit(self.path);q=parse_qs(url.query);arg=lambda name,default='':q.get(name,[default])[0]
        if not write and url.path in ASSETS:
            f=ROOT/'web'/ASSETS[url.path]
            return self.output(200,f.read_bytes(),mimetypes.guess_type(f.name)[0] or 'text/plain')
        if self.headers.get('X-Tracefold')!='workspace': return self.output(403,{'error':'Workspace request required.'})
        space=arg('space','work')
        if space not in ('work','demo'): raise ValueError('Unknown workspace.')
        with closing(connect(self.server.dbpath)) as db:
            if not write:
                if url.path=='/api/overview':
                    db.execute('BEGIN')
                    counts=dict(db.execute("SELECT count(*) AS events,coalesce(sum(outcome='failure'),0) AS failures FROM events WHERE space=?",(space,)).fetchone())
                    # Twelve ten-minute buckets ending with the latest event's bucket.
                    latest=db.execute('SELECT max(stamp) FROM events WHERE space=?',(space,)).fetchone()[0]
                    activity=[]
                    if latest:
                        from datetime import datetime,timezone
                        stop=int(datetime.fromisoformat(latest.replace('Z','+00:00')).timestamp())//600*600+600
                        start=stop-7200
                        activity=[dict(start=start+i*600,success=0,failure=0) for i in range(12)]
                        lower=datetime.fromtimestamp(start,timezone.utc).isoformat(timespec='microseconds').replace('+00:00','Z')
                        for bucket,outcome,n in db.execute("SELECT CAST(strftime('%s',substr(stamp,1,19)) AS INTEGER)/600,outcome,count(*) FROM events WHERE space=? AND stamp>=? GROUP BY 1,2",(space,lower)):
                            activity[bucket-start//600][outcome]=n
                    return self.output(200,dict(activity=activity,counts=counts,alerts=alerts(db,space),collector=self.server.monitor.info,rules=RULES))
                if url.path=='/api/events':
                    term=arg('q')[:256].lower();page=max(0,int(arg('page','0')))
                    condition="space=? AND (instr(lower(account),?) OR instr(lower(host),?) OR instr(coalesce(ip,''),?) OR instr(outcome,?) OR instr(lower(ref),?) OR instr(audit_id,?))"
                    params=(space,*([term]*6));db.execute('BEGIN')
                    count=db.execute('SELECT count(*) FROM events WHERE '+condition,params).fetchone()[0]
                    page=min(page,max(0,(count-1)//50))
                    rows=db.execute('SELECT * FROM events WHERE '+condition+' ORDER BY stamp DESC,eid LIMIT 50 OFFSET ?',(*params,page*50))
                    return self.output(200,dict(rows=list(map(dict,rows)),count=count,page=page))
                if url.path=='/api/case':
                    db.execute('BEGIN')
                    return self.output(200,case(db,space,arg('id')))
            else:
                size=int(self.headers.get('Content-Length','0'))
                if size<1 or size>MAX_FILE: raise ValueError('Expected 1 byte to 4 MiB.')
                body=self.rfile.read(size)
                if url.path=='/api/retry':
                    if space!='work' or not self.server.monitor.info['enabled']: raise ValueError('Start the Windows live launcher to enable collection.')
                    self.server.monitor.wake.set()
                    return self.output(202,{'queued':True})
                if url.path=='/api/import':
                    if space!='work': raise ValueError('Import logs into the operational workspace.')
                    kind=arg('kind');name=arg('name')[:180] or 'Imported file'
                    if kind not in ('jsonl','xml'): raise ValueError('Choose XML or JSONL.')
                    if any(ord(c)<32 for c in name): raise ValueError('Invalid filename.')
                    rows,stats=read_records(body,name,kind)
                    if not rows: raise ValueError(f"No supported records. {stats['ignored']} unrelated, {stats['skipped']} invalid. "+' '.join(stats['warnings'][:1]))
                    return self.output(200,dict(**stats,**ingest(db,space,rows)))
                if url.path=='/api/review':
                    obj=json.loads(body)
                    if not isinstance(obj,dict): raise ValueError('Invalid review.')
                    review(db,space,arg('id'),obj.get('status'),obj.get('note'),obj.get('version'))
                    return self.output(200,{'saved':True})
            self.output(404,{'error':'Unknown resource.'})

    def dispatch(self,write):
        try: self.handle_request(write)
        except (ValueError,OverflowError) as e: self.output(400,{'error':str(e)})
        except KeyError: self.output(404,{'error':'Finding missing.'})
        except RuntimeError as e: self.output(409,{'error':str(e)})
        except sqlite3.Error: self.output(503,{'error':'Local database unavailable. Check disk space and retry.'})
        except (BrokenPipeError,ConnectionResetError): pass
    def do_GET(self): self.dispatch(False)
    def do_POST(self): self.dispatch(True)

def main():
    parser=argparse.ArgumentParser(description='Tracefold single-analyst SOC workbench')
    parser.add_argument('--windows-live',action='store_true');parser.add_argument('--open',action='store_true')
    parser.add_argument('--port',type=int,default=8765)
    default=Path(os.environ.get('LOCALAPPDATA') or Path.home()/'.local'/'share')/'TracefoldSOC'
    parser.add_argument('--data-dir',type=Path,default=default)
    args=parser.parse_args()
    if args.windows_live and sys.platform!='win32': parser.error('The live collector requires Windows. Use XML import on this machine.')
    os.umask(0o077);args.data_dir.mkdir(parents=True,exist_ok=True,mode=0o700);path=args.data_dir/'workspace.sqlite3'
    init(path)
    with closing(connect(path)) as db:
        rows,_=read_records((ROOT/'examples'/'demo.jsonl').read_bytes(),'Synthetic demo','jsonl');ingest(db,'demo',rows)
    srv=Server(('127.0.0.1',args.port),Handler);srv.authority=f'127.0.0.1:{srv.server_port}'
    srv.dbpath=path;srv.monitor=Monitor(path,args.windows_live)
    if args.windows_live: threading.Thread(target=srv.monitor.run,daemon=True).start()
    url='http://'+srv.authority+'/'
    print('Tracefold SOC:',url,'\nDatabase:',path,'\nPress Ctrl+C to stop.',flush=True)
    if args.open: webbrowser.open(url)
    try: srv.serve_forever()
    except KeyboardInterrupt: pass
    finally: srv.monitor.stop.set();srv.monitor.wake.set();srv.server_close()

if __name__=='__main__': main()
