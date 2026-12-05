import json
import sqlite3
from contextlib import closing
from datetime import datetime, timezone
from signins import correlate, RULES

def now(): return datetime.now(timezone.utc).isoformat(timespec='seconds')

def connect(path):
    db=sqlite3.connect(path,timeout=30)
    db.row_factory=sqlite3.Row
    return db

def init(path):
    with closing(connect(path)) as db, db:
        db.executescript("""
        PRAGMA journal_mode=WAL;
        CREATE TABLE IF NOT EXISTS events(space TEXT,eid TEXT,stamp TEXT,host TEXT,account TEXT,ip TEXT,outcome TEXT,source TEXT,ref TEXT,audit_id TEXT,logon TEXT,family TEXT,context TEXT,PRIMARY KEY(space,eid));
        CREATE INDEX IF NOT EXISTS timeline ON events(space,host,stamp);
        CREATE TABLE IF NOT EXISTS alerts(space TEXT,id TEXT,rule TEXT,stamp TEXT,host TEXT,account TEXT,ip TEXT,evidence TEXT,active INT DEFAULT 1,status TEXT DEFAULT 'Open',note TEXT DEFAULT '',version INT DEFAULT 0,PRIMARY KEY(space,id));
        CREATE TABLE IF NOT EXISTS history(space TEXT,id TEXT,at TEXT,status TEXT,note TEXT,version INT);
        CREATE TABLE IF NOT EXISTS settings(key TEXT PRIMARY KEY,value TEXT);
        """)

def ingest(db,space,rows,checkpoint=None):
    # Serialize against concurrent batches and triage writes. Re-evaluate affected hosts after late arrivals.
    with db:
        db.execute('BEGIN IMMEDIATE')
        hosts=set(); added=0
        for row in rows:
            if db.execute('INSERT OR IGNORE INTO events VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)',(space,*row)).rowcount:
                added+=1;hosts.add(row[2])
        if db.execute('SELECT count(*) FROM events WHERE space=?',(space,)).fetchone()[0]>50000:
            raise ValueError("Workspace limit of 50,000 events reached. Archive this data folder and start a new workspace.")
        for host in hosts:
            cursor=db.execute('SELECT * FROM events WHERE space=? AND host=? ORDER BY stamp, CASE WHEN family=\'Windows Security\' THEN CAST(substr(ref,11) AS INTEGER) ELSE CAST(substr(ref,6) AS INTEGER) END,eid',(space,host))
            alerts=correlate(cursor)
            db.execute('UPDATE alerts SET active=0 WHERE space=? AND host=?',(space,host))
            for alert in alerts:
                db.execute('INSERT INTO alerts(space,id,rule,stamp,host,account,ip,evidence) VALUES(?,?,?,?,?,?,?,?) ON CONFLICT(space,id) DO UPDATE SET active=1',(space,*alert))
        if checkpoint is not None:
            db.execute('INSERT OR REPLACE INTO settings VALUES (?,?)',('cursor',str(checkpoint)))
    return {'added':added,'duplicates':len(rows)-added}

def alerts(db,space):
    return [dict(r) for r in db.execute("""SELECT id,rule,stamp,host,account,ip,active,status,version FROM alerts WHERE space=?
        ORDER BY active DESC,(rule='rebound') DESC,stamp DESC,id""",(space,))]

def case(db,space,aid):
    row=db.execute('SELECT * FROM alerts WHERE space=? AND id=?',(space,aid)).fetchone()
    if not row: raise KeyError('Finding missing.')
    result=dict(row)
    result['evidence']=[dict(db.execute('SELECT * FROM events WHERE space=? AND eid=?',(space,e)).fetchone()) for e in json.loads(row['evidence'])]
    result['history']=[dict(r) for r in db.execute('SELECT at,status,note,version FROM history WHERE space=? AND id=? ORDER BY version',(space,aid))]
    result['title'],result['severity'],result['threshold'],result['next']=RULES[row['rule']]
    return result

def review(db,space,aid,status,note,version):
    if status not in ('Open','Investigating','Closed · benign','Closed · escalated') or not isinstance(note,str) or len(note)>4000 or type(version)!=int:
        raise ValueError("Invalid review.")
    with db:
        if not db.execute('UPDATE alerts SET status=?,note=?,version=version+1 WHERE space=? AND id=? AND version=?',(status,note,space,aid,version)).rowcount:
            raise RuntimeError("This finding changed. Reload the finding before saving.")
        db.execute('INSERT INTO history VALUES (?,?,?,?,?,?)',(space,aid,now(),status,note,version+1))

def activity_bins(db, space):
    # Timestamps are stored in normalized UTC. Drop subseconds before converting
    # to epoch seconds so rounding cannot move a record into the next bucket.
    latest = db.execute("SELECT strftime('%s', substr(max(stamp),1,19)) FROM events WHERE space=?",
                        (space,)).fetchone()[0]
    if latest is None:
        return []
    start = (int(latest)//600 - 11)*600
    bins = [dict(start=start+i*600, success=0, failure=0) for i in range(12)]
    rows = db.execute("""
        SELECT (CAST(strftime('%s',substr(stamp,1,19)) AS INTEGER)-?)/600 AS bucket,
               outcome, count(*) AS n
        FROM events WHERE space=? AND stamp >= strftime('%Y-%m-%dT%H:%M:%S',?,'unixepoch')
        GROUP BY bucket,outcome
    """, (start, space, start))
    for bucket,outcome,n in rows:
        bins[bucket][outcome] = n
    return bins
