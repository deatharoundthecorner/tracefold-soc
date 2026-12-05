import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from types import SimpleNamespace
from datetime import datetime,timedelta,timezone
from urllib.request import Request,urlopen
from urllib.error import HTTPError
from threading import Thread
import server
from signins import read_records
from store import init,connect,ingest,case,alerts,review
ROOT=Path(__file__).resolve().parents[1]

def win(n,user='alex',eid='4625',host='desk',ip='192.0.2.88',kind='3',sec=None):
    t=datetime(2026,1,1,tzinfo=timezone.utc)+timedelta(seconds=n if sec is None else sec)
    return f"""<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><Provider Name="Microsoft-Windows-Security-Auditing"/><EventID>{eid}</EventID><TimeCreated SystemTime="{t.isoformat()}"/><EventRecordID>{n}</EventRecordID><Channel>Security</Channel><Computer>{host}</Computer></System><EventData><Data Name="TargetUserName">{user}</Data><Data Name="TargetDomainName">LAB</Data><Data Name="IpAddress">{ip}</Data><Data Name="LogonType">{kind}</Data><Data Name="Status">0xC000006D</Data></EventData></Event>"""
def pack(rows): return ('<Events>'+''.join(rows)+'</Events>').encode()

class Desk(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.path=Path(self.tmp.name)/'data.sqlite3'
        init(self.path);self.db=connect(self.path)
    def tearDown(self): self.db.close();self.tmp.cleanup()
    def load(self,rows,source='export.xml'):
        records,_=read_records(pack(rows),source,'xml');return ingest(self.db,'work',records)
    def test_demo_partition(self):
        records,_=read_records((ROOT/'examples/demo.jsonl').read_bytes(),'demo','jsonl')
        ingest(self.db,'demo',records)
        self.assertEqual(len(records),99);self.assertEqual(len(alerts(self.db,'demo')),4);self.assertEqual(alerts(self.db,'work'),[])
    def test_xml_utf16_mixed_fields(self):
        xml=pack([win(6),win(3,eid='4776')]).decode().encode('utf-16')
        rows,stats=read_records(xml,'capture.xml','xml');self.assertEqual(stats['ignored'],1)
        self.assertEqual(rows[0][3:6],('LAB\\alex','192.0.2.88','failure'))
        self.assertIn('0xC000006D',rows[0][-1])
    def test_windows_duplicate_across_sources(self):
        r=[win(25)]
        self.assertEqual(self.load(r)['added'],1);self.assertEqual(self.load(r,'collector')['duplicates'],1)
    def test_rule_boundaries_and_source_evidence(self):
        data=[win(i,sec=i) for i in range(4)]+[win(4,sec=300),win(5,eid='4624',sec=600)]
        self.load(data[::-1])
        a=alerts(self.db,'work');self.assertEqual([v['rule'] for v in a],['rebound','burst'])
        c=case(self.db,'work',a[0]['id'])
        self.assertEqual([e['ref'] for e in c['evidence']],[f'Security #{i}' for i in range(6)])
    def test_cross_host_and_time_separation(self):
        self.load([win(i) for i in range(4)]+[win(5,host='other'),win(6,sec=301)])
        self.assertEqual(alerts(self.db,'work'),[])
    def test_spread_normalizes_ipv4_mapped_ipv6(self):
        self.load([win(i,user='u'+str(i),ip='::ffff:192.0.2.5' if i%2 else '192.0.2.5') for i in range(4)])
        self.assertEqual([a['rule'] for a in alerts(self.db,'work')],['spread'])
    def test_local_burst_and_noninteractive_noise(self):
        self.load([win(i,ip='-',kind='7') for i in range(5)]+[win(15+i,host='service',ip='-',kind='5') for i in range(7)])
        self.assertEqual([a['rule'] for a in alerts(self.db,'work')],['localburst'])
    def test_late_record_preserves_old_case_and_review(self):
        self.load([win(i) for i in range(1,6)])
        aid=alerts(self.db,'work')[0]['id']
        review(self.db,'work',aid,'Investigating','Ask user',0)
        with self.assertRaises(RuntimeError):review(self.db,'work',aid,'Open','stale tab',0)
        self.load([win(0)])
        self.db.close();self.db=connect(self.path)
        old=case(self.db,'work',aid)
        self.assertFalse(old['active']);self.assertEqual(old['history'][0]['note'],'Ask user')
        self.assertEqual(sum(v['active'] for v in alerts(self.db,'work')),1)
    def test_malformed_and_dtd(self):
        with self.assertRaises(ValueError):read_records(b'<!DOCTYPE x><Events/>','bad','xml')
        with self.assertRaises(ValueError):read_records(b'<Events>','bad','xml')
        record,stats=read_records(b'bad\n{"timestamp":"2026-01-01T01:00:00+01:00","user":"z","ip":null,"outcome":"success"}','x','jsonl')
        self.assertEqual(len(record),1);self.assertEqual(stats['skipped'],1)
        self.assertTrue(record[0][1].startswith('2026-01-01T00:00:00'))
    def test_cursor_transaction_and_replay(self):
        events=[win(i) for i in range(5)]
        packet={'cursor':44,'events':events,'capped':False,'initial':True,'gap':False,'reset':False}
        m=server.Monitor(self.path,True)
        with patch('server.read_batch',return_value=packet) as runner:
            self.assertFalse(m.poll(self.db));m.poll(self.db)
            self.assertEqual(runner.call_args.args[0],44)
        self.assertEqual(self.db.execute("select count(*) from events").fetchone()[0],5)
        self.assertEqual(self.db.execute("select value from settings where key='cursor'").fetchone()[0],'44')
    def test_activity_before_epoch_and_calendar_limits(self):
        for day,time in [('1969-12-31','23:59:59.999999'),('0001-01-01','00:00:00'),('9999-12-31','23:59:59.999999')]:
            data=json.dumps({'timestamp':day+'T'+time+'Z','host':'old','user':'u','outcome':'success'}).encode()
            records,_=read_records(data,'archive','jsonl')
            ingest(self.db,'work',records)
            if day.startswith('0001'):
                self.db.execute("DELETE FROM events WHERE stamp LIKE '1969%'")
                self.db.commit()
            bins=server.activity_bins(self.db,'work')
            self.assertEqual(len(bins),12)
            self.assertEqual([b['success'] for b in bins],[0]*11+[1])

    def test_http_origin_host_and_import(self):
        srv=server.Server(('127.0.0.1',0),server.Handler);srv.authority='127.0.0.1:'+str(srv.server_port);srv.dbpath=self.path;srv.monitor=server.Monitor(self.path,False)
        Thread(target=srv.serve_forever,daemon=True).start()
        try:
            url='http://'+srv.authority+'/api/import?kind=xml&name=feed.xml'
            for hdr in [{},{'X-Tracefold':'workspace','Origin':'https://example.org'},{'Host':'untrusted.example','X-Tracefold':'workspace'}]:
                with self.assertRaises(HTTPError) as err:urlopen(Request(url,data=pack([win(1)]),headers=hdr))
                self.assertEqual(err.exception.code,403)
            with urlopen(Request(url,data=pack([win(1)]),headers={'X-Tracefold':'workspace'})) as r:self.assertEqual(json.load(r)['added'],1)
        finally:srv.shutdown();srv.server_close()
if __name__=='__main__':unittest.main()
