import os
import subprocess
import unittest
import xml.etree.ElementTree as ET
from types import SimpleNamespace
from unittest.mock import patch
import windows_events as w
from test_soc import win

def event(n):
    return ET.fromstring(win(n,sec=n))

class NativeCollector(unittest.TestCase):
    @patch.dict(os.environ,{'SystemRoot':'C:/Windows'})
    @patch('windows_events.subprocess.run')
    def test_native_command_and_encodings(self,run):
        source='<Events>'+win(4,user='Ирина')+'</Events>'
        for codec in ('utf-16','utf-16-le','utf-8'):
            run.return_value=SimpleNamespace(returncode=0,stdout=source.encode(codec),stderr=b'')
            self.assertEqual(w.record_id(w.query('*',True,1)[0]),4)
        argv=run.call_args.args[0]
        self.assertTrue(argv[0].endswith('wevtutil.exe'))
        self.assertEqual(argv[1:3],['qe','Security'])
        self.assertIn('/rd:true',argv)
    @patch.dict(os.environ,{'SystemRoot':'C:/Windows'})
    @patch('windows_events.subprocess.run')
    def test_diagnostics_and_timeout(self,run):
        run.return_value=SimpleNamespace(returncode=5,stderr='Query failed\r\nAccess is denied.'.encode('utf-16'))
        with self.assertRaises(w.CollectionError) as err:w.query('*',True,1)
        self.assertIn('cannot read',str(err.exception))
        self.assertIn('Access is denied.',err.exception.detail)
        run.side_effect=subprocess.TimeoutExpired('wevtutil',25)
        with self.assertRaisesRegex(w.CollectionError,'25 seconds'):w.query('*',True,1)
    @patch('windows_events.query')
    def test_limited_snapshot_and_backlog(self,query):
        query.side_effect=[[event(240)],[event(n) for n in range(240,39,-1)]]
        snap=w.read_batch(-1)
        self.assertTrue(snap['initial'] and snap['capped']);self.assertEqual(snap['cursor'],240)
        self.assertEqual(w.record_id(ET.fromstring(snap['events'][0])),41)
        query.side_effect=[[event(500)],[event(200)],[event(n) for n in range(241,442)]]
        nxt=w.read_batch(240);self.assertEqual(nxt['cursor'],440)
        self.assertIn('EventRecordID > 240',query.call_args.args[0])
    @patch('windows_events.query')
    def test_empty_reset_gap_and_no_new_records(self,query):
        query.side_effect=[[]]
        self.assertTrue(w.read_batch(80)['reset'])
        query.side_effect=[[event(120)]]
        self.assertEqual(w.read_batch(120)['events'],[])
        query.side_effect=[[event(120)],[event(90)],[]]
        self.assertTrue(w.read_batch(10)['gap'])
