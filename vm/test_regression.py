"""Run with python3 vm/test_regression.py in the Mininet environment."""
import sys, unittest
from pathlib import Path
from unittest.mock import patch, Mock
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'Codes'))
import traffic_generator as tg
import experiment as exp

class Regression(unittest.TestCase):
    def partial(self, **options):
        with patch.object(tg.socket,'socket') as new:
            new.return_value.__enter__.return_value.connect.side_effect=[None]+[OSError('closed')]*20
            return tg.tcp_traffic('127.0.0.1',5001,10,.31,**options)

    def test_normal_requires_all(self):
        with self.assertRaisesRegex(RuntimeError,'partial'):
            self.partial()

    def test_blocked_attempts_expected(self):
        result=self.partial(allow_partial=True)
        self.assertEqual(result['successes'],1)
        self.assertGreater(result['attempts'],1)

    def test_cap_is_a_maximum(self):
        with patch.object(tg,'host_command',return_value='2 packets transmitted, 2 received'):
            tg.run_icmp({'h1':None},'h1','h7',5,.5,.6)

    def test_remaining_time(self):
        p=Mock()
        p.wait.return_value=0
        with patch.object(exp.time,'monotonic',return_value=101):
            exp.finish_attack(dict(process=p,finish_by=120,log_path=__file__))
        self.assertGreaterEqual(p.wait.call_args.kwargs['timeout'],19)

    def test_peak_includes_late_sample(self):
        rows=[dict(session_id='4',sample_id=str(i),dpid=str(j),active_flows=str(i+j))
              for i in [1,2] for j in [1,2,3]]
        self.assertEqual(exp.peak_sample(rows),(12,2))
        for bad in [rows[:-1],rows+[rows[0]],rows+[dict(rows[0],session_id='5')]]:
            with self.assertRaises(RuntimeError):
                exp.peak_sample(bad)

if __name__=='__main__':
    unittest.main()
