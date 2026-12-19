import unittest

from engine.analyzer import analyze_logs, extract_iocs


class TestTraceLensAnalyzer(unittest.TestCase):
    def test_windows_attack_chain_detection(self):
        logs = (
            "2026-12-19T14:01:10Z host=WIN-01 proc=powershell.exe cmd=\"powershell.exe -nop -enc ABC\"\n"
            "2026-12-19T14:01:35Z host=WIN-01 proc=powershell.exe url=http://185.220.101.44:8443/beacon\n"
            "2026-12-19T14:02:04Z host=WIN-01 proc=procdump64.exe target=lsass.exe\n"
        )
        res = analyze_logs(logs)
        self.assertEqual(res["summary"]["events_analyzed"], 3)
        self.assertEqual(res["summary"]["overall_severity"], "Critical")
        self.assertIn("T1059.001", res["summary"]["mitre_techniques"])
        self.assertIn("T1003.001", res["summary"]["mitre_techniques"])
        self.assertIn("T1071.001", res["summary"]["mitre_techniques"])
        self.assertEqual(len(res["attack_story_graph"]), 3)

    def test_linux_ssh_bruteforce_threshold(self):
        logs = (
            "2026-12-19T02:11:02Z host=lin-01 proc=sshd Failed password for invalid user admin from 45.155.205.91\n"
            "2026-12-19T02:11:05Z host=lin-01 proc=sshd Failed password for invalid user root from 45.155.205.91\n"
            "2026-12-19T02:11:08Z host=lin-01 proc=sshd Authentication failure for ubuntu from 45.155.205.91\n"
        )
        res = analyze_logs(logs)
        self.assertIn("T1110.001", res["summary"]["mitre_techniques"])
        self.assertIn("45.155.205.91", res["iocs"]["ips"])

    def test_false_positive_classification(self):
        logs = "2026-12-19T03:00:01Z host=lin-db-01 proc=apt msg=\"apt-get update && scheduled_backup completed\""
        res = analyze_logs(logs)
        self.assertEqual(res["summary"]["actionable_alerts"], 0)
        self.assertEqual(res["summary"]["false_positives"], 1)

    def test_ioc_extraction_ignores_loopback(self):
        iocs = extract_iocs("src=127.0.0.1 dst=8.8.8.8 url=https://evil.example/a.sh")
        self.assertEqual(iocs["ips"], ["8.8.8.8"])
        self.assertEqual(iocs["urls"], ["https://evil.example/a.sh"])


if __name__ == "__main__":
    unittest.main()
