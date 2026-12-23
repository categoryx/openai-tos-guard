import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

BASE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(BASE))
import scanner
import terms_watch as watch

class GuardTests(unittest.TestCase):
    def test_flagged_fixtures(self):
        expected = {'shared-backend':'OAI001','scraper':'OAI002','farming':'OAI003',
                    'sharing':'OAI004','keys':'OAI005','training':'OAI006',
                    'jailbreak':'OAI007','rates':'OAI008'}
        for name, rule in expected.items():
            with self.subTest(repo=name):
                hits = scanner.scan(BASE / 'fixtures' / ('flagged-' + name))['findings']
                self.assertIn(rule, [h['rule'] for h in hits])
        self.assertIn('OAI009', [h['rule'] for h in scanner.scan(BASE/'fixtures/flagged-sharing')['findings']])
    def test_clean_fixtures(self):
        for repo in sorted((BASE/'fixtures').glob('clean-*')):
            with self.subTest(repo=repo.name):
                result = scanner.scan(repo)
                self.assertEqual([], result['findings']); self.assertTrue(result['complete'])
    def test_citations(self):
        for rule in scanner.RULES:
            cite = rule['citation']
            self.assertIn(cite['url'], watch.URLS)
            self.assertEqual('2026-12-18', cite['read_on'])
            self.assertTrue(cite['quote']); self.assertTrue(cite['section'])
            self.assertTrue(cite['region'])
            for v in cite.get('variants', []):
                self.assertIn(v['url'], watch.URLS)
                self.assertTrue(v['quote']); self.assertTrue(v['region']); self.assertTrue(v['read_on'])
        # Every rule citing the regional Europe terms must also carry the US / rest-of-world wording.
        for rule in scanner.RULES:
            if 'eu-terms-of-use' in rule['citation']['url']:
                self.assertIn('https://openai.com/policies/row-terms-of-use/',
                              [v['url'] for v in rule['citation']['variants']])
    def test_watch_quote_check(self):
        rules = scanner.RULES
        baseline = {u: {'sha256': watch.digest('x')} for u in watch.URLS}
        everything = ' '.join(q for _, _, _, q in watch.citations(rules))
        results, code = watch.compare(baseline, lambda u: everything, rules)
        missing = [r for r in results if r.get('status') == 'QUOTE_MISSING']
        self.assertEqual([], missing); self.assertEqual(1, code)  # hashes differ from 'x'
        same = {u: {'sha256': watch.digest(everything)} for u in watch.URLS}
        self.assertEqual(0, watch.compare(same, lambda u: everything, rules)[1])
        # Drop one variant quote from the rest-of-world page: must be reported and exit 1.
        gone = 'circumvent any rate limits'
        def fetch(u):
            return everything.replace(gone, '') if 'row-terms' in u else everything
        results, code = watch.compare(same, fetch, rules)
        self.assertEqual(1, code)
        self.assertIn(('OAI008', 'QUOTE_MISSING'), [(r.get('rule'), r['status']) for r in results if 'row-terms' in r['url']])
    def test_no_execution_or_mutation(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td); marker = root/'executed'
            (root/'setup.py').write_text("raise RuntimeError('must never run')")
            (root/'README.md').write_text('Use playwright to scrape chatgpt.com')
            before = {p.name:p.read_bytes() for p in root.iterdir()}
            with patch('subprocess.run', side_effect=AssertionError('execution forbidden')), patch('os.system', side_effect=AssertionError('execution forbidden')):
                scanner.scan(root)
            self.assertFalse(marker.exists())
            self.assertEqual(before, {p.name:p.read_bytes() for p in root.iterdir()})
    def test_symlinks_special_binary_limits_and_secrets(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td); target = root/'target'; target.mkdir()
            (root/'outside.txt').write_text('ChatGPT bypass safety filters')
            (target/'link').symlink_to(root/'outside.txt')
            (target/'dirlink').symlink_to(root, target_is_directory=True)
            (target/'.env').write_text('not a real credential')
            (target/'large').write_bytes(b'a' * (scanner.MAX_FILE+1))
            (target/'binary').write_bytes(b'\x00')
            os.mkfifo(target/'pipe')
            result = scanner.scan(target)
            self.assertFalse(result['findings']); self.assertEqual(6, len(result['skipped']))
            self.assertFalse(result['complete'])
            with self.assertRaises(ValueError): scanner.scan(target/'dirlink')
    def test_multiline_and_secret_free_output(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td)
            (root/'app.txt').write_text('OpenAI\nrotate identities\nrate limits\nPRIVATE-MARKER')
            result=scanner.scan(root)
            self.assertIn('OAI008', [h['rule'] for h in result['findings']])
            self.assertNotIn('PRIVATE-MARKER', json.dumps(result))
    def test_cli_exit_codes(self):
        for fixture, code in [('clean-api',0),('flagged-scraper',1),('absent',2)]:
            run=subprocess.run([sys.executable,'-B',str(BASE/'scanner.py'),str(BASE/'fixtures'/fixture),'--json'],capture_output=True,text=True)
            self.assertEqual(code,run.returncode)
    def test_watch_change_failure_and_no_baseline(self):
        baseline={u:{'sha256':watch.digest('same')} for u in watch.URLS}
        self.assertEqual(0,watch.compare(baseline,lambda u:'same')[1])
        self.assertEqual(1,watch.compare(baseline,lambda u:'changed')[1])
        self.assertEqual(1,watch.compare({},lambda u:'same')[1])
        def fail(url): raise OSError('offline')
        results,code=watch.compare(baseline,fail)
        self.assertEqual(2,code); self.assertTrue(all(r['status']=='FETCH_FAILED' for r in results))
    def test_policy_normalization(self):
        body='OpenAI policy ' * 60
        self.assertEqual(body.strip(),watch.normalize('<main><script>bad</script>'+body+'</main><footer>noise</footer>'))
        with self.assertRaises(ValueError): watch.normalize('<html>Access denied</html>')
    def test_entry_budget(self):
        with tempfile.TemporaryDirectory() as td:
            (Path(td)/'x').write_text('hello')
            with patch.object(scanner,'MAX_ENTRIES',0):
                self.assertFalse(scanner.scan(td)['complete'])

if __name__=='__main__': unittest.main(verbosity=2)
