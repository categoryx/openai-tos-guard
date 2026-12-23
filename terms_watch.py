#!/usr/bin/env python3
"""Fetch only fixed OpenAI policy URLs; never fetch target-repository links."""
import argparse
import hashlib
from html.parser import HTMLParser
import json
from pathlib import Path
import urllib.request

BASE = Path(__file__).resolve().parent
URLS = ['https://openai.com/policies/eu-terms-of-use/', 'https://openai.com/policies/services-agreement/', 'https://openai.com/policies/usage-policies/', 'https://openai.com/policies/sign-in-with-chatgpt-terms/', 'https://openai.com/policies/service-terms/', 'https://openai.com/policies/row-terms-of-use/']

class PolicyText(HTMLParser):
    def __init__(self):
        super().__init__(); self.depth = 0; self.hidden = 0; self.parts = []
    def handle_starttag(self, tag, attrs):
        if tag == 'main': self.depth += 1
        if tag in ('script', 'style'): self.hidden += 1
    def handle_endtag(self, tag):
        if tag == 'main': self.depth = max(0, self.depth - 1)
        if tag in ('script', 'style'): self.hidden = max(0, self.hidden - 1)
    def handle_data(self, data):
        if self.depth and not self.hidden: self.parts.append(data)

def normalize(html):
    parser = PolicyText(); parser.feed(html)
    text = ' '.join(' '.join(parser.parts).split())
    if len(text) < 500 or ('OpenAI' not in text):
        raise ValueError('Not a recognizable policy page')
    return text

class OnlyOpenAI(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        from urllib.parse import urlparse
        parsed = urlparse(newurl)
        if parsed.scheme != 'https' or parsed.hostname != 'openai.com':
            raise ValueError('Redirect outside https://openai.com refused')
        return super().redirect_request(req, fp, code, msg, headers, newurl)

def fetch(url):
    req = urllib.request.Request(url, headers={'User-Agent': 'OpenAI-ToS-Guard/0.2 terms watcher'})
    with urllib.request.build_opener(OnlyOpenAI()).open(req, timeout=25) as response:
        data = response.read(4 * 1024 * 1024 + 1)
        if len(data) > 4 * 1024 * 1024: raise ValueError('Policy page too large')
        return normalize(data.decode('utf-8'))

def digest(text):
    return hashlib.sha256(text.encode('utf-8')).hexdigest()

def citations(rules):
    """Every (rule id, region, url, quote) the rules rely on, including regional variants."""
    out = []
    for rule in rules:
        c = rule['citation']
        out.append((rule['id'], c.get('region', 'primary'), c['url'], c['quote']))
        for v in c.get('variants', []):
            out.append((rule['id'], v['region'], v['url'], v['quote']))
    return out

def compare(baseline, fetcher=fetch, rules=None):
    results = []; failed = changed = False; texts = {}
    for url in URLS:
        try:
            text = fetcher(url); texts[url] = text
            current = digest(text); old = baseline.get(url, {}).get('sha256')
            state = 'UNCHANGED' if current == old else ('CHANGED' if old else 'NO_BASELINE')
            changed |= state != 'UNCHANGED'
            results.append(dict(url=url, status=state, old_sha256=old, new_sha256=current))
        except Exception as exc:
            failed = True
            results.append(dict(url=url, status='FETCH_FAILED', error=type(exc).__name__))
    # A page can change harmlessly; a quoted clause disappearing is what matters most.
    for rule_id, region, url, quote in citations(rules or []):
        if url not in texts:
            continue  # fetch failed and is already reported; tests require every cited URL to be watched
        found = ' '.join(quote.split()) in texts[url]
        changed |= not found
        results.append(dict(rule=rule_id, region=region, url=url,
                            status='QUOTE_FOUND' if found else 'QUOTE_MISSING'))
    return results, 2 if failed else (1 if changed else 0)

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.parse_args()
    baseline = json.loads((BASE / 'terms-baseline.json').read_text())['pages']
    rules = json.loads((BASE / 'rules.json').read_text(encoding='utf-8'))['rules']
    results, code = compare(baseline, rules=rules)
    print(json.dumps(results, indent=2))
    return code

if __name__ == '__main__': raise SystemExit(main())
