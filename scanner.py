#!/usr/bin/env python3
"""Read text as data. Never imports, installs or executes the target."""
import argparse
import json
import os
from pathlib import Path
import re
import stat

BASE = Path(__file__).resolve().parent
RULES = json.loads((BASE / 'rules.json').read_text(encoding='utf-8'))['rules']
EXCLUDE = {'.git', 'node_modules', '.venv', 'venv', '__pycache__', 'vendor', 'dist', 'build'}
SECRET = {'.env', 'auth.json', 'credentials.json', 'id_rsa', 'id_ed25519'}
MAX_FILE = 1024 * 1024
MAX_TOTAL = 32 * 1024 * 1024
MAX_ENTRIES = 20000

def scan(root):
    root = Path(root)
    if root.is_symlink() or not root.is_dir():
        raise ValueError('Target must be an existing directory, not a symbolic link')
    root = root.resolve()
    findings, skipped = [], []
    count = total = entries = 0
    def walk_error(error):
        raise error
    # Directory descriptors and O_NOFOLLOW prevent following replacement symlinks.
    for directory, dirs, files, dfd in os.fwalk(root, follow_symlinks=False, onerror=walk_error):
        rel_dir = Path(directory).relative_to(root)
        kept = []
        for name in sorted(dirs):
            entries += 1
            if entries > MAX_ENTRIES:
                skipped.append({'path': '.', 'reason': 'entry limit reached; scan stopped'})
                return dict(findings=findings, skipped=skipped, files_read=count, bytes_read=total, complete=False)
            rel = str(rel_dir / name)
            if name in EXCLUDE or stat.S_ISLNK(os.stat(name, dir_fd=dfd, follow_symlinks=False).st_mode):
                skipped.append({'path': rel, 'reason': 'excluded directory or symlink'})
            else:
                kept.append(name)
        dirs[:] = kept
        for name in sorted(files):
            entries += 1
            rel = str(rel_dir / name)
            if entries > MAX_ENTRIES:
                skipped.append({'path': '.', 'reason': 'entry limit reached; scan stopped'})
                return dict(findings=findings, skipped=skipped, files_read=count, bytes_read=total, complete=False)
            if name in SECRET or name.startswith('.env.') or name.endswith(('.pem', '.key', '.p12')):
                skipped.append({'path': rel, 'reason': 'possible credential file'})
                continue
            try:
                fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=dfd)
                with os.fdopen(fd, 'rb') as f:
                    info = os.fstat(f.fileno())
                    if not stat.S_ISREG(info.st_mode):
                        skipped.append({'path': rel, 'reason': 'not a regular file'})
                        continue
                    if info.st_size > MAX_FILE or total + info.st_size > MAX_TOTAL:
                        skipped.append({'path': rel, 'reason': 'size budget'})
                        continue
                    data = f.read(MAX_FILE + 1)
                total += len(data)
                if len(data) > MAX_FILE or total > MAX_TOTAL:
                    skipped.append({'path': rel, 'reason': 'size budget'})
                    continue
                if b'\x00' in data:
                    skipped.append({'path': rel, 'reason': 'binary file'})
                    continue
                text = data.decode('utf-8-sig')
            except (OSError, UnicodeError):
                skipped.append({'path': rel, 'reason': 'unreadable, symlink, or non-UTF-8'})
                continue
            count += 1
            lines = text.splitlines()
            # A five-line window allows split configuration without whole-file co-occurrence.
            seen = set()
            for start in range(len(lines)):
                window = '\n'.join(lines[start:start + 5])
                for rule in RULES:
                    if rule['id'] in seen:
                        continue
                    hits = [re.search(pattern, window, re.I) for pattern in rule['patterns']]
                    if all(hits):
                        seen.add(rule['id'])
                        line = start + 1 + window[:hits[-1].start()].count('\n')
                        findings.append(dict(rule=rule['id'], title=rule['title'], path=rel,
                                             line=line, window_start=start + 1,
                                             confidence='heuristic; human review required',
                                             scope=rule['scope'], citation=rule['citation']))
    return dict(findings=findings, skipped=skipped, files_read=count, bytes_read=total, complete=not skipped)

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('repository')
    parser.add_argument('--json', action='store_true')
    args = parser.parse_args()
    try:
        report = scan(args.repository)
    except (OSError, ValueError):
        print('Scan failed: target unavailable or unsupported')
        return 2
    report['notice'] = 'Warning signs only. No finding is not a guarantee. Source contents are never printed.'
    if args.json:
        print(json.dumps(report, ensure_ascii=True, indent=2))
    else:
        print(report['notice'])
        print(f"Files read: {report['files_read']}; findings: {len(report['findings'])}; skipped: {len(report['skipped'])}")
        for hit in report['findings']:
            print(json.dumps(hit, ensure_ascii=True))
        for item in report['skipped']:
            print('SKIPPED ' + json.dumps(item, ensure_ascii=True))
    return 1 if report['findings'] else (2 if report['skipped'] else 0)

if __name__ == '__main__':
    raise SystemExit(main())
