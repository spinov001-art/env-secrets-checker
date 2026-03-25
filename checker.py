#!/usr/bin/env python3
"""Scan projects for accidentally committed secrets in .env files and git history"""

import argparse
import os
import re
import subprocess
import sys
from pathlib import Path

SECRET_PATTERNS = {
    'AWS Access Key': r'AKIA[0-9A-Z]{16}',
    'AWS Secret Key': r'(?i)aws.{0,20}secret.{0,20}[\'"][0-9a-zA-Z/+]{40}[\'"]',
    'GitHub Token': r'(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{36,}',
    'GitHub PAT': r'github_pat_[A-Za-z0-9_]{82,}',
    'Stripe Secret': r'sk_live_[0-9a-zA-Z]{24,}',
    'Stripe Publishable': r'pk_live_[0-9a-zA-Z]{24,}',
    'Slack Token': r'xox[bpors]-[0-9A-Za-z\-]{10,}',
    'Google API Key': r'AIza[0-9A-Za-z\-_]{35}',
    'JWT Token': r'eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}',
    'Generic API Key': r'(?i)(api[_-]?key|apikey)\s*[=:]\s*[\'"]?[A-Za-z0-9_\-]{20,}',
    'Generic Secret': r'(?i)(secret|password|passwd|pwd)\s*[=:]\s*[\'"]?[^\s\'\"]{8,}',
    'Database URL': r'(?i)(postgres|mysql|mongodb|redis)://[^:]+:[^@]+@',
    'Private Key': r'-----BEGIN (RSA |EC |DSA )?PRIVATE KEY-----',
}


def scan_file(filepath):
    """Scan a single file for secrets"""
    issues = []
    try:
        with open(filepath, 'r', errors='ignore') as f:
            for i, line in enumerate(f, 1):
                for name, pattern in SECRET_PATTERNS.items():
                    if re.search(pattern, line):
                        issues.append({
                            'file': str(filepath),
                            'line': i,
                            'type': name,
                            'severity': 'CRITICAL' if 'key' in name.lower() or 'secret' in name.lower() or 'token' in name.lower() else 'WARNING'
                        })
    except (PermissionError, IsADirectoryError):
        pass
    return issues


def check_gitignore(project_path):
    """Check if .env is in .gitignore"""
    gitignore = Path(project_path) / '.gitignore'
    if not gitignore.exists():
        return {'status': 'WARNING', 'detail': '.gitignore not found'}
    
    content = gitignore.read_text()
    if '.env' in content:
        return {'status': 'OK', 'detail': '.env is in .gitignore'}
    return {'status': 'CRITICAL', 'detail': '.env is NOT in .gitignore'}


def check_git_history(project_path):
    """Check git history for committed secrets"""
    issues = []
    try:
        result = subprocess.run(
            ['git', 'log', '--all', '--diff-filter=A', '--name-only', '--pretty=format:%H %ai'],
            cwd=project_path, capture_output=True, text=True, timeout=30
        )
        lines = result.stdout.split('\n')
        current_commit = ''
        for line in lines:
            if re.match(r'^[a-f0-9]{40}', line):
                current_commit = line[:12]
            elif line.strip() and any(p in line for p in ['.env', 'credentials', 'secrets', '.pem', '.key']):
                issues.append({
                    'commit': current_commit,
                    'file': line.strip(),
                    'severity': 'CRITICAL'
                })
    except (subprocess.TimeoutExpired, FileNotFoundError):
        pass
    return issues


def scan_project(project_path, staged_only=False):
    """Full project scan"""
    path = Path(project_path)
    all_issues = []
    
    # Check .gitignore
    gi = check_gitignore(path)
    if gi['status'] != 'OK':
        print(f"  {'🔴' if gi['status']=='CRITICAL' else '⚠️'}  {gi['detail']}")
    else:
        print(f"  ✅ {gi['detail']}")
    
    # Scan .env files
    env_files = list(path.glob('.env*')) + list(path.glob('**/.env*'))
    for ef in env_files:
        if '.git' in str(ef):
            continue
        issues = scan_file(ef)
        if issues:
            print(f"\n  ⚠️  {ef.name} — {len(issues)} secrets found:")
            for i in issues:
                print(f"      - {i['type']} (line {i['line']})")
        all_issues.extend(issues)
    
    # Scan config files
    config_patterns = ['config.json', 'config.yaml', 'config.yml', 'settings.py',
                       'docker-compose.yml', 'docker-compose.yaml', 'Dockerfile']
    for pattern in config_patterns:
        for cf in path.glob(f'**/{pattern}'):
            if '.git' in str(cf) or 'node_modules' in str(cf):
                continue
            issues = scan_file(cf)
            if issues:
                print(f"\n  ⚠️  {cf} — {len(issues)} issues:")
                for i in issues:
                    print(f"      - {i['type']} (line {i['line']})")
            all_issues.extend(issues)
    
    # Check git history
    if (path / '.git').exists():
        print('\n📜 Git history:')
        hist = check_git_history(path)
        if hist:
            for h in hist:
                print(f"  🔴 {h['file']} committed in {h['commit']}")
            all_issues.extend([{'type': 'GIT_HISTORY', 'severity': 'CRITICAL', **h} for h in hist])
        else:
            print('  ✅ No secrets found in git history')
    
    return all_issues


def main():
    parser = argparse.ArgumentParser(description='.env Secrets Checker')
    parser.add_argument('path', nargs='?', default='.', help='Project path')
    parser.add_argument('--staged-only', action='store_true')
    parser.add_argument('--fail-on-critical', action='store_true')
    args = parser.parse_args()
    
    print(f'=== .env Secrets Checker ===')
    print(f'Scanning: {os.path.abspath(args.path)}\n')
    print('📁 .env files:')
    
    issues = scan_project(args.path, args.staged_only)
    
    critical = sum(1 for i in issues if i.get('severity') == 'CRITICAL')
    warnings = sum(1 for i in issues if i.get('severity') == 'WARNING')
    
    print(f'\nSummary: {len(issues)} issues ({critical} critical, {warnings} warnings)')
    
    if args.fail_on_critical and critical > 0:
        sys.exit(1)


if __name__ == '__main__':
    main()
