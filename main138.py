#!/usr/bin/env python3
import argparse
import csv
import json
import os
import re
import subprocess
from pathlib import Path
from typing import Dict, List

SEVERITY_DEFAULT = "一般"

SECRET_PATTERNS = [
    (re.compile(r'(?i)(password|passwd|pwd)\s*[:=]\s*["\']?[^"\'\s]{4,}'), 'Possible hardcoded password'),
    (re.compile(r'(?i)(api[_-]?key|token|secret)\s*[:=]\s*["\']?[^"\'\s]{8,}'), 'Possible hardcoded API key/token'),
    (re.compile(r'-----BEGIN (RSA|DSA|EC|OPENSSH)? ?PRIVATE KEY-----'), 'Private key found'),
]

JAVA_PATTERNS = [
    (re.compile(r'HttpSession\s+\w+\s*[;,)]'), 'HttpSession usage found; verify it is only handled in Controller', '一般'),
    (re.compile(r'HttpServletRequest|HttpServletResponse'), 'Http request/response object found; verify not passed into Service layer', '一般'),
]

VUE_PATTERNS = [
    (re.compile(r'sessionStorage\.'), 'sessionStorage usage found; verify encryption, size, and async handling requirements', '一般'),
    (re.compile(r'localStorage\.'), 'localStorage usage found; verify whether session-level cache is required instead', '一般'),
    (re.compile(r'loading\s*=\s*false', re.I), 'Loading flag manipulation found; verify duplicate-submit prevention and loading overlay behavior', '轻微'),
]

SQL_PATTERNS = [
    (re.compile(r'\bselect\s+\*', re.I), 'SELECT * found; explicit columns are required', '一般'),
    (re.compile(r'\bcount\s*\((?!\s*\*)', re.I), 'COUNT(column) or COUNT(constant) found; verify whether COUNT(*) should be used', '轻微'),
    (re.compile(r'\bdelete\s+from\b', re.I), 'Physical DELETE found; verify whether logical delete is required', '严重'),
    (re.compile(r'\bcreate\s+procedure\b|\bprocedure\b', re.I), 'Stored procedure usage found; stored procedures are prohibited', '一般'),
    (re.compile(r'\$\{[^}]+\}'), 'MyBatis ${} placeholder found; may introduce SQL injection risk', '严重'),
    (re.compile(r'\bjoin\b', re.I), 'JOIN detected; verify table count <= 5 and joined columns are indexed', '轻微'),
    (re.compile(r'\blike\s+["\']%|\blike\s+concat\s*\(\s*["\']%', re.I), 'Left-side fuzzy search detected; review index/search-engine requirement', '一般'),
]

EXTENSIONS = {
    'java': ['.java'],
    'vue': ['.vue', '.js', '.ts'],
    'sql': ['.sql', '.xml', '.java'],
}


def run_cmd(cmd: List[str], cwd: Path) -> str:
    try:
        p = subprocess.run(cmd, cwd=str(cwd), capture_output=True, text=True, timeout=600)
        return (p.stdout or '') + (p.stderr or '')
    except Exception as e:
        return f'Command failed: {e}'


def collect_files(root: Path, exts: List[str]) -> List[Path]:
    files = []
    for p in root.rglob('*'):
        if p.is_file() and p.suffix.lower() in exts:
            files.append(p)
    return files


def count_lines(path: Path) -> int:
    try:
        with path.open('r', encoding='utf-8', errors='ignore') as f:
            return sum(1 for _ in f)
    except Exception:
        return 0


def add_issue(issues: List[Dict], technology: str, category: str, rule: str, file: Path, line_no: int, severity: str, detail: str):
    issues.append({
        'technology': technology,
        'category': category,
        'rule': rule,
        'file': str(file),
        'line': line_no,
        'severity': severity,
        'detail': detail,
        'status': '不通过',
    })


def scan_patterns(files: List[Path], technology: str, patterns, category: str, rule_prefix: str, issues: List[Dict]):
    for file in files:
        try:
            with file.open('r', encoding='utf-8', errors='ignore') as f:
                for i, line in enumerate(f, start=1):
                    for regex, message, severity in patterns:
                        if regex.search(line):
                            add_issue(issues, technology, category, f'{rule_prefix}: {message}', file, i, severity, line.strip()[:300])
        except Exception as e:
            add_issue(issues, technology, '扫描异常', 'Unable to read file', file, 0, '一般', str(e))


def scan_secrets(files: List[Path], technology: str, issues: List[Dict]):
    for file in files:
        try:
            with file.open('r', encoding='utf-8', errors='ignore') as f:
                for i, line in enumerate(f, start=1):
                    for regex, message in SECRET_PATTERNS:
                        if regex.search(line):
                            add_issue(issues, technology, '信息安全', message, file, i, '严重', line.strip()[:300])
        except Exception:
            pass


def scan_java(root: Path, issues: List[Dict]) -> Dict:
    files = collect_files(root, EXTENSIONS['java'])
    scan_secrets(files, 'Java', issues)
    scan_patterns(files, 'Java', JAVA_PATTERNS, 'API设计与管控', 'Java review', issues)
    return {'files': len(files), 'lines': sum(count_lines(f) for f in files)}


def scan_vue(root: Path, issues: List[Dict]) -> Dict:
    files = collect_files(root, EXTENSIONS['vue'])
    scan_secrets(files, 'Vue', issues)
    scan_patterns(files, 'Vue', VUE_PATTERNS, '缓存使用/交互控制', 'Vue review', issues)
    return {'files': len(files), 'lines': sum(count_lines(f) for f in files)}


def scan_sql(root: Path, issues: List[Dict]) -> Dict:
    files = collect_files(root, EXTENSIONS['sql'])
    scan_patterns(files, 'SQL', SQL_PATTERNS, 'SQL规范', 'SQL review', issues)
    return {'files': len(files), 'lines': sum(count_lines(f) for f in files)}


def parse_sonar_json(path: Path, technology: str, issues: List[Dict]):
    if not path or not path.exists():
        return
    data = json.loads(path.read_text(encoding='utf-8'))
    for item in data.get('issues', []):
        file_path = item.get('component', '')
        line_no = item.get('line', 0)
        sev = {'BLOCKER': '严重', 'CRITICAL': '严重', 'MAJOR': '一般', 'MINOR': '轻微', 'INFO': '轻微'}.get(item.get('severity', 'MAJOR'), '一般')
        add_issue(issues, technology, '质量扫描', item.get('message', 'SonarQube issue'), Path(file_path), line_no, sev, item.get('rule', ''))


def parse_eslint_json(path: Path, issues: List[Dict]):
    if not path or not path.exists():
        return
    data = json.loads(path.read_text(encoding='utf-8'))
    for file_item in data:
        fp = Path(file_item.get('filePath', ''))
        for msg in file_item.get('messages', []):
            sev = '一般' if msg.get('severity', 1) == 2 else '轻微'
            add_issue(issues, 'Vue', '质量扫描', msg.get('message', 'ESLint issue'), fp, msg.get('line', 0), sev, msg.get('ruleId', ''))


def write_csv(path: Path, issues: List[Dict]):
    with path.open('w', newline='', encoding='utf-8-sig') as f:
        writer = csv.DictWriter(f, fieldnames=['technology', 'category', 'rule', 'file', 'line', 'severity', 'detail', 'status'])
        writer.writeheader()
        writer.writerows(issues)


def write_summary(path: Path, stats: Dict, issues: List[Dict]):
    sev_count = {'严重': 0, '一般': 0, '轻微': 0}
    for i in issues:
        sev_count[i['severity']] = sev_count.get(i['severity'], 0) + 1
    lines = []
    lines.append('# 自动代码检查结果摘要')
    lines.append('')
    lines.append('## 扫描范围')
    for tech, st in stats.items():
        lines.append(f'- {tech}: 文件数={st["files"]}, 代码行数={st["lines"]}')
    lines.append('')
    lines.append('## 问题统计')
    lines.append(f'- 严重: {sev_count.get("严重", 0)}')
    lines.append(f'- 一般: {sev_count.get("一般", 0)}')
    lines.append(f'- 轻微: {sev_count.get("轻微", 0)}')
    lines.append(f'- 总计: {len(issues)}')
    lines.append('')
    lines.append('## 说明')
    lines.append('- 本脚本用于自动化发现可规则化检查项，不能替代人工检查。')
    lines.append('- 与需求一致性、FRS/Technical Design一致性、业务风险、UAT审批、API Hub登记等仍需人工确认。')
    path.write_text('\n'.join(lines), encoding='utf-8')


def main():
    parser = argparse.ArgumentParser(description='Automated scanning for Java/Vue/SQL review checklist')
    parser.add_argument('--repo', required=True, help='Path to source repository')
    parser.add_argument('--sonar-java-json', help='Optional SonarQube JSON export for Java')
    parser.add_argument('--sonar-vue-json', help='Optional SonarQube JSON export for Vue')
    parser.add_argument('--eslint-json', help='Optional ESLint JSON report')
    parser.add_argument('--outdir', default='output_scan', help='Output folder')
    args = parser.parse_args()

    repo = Path(args.repo).resolve()
    outdir = Path(args.outdir).resolve()
    outdir.mkdir(parents=True, exist_ok=True)

    issues: List[Dict] = []
    stats = {
        'Java': scan_java(repo, issues),
        'Vue': scan_vue(repo, issues),
        'SQL': scan_sql(repo, issues),
    }

    if args.sonar_java_json:
        parse_sonar_json(Path(args.sonar_java_json), 'Java', issues)
    if args.sonar_vue_json:
        parse_sonar_json(Path(args.sonar_vue_json), 'Vue', issues)
    if args.eslint_json:
        parse_eslint_json(Path(args.eslint_json), issues)

    write_csv(outdir / 'scan_results.csv', issues)
    write_summary(outdir / 'scan_summary.md', stats, issues)

    print(f'Results written to: {outdir}')
    print(f'Total issues: {len(issues)}')


if __name__ == '__main__':
    main()
