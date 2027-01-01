#!/usr/bin/env python3

import re
import sys
import argparse
import json
from datetime import datetime
from urllib.parse import urlparse
from colorama import Fore, Style, init
import ipaddress

init(autoreset=True)

class EmailForensics:
    def __init__(self, verbose=False):
        self.verbose = verbose
        self.headers = {}
        self.analysis = {}
        self.suspicious_tlds = [
            '.xyz', '.top', '.work', '.click', '.link', '.loan',
            '.gq', '.ml', '.ga', '.cf', '.tk', '.win', '.bid',
            '.racing', '.download', '.stream', '.science'
        ]
        self.suspicious_mailers = [
            'phpmailer', 'swiftmailer', 'python-requests',
            'python-urllib', 'curl', 'wget'
        ]
        self.phishing_keywords = [
            'verify', 'suspend', 'urgent', 'immediate action',
            'confirm your', 'update your', 'verify your account',
            'suspended account', 'unusual activity', 'click here',
            'act now', 'limited time'
        ]

    def banner(self):
        print(f"""
{Fore.CYAN}╔═══════════════════════════════════════════════════════════════╗
║         EMAIL FORENSICS & HEADER ANALYSIS TOOL v2.0          ║
║          Comprehensive Cybersecurity Investigation            ║
╚═══════════════════════════════════════════════════════════════╝{Style.RESET_ALL}

{Fore.YELLOW}[!] For authorized security analysis and investigation only{Style.RESET_ALL}
""")

    def parse_headers(self, header_text):
        lines = header_text.split('\n')
        current_header = None
        for line in lines:
            if line and not line[0].isspace() and ':' in line:
                idx = line.index(':')
                key = line[:idx].strip()
                value = line[idx + 1:].strip()
                current_header = key
                self.headers.setdefault(key, []).append(value)
            elif current_header and line.strip():
                self.headers[current_header][-1] += ' ' + line.strip()

        if self.verbose:
            print(f"{Fore.GREEN}[+] Parsed {len(self.headers)} unique header fields{Style.RESET_ALL}\n")

    def get_header(self, key, default=''):
        return self.headers.get(key, [default])[0]

    def extract_basic_info(self):
        self.analysis['basic'] = {
            'from': self.get_header('From', 'Not found'),
            'to': self.get_header('To', 'Not found'),
            'subject': self.get_header('Subject', 'Not found'),
            'date': self.get_header('Date', 'Not found'),
            'message_id': self.get_header('Message-ID', 'Not found'),
            'return_path': self.get_header('Return-Path', 'Not found'),
            'reply_to': self.get_header('Reply-To', 'Not found'),
            'x_mailer': self.get_header('X-Mailer', 'Not found'),
            'user_agent': self.get_header('User-Agent', 'Not found')
        }

    def extract_email_address(self, text):
        m = re.search(r'<(.+?)>|([a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,})', text)
        return m.group(1) if m and m.group(1) else m.group(2) if m else text

    def analyze_authentication(self):
        auth = {'spf': 'NOT FOUND', 'dkim': 'NOT FOUND', 'dmarc': 'NOT FOUND', 'details': []}
        spf = self.get_header('Received-SPF', '').lower()
        if 'pass' in spf:
            auth['spf'] = 'PASS'
        elif 'fail' in spf:
            auth['spf'] = 'FAIL'
        elif 'softfail' in spf:
            auth['spf'] = 'SOFTFAIL'

        ar = self.get_header('Authentication-Results', '').lower()
        if 'dkim=pass' in ar:
            auth['dkim'] = 'PASS'
        elif 'dkim=fail' in ar:
            auth['dkim'] = 'FAIL'

        if 'dmarc=pass' in ar:
            auth['dmarc'] = 'PASS'
        elif 'dmarc=fail' in ar:
            auth['dmarc'] = 'FAIL'

        if self.get_header('ARC-Authentication-Results', ''):
            auth['details'].append(('ARC', 'FOUND'))

        self.analysis['authentication'] = auth

    def extract_routing_info(self):
        received = self.headers.get('Received', [])
        routing = {'ips': [], 'hops': [], 'total_hops': len(received)}
        ip_re = re.compile(r'\[?(\d{1,3}(?:\.\d{1,3}){3})\]?')

        for i, r in enumerate(received):
            hop = {'hop_number': len(received) - i, 'header': r, 'ips': [], 'timestamp': None}
            for ip in ip_re.findall(r):
                try:
                    ip_obj = ipaddress.ip_address(ip)
                    if not ip_obj.is_private and not ip_obj.is_loopback:
                        if ip not in routing['ips']:
                            routing['ips'].append(ip)
                        hop['ips'].append(ip)
                except:
                    pass
            t = re.search(r';\s*(.+)$', r)
            if t:
                hop['timestamp'] = t.group(1).strip()
            routing['hops'].append(hop)

        self.analysis['routing'] = routing

    def extract_urls(self):
        urls = []
        url_re = re.compile(r'https?://[^\s<>"{}|\\^`\[\]]+')
        for values in self.headers.values():
            for v in values:
                for u in url_re.findall(v):
                    if u not in urls:
                        urls.append(u)
        self.analysis['urls'] = urls

    def detect_threats(self):
        threats, warnings = [], []
        b = self.analysis.get('basic', {})
        a = self.analysis.get('authentication', {})
        urls = self.analysis.get('urls', [])

        f = self.extract_email_address(b.get('from', ''))
        rp = self.extract_email_address(b.get('return_path', ''))
        if f != rp and rp != 'Not found':
            threats.append({'type': 'SPOOFING', 'severity': 'HIGH'})

        if a.get('spf') == 'FAIL':
            threats.append({'type': 'SPF FAILURE', 'severity': 'HIGH'})
        if a.get('dkim') == 'FAIL':
            threats.append({'type': 'DKIM FAILURE', 'severity': 'HIGH'})
        if a.get('dmarc') == 'FAIL':
            threats.append({'type': 'DMARC FAILURE', 'severity': 'HIGH'})

        for url in urls:
            if re.search(r'https?://\d+\.\d+\.\d+\.\d+', url):
                threats.append({'type': 'IP URL', 'severity': 'HIGH'})
            d = urlparse(url).netloc.lower()
            if any(d.endswith(t) for t in self.suspicious_tlds):
                warnings.append({'type': 'SUSPICIOUS TLD', 'severity': 'MEDIUM'})

        self.analysis['threats'] = threats
        self.analysis['warnings'] = warnings

    def calculate_trust_score(self):
        score = 100
        for t in self.analysis.get('threats', []):
            score -= 15
        for w in self.analysis.get('warnings', []):
            score -= 5
        self.analysis['trust_score'] = max(0, score)


    def extract_m365_info(self):
        tenant_id = self.get_header('X-MS-Exchange-CrossTenant-Id', '')
        correlation_id = self.get_header('X-MS-Office365-Filtering-Correlation-Id', '')
        msg_id = self.get_header('X-MS-Exchange-Organization-Network-Message-Id', '')
        org = self.get_header('X-OriginatorOrg', '')
        auth_as = self.get_header('X-MS-Exchange-CrossTenant-AuthAs', '')
        auth_source = self.get_header('X-MS-Exchange-CrossTenant-AuthSource', '')
        entity_header = self.get_header('X-MS-Exchange-CrossTenant-FromEntityHeader', '')
        scl = self.get_header('X-MS-Exchange-Organization-SCL', '')
        bcl = ''
        antispam = self.get_header('X-Microsoft-Antispam', '')
        if antispam:
            import re as _re
            m = _re.search(r'BCL:(\d+)', antispam)
            bcl = m.group(1) if m else ''
        ctry = ''
        fwd = self.get_header('X-Forefront-Antispam-Report', '')
        if fwd:
            import re as _re
            m = _re.search(r'CTRY:([^;]+)', fwd)
            ctry = m.group(1).strip() if m else ''

        self.analysis['m365'] = {
            'is_m365': bool(tenant_id or correlation_id),
            'tenant_id': tenant_id,
            'correlation_id': correlation_id,
            'network_message_id': msg_id,
            'originator_org': org,
            'auth_as': auth_as,
            'auth_source': auth_source,
            'from_entity_header': entity_header,
            'scl': scl,
            'bcl': bcl,
            'sender_country': ctry,
        }

    def analyze(self, headers):
        self.parse_headers(headers)
        self.extract_basic_info()
        self.analyze_authentication()
        self.extract_routing_info()
        self.extract_urls()
        self.extract_m365_info()
        self.detect_threats()
        self.calculate_trust_score()

    def _auth_color(self, status):
        colors = {'PASS': Fore.GREEN, 'FAIL': Fore.RED, 'SOFTFAIL': Fore.YELLOW}
        return colors.get(status, Fore.WHITE) + status + Style.RESET_ALL

    def _severity_color(self, severity):
        colors = {'HIGH': Fore.RED, 'MEDIUM': Fore.YELLOW, 'LOW': Fore.CYAN}
        return colors.get(severity, Fore.WHITE) + severity + Style.RESET_ALL

    def display(self):
        b = self.analysis.get('basic', {})
        a = self.analysis.get('authentication', {})
        r = self.analysis.get('routing', {})
        urls = self.analysis.get('urls', [])
        threats = self.analysis.get('threats', [])
        warnings = self.analysis.get('warnings', [])
        score = self.analysis.get('trust_score', 0)

        print(f"{Fore.CYAN}{'─'*65}{Style.RESET_ALL}")
        print(f"{Fore.CYAN}  BASIC INFORMATION{Style.RESET_ALL}")
        print(f"{Fore.CYAN}{'─'*65}{Style.RESET_ALL}")
        for label, key in [('From', 'from'), ('To', 'to'), ('Subject', 'subject'),
                            ('Date', 'date'), ('Reply-To', 'reply_to'),
                            ('Return-Path', 'return_path'), ('X-Mailer', 'x_mailer')]:
            val = b.get(key, 'Not found')
            if val and val != 'Not found':
                print(f"  {Fore.WHITE}{label:<14}{Style.RESET_ALL}: {val}")

        print(f"\n{Fore.CYAN}{'─'*65}{Style.RESET_ALL}")
        print(f"{Fore.CYAN}  AUTHENTICATION{Style.RESET_ALL}")
        print(f"{Fore.CYAN}{'─'*65}{Style.RESET_ALL}")
        print(f"  {'SPF':<14}: {self._auth_color(a.get('spf', 'NOT FOUND'))}")
        print(f"  {'DKIM':<14}: {self._auth_color(a.get('dkim', 'NOT FOUND'))}")
        print(f"  {'DMARC':<14}: {self._auth_color(a.get('dmarc', 'NOT FOUND'))}")

        print(f"\n{Fore.CYAN}{'─'*65}{Style.RESET_ALL}")
        print(f"{Fore.CYAN}  ROUTING  ({r.get('total_hops', 0)} hops){Style.RESET_ALL}")
        print(f"{Fore.CYAN}{'─'*65}{Style.RESET_ALL}")
        for hop in r.get('hops', []):
            ips = ', '.join(hop['ips']) if hop['ips'] else 'private/loopback'
            ts = hop.get('timestamp', '') or ''
            print(f"  Hop {hop['hop_number']:<3}: IPs={Fore.YELLOW}{ips}{Style.RESET_ALL}  ts={ts[:40]}")

        if urls:
            print(f"\n{Fore.CYAN}{'─'*65}{Style.RESET_ALL}")
            print(f"{Fore.CYAN}  URLS FOUND ({len(urls)}){Style.RESET_ALL}")
            print(f"{Fore.CYAN}{'─'*65}{Style.RESET_ALL}")
            for u in urls:
                print(f"  {Fore.YELLOW}{u}{Style.RESET_ALL}")

        m365 = self.analysis.get('m365', {})
        if m365.get('is_m365'):
            print(f"\n{Fore.CYAN}{'─'*65}{Style.RESET_ALL}")
            print(f"{Fore.CYAN}  MICROSOFT 365 / EXCHANGE{Style.RESET_ALL}")
            print(f"{Fore.CYAN}{'─'*65}{Style.RESET_ALL}")
            fields = [
                ('Tenant ID',     'tenant_id'),
                ('Correlation ID','correlation_id'),
                ('Network Msg ID','network_message_id'),
                ('Originator Org','originator_org'),
                ('Auth As',       'auth_as'),
                ('Auth Source',   'auth_source'),
                ('Entity Header', 'from_entity_header'),
                ('Sender Country','sender_country'),
                ('SCL',           'scl'),
                ('BCL',           'bcl'),
            ]
            for label, key in fields:
                val = m365.get(key, '').strip()
                if val:
                    print(f"  {Fore.WHITE}{label:<16}{Style.RESET_ALL}: {val}")

        print(f"\n{Fore.CYAN}{'─'*65}{Style.RESET_ALL}")
        print(f"{Fore.CYAN}  THREAT ASSESSMENT{Style.RESET_ALL}")
        print(f"{Fore.CYAN}{'─'*65}{Style.RESET_ALL}")
        if threats:
            for t in threats:
                print(f"  {Fore.RED}[THREAT]{Style.RESET_ALL} {t['type']} — {self._severity_color(t['severity'])}")
        if warnings:
            for w in warnings:
                print(f"  {Fore.YELLOW}[WARN]  {Style.RESET_ALL} {w['type']} — {self._severity_color(w['severity'])}")
        if not threats and not warnings:
            print(f"  {Fore.GREEN}No threats detected{Style.RESET_ALL}")

        score_color = Fore.GREEN if score >= 70 else Fore.YELLOW if score >= 40 else Fore.RED
        print(f"\n  Trust Score: {score_color}{score}/100{Style.RESET_ALL}")
        print(f"{Fore.CYAN}{'─'*65}{Style.RESET_ALL}\n")


def main():
    p = argparse.ArgumentParser(description='Email header forensics and analysis tool')
    p.add_argument('-f', '--file', help='Path to file containing email headers')
    p.add_argument('-o', '--output', help='Save analysis as JSON to this file')
    p.add_argument('-j', '--json', help='Alias for --output')
    p.add_argument('-v', '--verbose', action='store_true', help='Verbose output')
    a = p.parse_args()

    ef = EmailForensics(a.verbose)
    ef.banner()

    if a.file:
        with open(a.file, encoding='utf-8') as f:
            headers = f.read()
    else:
        print(f"{Fore.YELLOW}Paste email headers below, then press Ctrl+D (EOF):{Style.RESET_ALL}\n")
        headers = sys.stdin.read()

    if not headers.strip():
        print(f"{Fore.RED}[!] No header data provided.{Style.RESET_ALL}")
        sys.exit(1)

    ef.analyze(headers)
    ef.display()

    outfile = a.output or a.json
    if outfile:
        with open(outfile, 'w', encoding='utf-8') as f:
            json.dump(ef.analysis, f, indent=2)
        print(f"{Fore.GREEN}[+] Analysis saved to {outfile}{Style.RESET_ALL}\n")


if __name__ == '__main__':
    main()
