import requests
import re
from bs4 import BeautifulSoup

class JSAnalyzer:
    def __init__(self, target_url):
        self.target_url = target_url
        self.js_files = []
        self.secrets_patterns = {
            "API Key": r"(?:api_key|apikey|secret|token|key|auth|password|passwd|pass)[\'\"]?\s*[:=]\s*[\'\"]([A-Za-z0-9\-_=]{16,})[\'\"]",
            "Firebase URL": r"https://[a-z0-9-]+\.firebaseio\.com",
            "S3 Bucket": r"[a-z0-9.-]+\.s3\.amazonaws\.com",
            "Email": r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}"
        }

    def find_js_files(self):
        try:
            response = requests.get(self.target_url, timeout=10)
            soup = BeautifulSoup(response.text, 'html.parser')
            for script in soup.find_all('script'):
                if script.get('src'):
                    src = script.get('src')
                    if src.startswith('http'):
                        self.js_files.append(src)
                    elif src.startswith('//'):
                        self.js_files.append('https:' + src)
                    else:
                        self.js_files.append(self.target_url.rstrip('/') + '/' + src.lstrip('/'))
        except Exception:
            pass
        return self.js_files

    def analyze_file(self, js_url):
        findings = []
        try:
            response = requests.get(js_url, timeout=10)
            content = response.text
            for name, pattern in self.secrets_patterns.items():
                matches = re.finditer(pattern, content, re.IGNORECASE)
                for match in matches:
                    findings.append({"type": name, "value": match.group(0), "file": js_url})
        except Exception:
            pass
        return findings

    def run(self):
        self.find_js_files()
        all_findings = []
        for js_file in self.js_files[:5]: # Limit to first 5 for speed
            all_findings.extend(self.analyze_file(js_file))
        return all_findings
