import requests
import json
import os

class WAFDetector:
    def __init__(self, target_url):
        self.target_url = target_url
        self.load_signatures()

    def load_signatures(self):
        f_path = os.path.join("data", "waf_signatures.json")
        try:
            with open(f_path, 'r') as f:
                self.waf_signatures = json.load(f)
        except Exception:
            self.waf_signatures = {}

    def detect(self):
        try:
            # Trigger potential WAF response with a payload
            malicious_url = f"{self.target_url}/?id=' OR 1=1"
            response = requests.get(malicious_url, timeout=10)
            headers = response.headers
            content = response.text.lower()

            for waf, sigs in self.waf_signatures.items():
                for sig in sigs:
                    if sig in str(headers).lower() or sig in content:
                        return waf
            
            # Simple header check on normal request
            response = requests.get(self.target_url, timeout=10)
            headers = response.headers
            for waf, sigs in self.waf_signatures.items():
                for sig in sigs:
                    if sig in str(headers).lower():
                        return waf

        except Exception:
            pass
        return "None Detected / Hidden"
