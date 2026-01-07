import json
import os
import requests
import re

class TechDetector:
    def __init__(self, target_url):
        self.target_url = target_url
        self.technologies = {}
        self.load_fingerprints()

    def load_fingerprints(self):
        f_path = os.path.join("data", "fingerprints.json")
        try:
            with open(f_path, 'r') as f:
                self.fingerprints = json.load(f)
        except Exception:
            self.fingerprints = {}

    def detect(self):
        try:
            response = requests.get(self.target_url, timeout=10)
            html = response.text
            headers = str(response.headers)
            
            for category, items in self.fingerprints.items():
                for tech, pattern in items.items():
                    if re.search(pattern, html, re.I) or re.search(pattern, headers, re.I):
                        self.technologies[category] = self.technologies.get(category, [])
                        if tech not in self.technologies[category]:
                            self.technologies[category].append(tech)
        except Exception:
            pass
        return self.technologies
