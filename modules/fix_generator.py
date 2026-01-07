class FixGenerator:
    def __init__(self, findings):
        self.findings = findings

    def get_fixes(self):
        fixes = []
        for f in self.findings:
            if "Content-Security-Policy" in f['detail']:
                fixes.append({
                    "issue": "Missing CSP",
                    "fix": "Add 'Content-Security-Policy: default-src 'self';' to your server headers.",
                    "severity": "MEDIUM"
                })
            elif "HSTS" in f['detail']:
                fixes.append({
                    "issue": "Missing HSTS",
                    "fix": "Add 'Strict-Transport-Security: max-age=31536000; includeSubDomains' to your server headers.",
                    "severity": "MEDIUM"
                })
            elif "Exposed" in f['detail'] and ".env" in f['detail']:
                fixes.append({
                    "issue": "Exposed .env file",
                    "fix": "Remove .env from the public web root and use environment variables.",
                    "severity": "CRITICAL"
                })
        return fixes
