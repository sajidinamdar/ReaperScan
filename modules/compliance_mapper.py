class ComplianceMapper:
    def __init__(self, findings):
        self.findings = findings
        self.mappings = {
            "Headers": {
                "HSTS": ["OWASP A05:2021", "NIST SC-8", "ISO 27001 A.10.1.1"],
                "CSP": ["OWASP A03:2021", "NIST SI-10", "ISO 27001 A.14.2.5"],
                "X-Frame-Options": ["OWASP A01:2021", "CWE-1021"]
            },
            "Data Leak": {
                "Exposed": ["OWASP A01:2021", "GDPR Art 32", "NIST CP-9"],
                ".env": ["OWASP A05:2021", "ISO 27001 A.18.1.3"]
            },
            "Cloud": {
                "OPEN": ["OWASP A05:2021", "NIST AC-2", "ISO 27001 A.9.4.1"]
            },
            "JS Secrets": {
                "Key": ["OWASP A07:2021", "NIST IA-5", "ISO 27001 A.9.4.3"]
            }
        }

    def map_findings(self):
        mapped_results = []
        for f in self.findings:
            category = f['module']
            detail = f['detail']
            
            compliance = ["GENERAL SECURITY"]
            for key, codes in self.mappings.get(category, {}).items():
                if key.lower() in detail.lower():
                    compliance = codes
                    break
            
            mapped_results.append({
                **f,
                "compliance": compliance
            })
        return mapped_results
