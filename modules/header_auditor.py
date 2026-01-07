import requests
from rich.console import Console

console = Console()

class HeaderAuditor:
    def __init__(self, target_url):
        self.target_url = target_url

    def audit(self):
        findings = []
        try:
            response = requests.get(self.target_url, timeout=10)
            headers = response.headers

            security_headers = {
                "Content-Security-Policy": "Missing Content-Security-Policy (CSP)",
                "Strict-Transport-Security": "Missing HSTS (Strict-Transport-Security)",
                "X-Frame-Options": "Missing X-Frame-Options (Clickjacking protection)",
                "X-Content-Type-Options": "Missing X-Content-Type-Options",
                "Referrer-Policy": "Missing Referrer-Policy"
            }

            for header, msg in security_headers.items():
                if header not in headers:
                    findings.append({"header": header, "status": "MISSING", "impact": "MEDIUM" if header != "Referrer-Policy" else "LOW"})
                else:
                    findings.append({"header": header, "status": "PRESENT", "impact": "NONE"})

            # Check server header
            if "Server" in headers:
                findings.append({"header": "Server", "status": "EXPOSED", "value": headers["Server"], "impact": "LOW"})

        except Exception as e:
            console.print(f"[bold red]Error auditing headers:[/bold red] {e}")

        return findings
