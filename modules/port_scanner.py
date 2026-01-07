import subprocess
import os

class PortScanner:
    def __init__(self, target_host):
        self.target_host = target_host

    def scan(self):
        """Runs a real Nmap scan for common ports and services."""
        try:
            # -F (Fast scan), -sV (Service detection)
            # We use a limited scan to keep it fast
            command = ["nmap", "-F", "-sV", "--host-timeout", "30s", self.target_host]
            result = subprocess.run(command, capture_output=True, text=True, timeout=60)
            
            if result.returncode == 0:
                return self.parse_nmap(result.stdout)
            else:
                return "Nmap scan failed or was blocked."
        except subprocess.TimeoutExpired:
            return "Nmap scan timed out."
        except Exception as e:
            return f"Error running Nmap: {e}"

    def parse_nmap(self, output):
        # Very basic parsing to get open ports
        open_ports = []
        lines = output.splitlines()
        for line in lines:
            if "/tcp" in line and "open" in line:
                open_ports.append(line.strip())
        return open_ports if open_ports else "No open ports found or host is down."
