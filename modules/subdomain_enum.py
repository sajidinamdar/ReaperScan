import aiohttp
import asyncio
import json
import re

class SubdomainEnumerator:
    def __init__(self, domain):
        self.domain = domain
        self.subdomains = set()

    async def fetch_crtsh(self, session):
        # Passive enumeration via crt.sh (Certificate Transparency logs)
        url = f"https://crt.sh/?q=%25.{self.domain}&output=json"
        try:
            async with session.get(url, timeout=15) as response:
                if response.status == 200:
                    data = await response.json()
                    for entry in data:
                        name = entry['name_value'].lower()
                        # Only include if it's a direct subdomain of the target or the target itself
                        if "\n" in name:
                            for sub in name.split("\n"):
                                if sub.endswith(self.domain) and "*" not in sub:
                                    self.subdomains.add(sub)
                        else:
                            if name.endswith(self.domain) and "*" not in name:
                                self.subdomains.add(name)
        except Exception:
            pass

    async def fetch_hackertarget(self, session):
        # Passive enumeration via HackerTarget API
        url = f"https://api.hackertarget.com/hostsearch/?q={self.domain}"
        try:
            async with session.get(url, timeout=10) as response:
                if response.status == 200:
                    text = await response.text()
                    lines = text.splitlines()
                    for line in lines:
                        if ',' in line:
                            sub = line.split(',')[0].lower()
                            if sub.endswith(self.domain):
                                self.subdomains.add(sub)
        except Exception:
            pass

    async def run(self):
        async with aiohttp.ClientSession() as session:
            await asyncio.gather(
                self.fetch_crtsh(session),
                self.fetch_hackertarget(session)
            )
        return sorted(list(self.subdomains))
