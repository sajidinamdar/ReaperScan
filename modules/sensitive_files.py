import aiohttp
import asyncio
from rich.console import Console

console = Console()

class SensitiveFileScanner:
    def __init__(self, target_url, wordlist_path):
        self.target_url = target_url.rstrip('/')
        self.wordlist_path = wordlist_path
        self.found_files = []

    async def check_url(self, session, path):
        url = f"{self.target_url}/{path.lstrip('/')}"
        try:
            async with session.get(url, timeout=5, allow_redirects=False) as response:
                if response.status == 200:
                    self.found_files.append({"url": url, "status": 200})
                    return True
        except Exception:
            pass
        return False

    async def scan(self):
        if not os.path.exists(self.wordlist_path):
            return []

        with open(self.wordlist_path, 'r') as f:
            paths = [line.strip() for line in f if line.strip()]

        async with aiohttp.ClientSession() as session:
            tasks = [self.check_url(session, path) for path in paths]
            await asyncio.gather(*tasks)

        return self.found_files

import os
