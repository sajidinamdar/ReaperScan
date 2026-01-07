import aiohttp
import asyncio

class CloudLeakDetector:
    def __init__(self, target_name):
        self.target_name = target_name
        self.common_suffixes = ['backup', 'prod', 'staging', 'dev', 'data', 'public', 'private', 'assets', 'logs']

    async def check_bucket(self, session, bucket_name):
        url = f"https://{bucket_name}.s3.amazonaws.com"
        try:
            async with session.get(url, timeout=5) as response:
                text = await response.text()
                if "ListBucketResult" in text:
                    return {"bucket": bucket_name, "status": "OPEN", "url": url}
        except Exception:
            pass
        return None

    async def scan(self):
        buckets_to_check = [f"{self.target_name}-{s}" for s in self.common_suffixes]
        buckets_to_check.append(self.target_name)
        
        findings = []
        async with aiohttp.ClientSession() as session:
            tasks = [self.check_bucket(session, b) for b in buckets_to_check]
            results = await asyncio.gather(*tasks)
            findings = [res for res in results if res]
            
        return findings
