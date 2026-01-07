class DorkGenerator:
    def __init__(self, domain):
        self.domain = domain
        self.dorks = [
            {"name": "Sensitive Directories", "query": f"site:{self.domain} intitle:\"index of\" \"admin\""},
            {"name": "Log Files", "query": f"site:{self.domain} filetype:log"},
            {"name": "Database Files", "query": f"site:{self.domain} filetype:sql | filetype:db | filetype:sqlite"},
            {"name": "Config Files", "query": f"site:{self.domain} filetype:env | filetype:conf | filetype:config"},
            {"name": "Exposed Documents", "query": f"site:{self.domain} filetype:pdf | filetype:doc | filetype:docx | filetype:xls | filetype:xlsx"},
            {"name": "Leaked Credentials", "query": f"site:{self.domain} \"password\" | \"username\" | \"login\" | \"credentials\" inurl:backup"},
            {"name": "XSS Vulnerable Params", "query": f"site:{self.domain} inurl:search.php?q= | inurl:id="}
        ]

    def get_dorks(self):
        return self.dorks
