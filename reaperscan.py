import os
import sys
import argparse
import asyncio
import tldextract
import webbrowser
import subprocess
import requests
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.progress import Progress, SpinnerColumn, TextColumn, BarColumn, TaskProgressColumn
from rich.tree import Tree
from rich.columns import Columns
from rich.prompt import Prompt, Confirm
from pyfiglet import Figlet
from colorama import init

# Import custom modules
from modules.sensitive_files import SensitiveFileScanner
from modules.header_auditor import HeaderAuditor
from modules.cloud_leak import CloudLeakDetector
from modules.js_analyzer import JSAnalyzer
from modules.fix_generator import FixGenerator
from modules.subdomain_enum import SubdomainEnumerator
from modules.tech_detector import TechDetector
from modules.compliance_mapper import ComplianceMapper
from modules.dork_generator import DorkGenerator
from modules.waf_detector import WAFDetector
from modules.port_scanner import PortScanner

init(autoreset=True)
console = Console()

def print_banner():
    os.system('cls' if os.name == 'nt' else 'clear')
    f = Figlet(font='slant')
    banner_text = f.renderText('ReaperScan')
    
    # Neon Green/Red Hacky Header
    console.print(f"[bold bright_red]{banner_text}[/bold bright_red]")
    console.print("[bold white]   >> [blink]SYNCHRONIZING WITH SYSTEM...[/blink] <<[/bold white]")
    console.print(f"[bold green]   -- STATUS: [REAPING_MODE_ACTIVE] --[/bold green]")
    console.print(f"[bold cyan]      CODE BY: SAJID INAMDAR[/bold cyan]\n")
    
    # Matrix/Digital Rain style border
    info_text = (
        "[bold green]SYSTEM:[/bold green] Autonomous Red-Teaming Unit\n"
        "[bold green]MISSION:[/bold green] Hunt Leaks. Kill Breaches.\n"
        "[dim]OPERATIONS: RECON | SUBDOMAINS | CLOUD | OSINT | AUDIT[/dim]"
    )
    from rich import box
    console.print(Panel(
        info_text,
        title="[bold red]V.1.0_CORE_ENGINE[/bold red]",
        subtitle="[bold red]AUTHENTICATED_SESSION[/bold red]",
        border_style="bright_green",
        box=box.SQUARE
    ))

def check_requirements():
    """Ask user if they want to install requirements via numeric choice."""
    console.print(Panel.fit(
        "[bold yellow]DEPENDENCY CHECK[/bold yellow]\n"
        "[1] AUTO-INSTALL (Python Libraries + Nmap Check)\n"
        "[2] MANUAL MODE (Skip Installation)",
        border_style="yellow"
    ))
    
    choice = Prompt.ask(
        "Select Installation Mode",
        choices=["1", "2"],
        default="2"
    )
    
    if choice == "1":
        with console.status("[bold cyan]Installing Python requirements...[/bold cyan]"):
            try:
                subprocess.run([sys.executable, "-m", "pip", "install", "-r", "requirements.txt"], capture_output=True)
                console.print("[bold green][+] Python requirements installed.[/bold green]")
            except Exception as e:
                console.print(f"[bold red][!] Pip install failed: {e}[/bold red]")
        
        # Check Nmap
        try:
            subprocess.run(["nmap", "--version"], capture_output=True)
            console.print("[bold green][+] Nmap verified.[/bold green]")
        except FileNotFoundError:
            console.print("[bold yellow][!] Nmap not found. Please install it manually from nmap.org[/bold yellow]")
    else:
        console.print("[bold blue][*] Proceeding with manual dependency management.[/bold blue]\n")

def is_url_live(url):
    """Check if the provided URL is reachable using browser-like headers."""
    headers = {
        'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36',
        'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8'
    }
    try:
        # We use a 15s timeout and allow redirects to handle heavy sites or protection layers
        response = requests.get(url, timeout=15, headers=headers, allow_redirects=True, verify=True)
        # Any response from a real server (even 404/403) means it is LIVE
        return True
    except requests.exceptions.RequestException:
        # Only return False if there is a real connection/DNS error
        return False

async def run_audit(target_url, export_json=False):
    print_banner()
    console.print(f"\n[bold green][*][/bold green] Initiating audit for: [bold white]{target_url}[/bold white]\n")
    
    # Extract domain for scanning
    ext = tldextract.extract(target_url)
    # Be more specific if a subdomain is provided (e.g., avoid scanning all of vercel.app)
    if ext.subdomain and ext.subdomain not in ['www', '']:
        domain_name = f"{ext.subdomain}.{ext.domain}.{ext.suffix}"
    else:
        domain_name = f"{ext.domain}.{ext.suffix}"
    simple_name = ext.domain

    all_findings = []
    recon_data = {"subdomains": [], "tech": {}, "waf": "Scanning..."}

    with Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        BarColumn(),
        TaskProgressColumn(),
        console=console,
        transient=True
    ) as progress:
        
        # 0. Subdomain Enum
        task0 = progress.add_task("[cyan]Recon & Subdomain Enumeration...[/cyan]", total=100)
        sub_enum = SubdomainEnumerator(domain_name)
        recon_data['subdomains'] = await sub_enum.run()
        progress.update(task0, advance=100)

        # 1. WAF Detection
        task1 = progress.add_task("[red]WAF Detection...[/red]", total=100)
        waf_detector = WAFDetector(target_url)
        recon_data['waf'] = waf_detector.detect()
        progress.update(task1, advance=100)

        # 2. Tech Stack Detection
        task2 = progress.add_task("[yellow]Technology Stack Fingerprinting...[/yellow]", total=100)
        detector = TechDetector(target_url)
        recon_data['tech'] = detector.detect()
        progress.update(task2, advance=100)

        # 2b. Port Scanning (Real Tool: Nmap)
        task_port = progress.add_task("[magenta]Nmap Port Scanning (Real-Time)...[/magenta]", total=100)
        ps = PortScanner(domain_name)
        recon_data['ports'] = ps.scan()
        progress.update(task_port, advance=100)
        
        # 3. Header Audit
        task3 = progress.add_task("[blue]Header & SSL Auditor...[/blue]", total=100)
        auditor = HeaderAuditor(target_url)
        header_findings = auditor.audit()
        progress.update(task3, advance=100)
        for h in header_findings:
            if h['status'] == 'MISSING' or h['status'] == 'EXPOSED':
                all_findings.append({"module": "Headers", "detail": f"{h['header']} is {h['status'].lower()}", "severity": h['impact']})

        # 4. Sensitive File Scan
        task4 = progress.add_task("[red]Sensitive File Scan...[/red]", total=100)
        scanner = SensitiveFileScanner(target_url, "data/wordlists/sensitive_files.txt")
        file_findings = await scanner.scan()
        progress.update(task4, advance=100)
        for f in file_findings:
            all_findings.append({"module": "Data Leak", "detail": f"Exposed: {f['url']}", "severity": "CRITICAL" if f['status'] == 200 else "HIGH"})

        # 5. Cloud Leak Check
        task5 = progress.add_task("[blue]Cloud Leak Detector...[/blue]", total=100)
        cloud_detector = CloudLeakDetector(simple_name)
        cloud_findings = await cloud_detector.scan()
        progress.update(task5, advance=100)
        for c in cloud_findings:
            all_findings.append({"module": "Cloud", "detail": f"Bucket {c['status']}: {c['bucket']}", "severity": "CRITICAL" if c['status'] == "OPEN" else "INFO"})

        # 6. JS & XSS Analyzer
        task6 = progress.add_task("[yellow]JS Analyzer...[/yellow]", total=100)
        js_analyzer = JSAnalyzer(target_url)
        js_findings = js_analyzer.run()
        progress.update(task6, advance=100)
        for j in js_findings:
            all_findings.append({"module": "JS Secrets", "detail": f"Found {j['type']} in {os.path.basename(j['file'])}", "severity": "HIGH"})

        # 7. Compliance Mapping
        task7 = progress.add_task("[magenta]Mapping Compliance (NIST/ISO)...[/magenta]", total=100)
        mapper = ComplianceMapper(all_findings)
        all_findings = mapper.map_findings()
        progress.update(task7, advance=100)

    # --- Display Rich Recon Data ---
    recon_tree = Tree(f"[bold green]Recon Results: {target_url}[/bold green]")
    recon_tree.add(f"[bold red]WAF:[/bold red] {recon_data['waf']}")
    
    sub_branch = recon_tree.add(f"[bold cyan]Subdomains Found ({len(recon_data['subdomains'])})[/bold cyan]")
    for s in recon_data['subdomains'][:10]:
        sub_branch.add(f"[dim]{s}[/dim]")
    if len(recon_data['subdomains']) > 10:
        sub_branch.add("[dim]... and more[/dim]")

    tech_branch = recon_tree.add("[bold yellow]Detected Tech Stack[/bold yellow]")
    for cat, techs in recon_data.get('tech', {}).items():
        cat_branch = tech_branch.add(f"[bold]{cat}[/bold]")
        for t in techs:
            cat_branch.add(t)

    port_branch = recon_tree.add("[bold magenta]Open Ports (Nmap)[/bold magenta]")
    ports = recon_data.get('ports', [])
    if isinstance(ports, list):
        for p in ports:
            port_branch.add(f"[green]{p}[/green]")
    else:
        port_branch.add(f"[dim]{ports}[/dim]")
    
    console.print(recon_tree)
    console.print("\n" + "="*50 + "\n")

    # Display Results Table
    if all_findings:
        from rich import box
        table = Table(
            title="[bold green]☣ SECURITY BREACH ANALYSIS ☣[/bold green]", 
            border_style="bright_green", 
            show_header=True, 
            header_style="bold black on bright_green",
            box=box.SIMPLE
        )
        table.add_column("MODULE_ID", style="bright_cyan", width=12)
        table.add_column("BREACH_TYPE", style="bright_white", width=30)
        table.add_column("SECTOR_LOCATION", style="bright_yellow", width=42)
        table.add_column("THREAT", justify="center", width=12)

        for f in all_findings:
            sev_map = {
                "CRITICAL": "[bold black on bright_red] CRITICAL [/bold black on bright_red]",
                "HIGH": "[bold bright_red] HIGH [/bold bright_red]",
                "MEDIUM": "[bold yellow] MEDIUM [/bold yellow]",
                "LOW": "[bold cyan] LOW [/bold cyan]",
                "INFO": "[bold blue] INFO [/bold blue]"
            }
            sev_display = sev_map.get(f['severity'], f" {f['severity']} ")
            
            detail = f['detail']
            problem = detail
            location = "0xLOCAL_SRV"

            # Enhanced Leak Intelligence
            leak_intel = {
                ".env": "ENV_VARS (DB_CREDS/API_KEYS)",
                ".git": "VERSION_CONTROL_HISTORY (SOURCE_CODE)",
                ".htaccess": "SERVER_CONFIG (ACCESS_RULES)",
                ".htpasswd": "PASSWD_HASHES (AUTH_CREDENTIALS)",
                "config": "SYSTEM_CONFIG (DATABASE_LOGIN)",
                "backup": "ARCHIVE_DUMP (FULL_SITE_DATA)",
                "sql": "DATABASE_EXPORT (USER_DATA_LEAK)",
                "log": "SYSTEM_LOGS (SESSION_INFO_LEAK)"
            }
            
            if "Exposed: " in detail:
                path = detail.replace("Exposed: ", "")
                location = path
                problem = "> DATA_LEAK"
                # Match Intelligence
                for key, info in leak_intel.items():
                    if key in path.lower():
                        problem = f"> {info}"
                        break
            elif "Found " in detail and " in " in detail:
                problem = "> " + detail.split(" in ")[0].upper()
                location = detail.split(" in ")[1]
            elif "Bucket " in detail:
                problem = "> CLOUD_STORAGE_LEAK"
                location = detail.split(": ")[1]
            elif " is missing" in detail:
                problem = "> HEADER_VOID"
                location = detail.replace(" is missing", "")
            elif " is exposed" in detail:
                problem = "> SRV_FINGERPRINT"
                location = detail.replace(" is exposed", "")

            table.add_row(f['module'].upper(), problem, location, sev_display)
        
        console.print(table)
        
        # Generator Fixes
        console.print("\n[bold black on bright_cyan] ⚡ AUTO-HARDENING PROTOCOLS (PATCH_SCRIPTS) [/bold black on bright_cyan]")
        fix_gen = FixGenerator(all_findings)
        fixes = fix_gen.get_fixes()
        if fixes:
            for fix in fixes:
                console.print(f" [bold bright_green]>[/bold bright_green] {fix['issue']}: [bright_white]{fix['fix']}[/bright_white]")

        # Google Dorks Section
        console.print("\n[bold black on bright_yellow] 🔍 OSINT_DORK_VECTORS (GOOGLE_DB) [/bold black on bright_yellow]")
        dork_gen = DorkGenerator(domain_name)
        dorks = dork_gen.get_dorks()
        for d in dorks:
            console.print(f" [bold magenta]•[/bold bold magenta] {d['name']}: [dim underline]{d['query']}[/dim underline]")

        console.print(f"\n[bold green][+] Audit Complete! Results displayed above.[/bold green]")
    else:
        console.print("\n[bold green][+][/bold green] NO_VULNS_DETECTED_IN_SECTOR.")

    console.print("\n" + "─"*60)
    console.print("[bold black on bright_red] REAPERSCAN_V1 [/bold black on bright_red] [bold black on bright_white] CREATED_BY: SAJID_INAMDAR [/bold black on bright_white]")
    console.print("─"*60 + "\n")

def main():
    parser = argparse.ArgumentParser(description='ReaperScan Security Auditor')
    parser.add_argument('-u', '--url', help='Target URL (manual override)')
    parser.add_argument('--json', action='store_true', help='Export results to JSON (Not stored in folder)')
    
    args = parser.parse_args()

    try:
        # Always show banner first
        print_banner()
        console.print("[dim]  (Press [bold red]Ctrl+C[/bold red] at any time to abort the session)[/dim]\n")

        # Step 0: Dependency Check
        check_requirements()
        
        # Target URL input with Live checking
        while True:
            url_prompt = "[bold green]reaper[/bold green]@[bold red]scan[/bold red]:[blue]~[/blue]$ [white]Enter target website[/white]"
            url = Prompt.ask(url_prompt, default="google.com")

            if not url.startswith('http'):
                url = 'https://' + url

            with console.status(f"[bold cyan]Verifying target: {url}...[/bold cyan]"):
                if is_url_live(url):
                    break
                else:
                    console.print(f"[bold red][!] Target {url} is DOWN or Unreachable.[/bold red]")
                    console.print("[yellow]Please enter a live website URL.[/yellow]\n")

        # Consent Check
        console.print(f"\n[bold yellow][!] LEGAL DISCLAIMER:[/bold yellow]")
        console.print(f"I confirm that I have explicit permission to scan [bold green]{url}[/bold green].")
        console.print(f"I am authorized to perform security auditing on this target.\n")
        
        if not Confirm.ask("[bold red]Proceed with Audit?[/bold red]", default=True):
            console.print("\n[bold red][!] Scan aborted by user.[/bold red]")
            sys.exit(0)

        asyncio.run(run_audit(url, export_json=args.json))

    except KeyboardInterrupt:
        console.print("\n\n[bold red][!] SESSION_TERMINATED: Ctrl+C detected. ReaperScan is shutting down...[/bold red]")
        sys.exit(0)
    except Exception as e:
        console.print(f"\n[bold red][!] Critical Error: {e}[/bold red]")

if __name__ == '__main__':
    main()
