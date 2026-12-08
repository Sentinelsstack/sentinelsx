"""Generate the SentinelsX User Guide PDF (docs/SentinelsX_User_Guide.pdf).

Reproducible build:  python docs/generate_user_guide.py

The content below is derived from the actual CLI help texts (dumped with
``python -m sentinelsx.cli.main <cmd> --help``) and the web console
implementation (sentinelsx/web/server.py) - keep both in sync when flags
change.
"""

from __future__ import annotations

from datetime import date
from pathlib import Path

from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER, TA_LEFT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.lib.utils import ImageReader
from reportlab.platypus import (
    BaseDocTemplate,
    Flowable,
    Frame,
    Image,
    KeepTogether,
    PageBreak,
    PageTemplate,
    Paragraph,
    Spacer,
    Table,
    TableStyle,
)
from reportlab.platypus.tableofcontents import TableOfContents

VERSION = "0.1.0"
OUT = Path(__file__).resolve().parent / "SentinelsX_User_Guide.pdf"


def _find_logo() -> Path | None:
    """Locate the SentinelStack logo in docs/ (any common image format)."""
    docs = Path(__file__).resolve().parent
    for hit in sorted(docs.glob("*logo*")):
        if hit.suffix.lower() in {".png", ".jpg", ".jpeg", ".webp", ".gif"}:
            return hit
    return None

ACCENT = colors.HexColor("#0f172a")
ACCENT_MID = colors.HexColor("#334155")

_styles = getSampleStyleSheet()
S = {
    "title": ParagraphStyle(
        "GTitle", parent=_styles["Title"], fontName="Helvetica-Bold",
        fontSize=30, leading=36, textColor=ACCENT, alignment=TA_CENTER,
    ),
    "subtitle": ParagraphStyle(
        "GSub", parent=_styles["Title"], fontName="Helvetica",
        fontSize=15, leading=20, textColor=ACCENT_MID, alignment=TA_CENTER,
    ),
    "covermeta": ParagraphStyle(
        "GMeta", parent=_styles["Normal"], fontName="Helvetica",
        fontSize=11, leading=16, textColor=ACCENT_MID, alignment=TA_CENTER,
    ),
    "brand": ParagraphStyle(
        "GBrand", parent=_styles["Normal"], fontName="Helvetica-BoldOblique",
        fontSize=12.5, leading=17, textColor=colors.HexColor("#2563eb"),
        alignment=TA_CENTER,
    ),
    "warn": ParagraphStyle(
        "GWarn", parent=_styles["Normal"], fontName="Helvetica-Bold",
        fontSize=12, leading=17, textColor=colors.HexColor("#b91c1c"),
        alignment=TA_CENTER, spaceBefore=18, spaceAfter=6,
    ),
    "h1": ParagraphStyle(
        "GH1", parent=_styles["Heading1"], fontName="Helvetica-Bold",
        fontSize=17, leading=21, textColor=ACCENT, spaceBefore=14, spaceAfter=8,
    ),
    "h2": ParagraphStyle(
        "GH2", parent=_styles["Heading2"], fontName="Helvetica-Bold",
        fontSize=13, leading=17, textColor=ACCENT_MID, spaceBefore=10, spaceAfter=5,
    ),
    "body": ParagraphStyle(
        "GBody", parent=_styles["BodyText"], fontName="Helvetica",
        fontSize=9.7, leading=13.7, alignment=TA_LEFT, spaceAfter=5,
    ),
    "bullet": ParagraphStyle(
        "GBullet", parent=_styles["BodyText"], fontName="Helvetica",
        fontSize=9.7, leading=13.7, leftIndent=14, bulletIndent=4, spaceAfter=3,
    ),
    "code": ParagraphStyle(
        "GCode", parent=_styles["Normal"], fontName="Courier",
        fontSize=8.6, leading=12, textColor=colors.HexColor("#0f172a"),
        backColor=colors.HexColor("#f1f5f9"),
        borderPadding=(5, 7, 5, 7), spaceBefore=4, spaceAfter=7,
    ),
    "cell": ParagraphStyle(
        "GCell", parent=_styles["Normal"], fontName="Helvetica",
        fontSize=8.6, leading=11.5,
    ),
    "cellhead": ParagraphStyle(
        "GCellHead", parent=_styles["Normal"], fontName="Helvetica-Bold",
        fontSize=8.8, leading=11.5, textColor=colors.white,
    ),
    "toch1": ParagraphStyle(
        "TocH1", parent=_styles["Normal"], fontName="Helvetica-Bold",
        fontSize=10.5, leading=15, textColor=ACCENT, leftIndent=0,
    ),
    "toch2": ParagraphStyle(
        "TocH2", parent=_styles["Normal"], fontName="Helvetica",
        fontSize=9.5, leading=13.5, textColor=ACCENT_MID, leftIndent=16,
    ),
}


# -- flowables -----------------------------------------------------------------------


class Heading(Flowable):
    """A bookmarked heading that also feeds the auto table of contents."""

    def __init__(self, text: str, level: int, style_key: str):
        super().__init__()
        self.text = text
        self.level = level
        self.style_key = style_key
        self._para = Paragraph(text, S[style_key])

    def wrap(self, availWidth, availHeight):
        return self._para.wrap(availWidth, availHeight)

    def draw(self):
        self._para.drawOn(self.canv, 0, 0)

    def drawOn(self, canvas, x, y, _sW=0):
        key = f"gh_{self.level}_{hash((self.text, self.level))}"
        canvas.bookmarkPage(key)
        self.canv.addOutlineEntry(
            self.text, key, level=self.level - 1, closed=(self.level > 1)
        )
        self._guide_notify = (self.level, self.text, key)
        super().drawOn(canvas, x, y, _sW)


def h1(text: str) -> Heading:
    return Heading(text, 1, "h1")


def h2(text: str) -> Heading:
    return Heading(text, 2, "h2")


def p(text: str):
    return Paragraph(text, S["body"])


def bullets(items: list[str]):
    return [Paragraph(f"&bull;&nbsp;&nbsp;{it}", S["bullet"]) for it in items]


def code(text: str):
    text = text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    return Spacer(1, 1) if not text.strip() else Paragraph(text.replace("\n", "<br/>"), S["code"])


def table(headers: list[str], rows: list[list[str]], widths=None):
    data = [[Paragraph(h, S["cellhead"]) for h in headers]]
    for row in rows:
        data.append([Paragraph(str(c), S["cell"]) for c in row])
    t = Table(data, colWidths=widths, repeatRows=1)
    t.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), ACCENT_MID),
                ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#cbd5e1")),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f8fafc")]),
                ("TOPPADDING", (0, 0), (-1, -1), 3),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
                ("LEFTPADDING", (0, 0), (-1, -1), 5),
                ("RIGHTPADDING", (0, 0), (-1, -1), 5),
            ]
        )
    )
    return t


def cmd_ref(name: str, purpose: str, usage: str, flags: list[list[str]], examples: list[str], note: str = ""):
    """One command reference block: heading, purpose, flag table, examples."""
    flows = [h2(f"{name}"), p(purpose)]
    if note:
        flows.append(p(f"<b>Note:</b> {note}"))
    flows.append(table(["Flag", "Meaning"], flags, widths=[62 * mm, None]))
    flows.append(Spacer(1, 3))
    flows += [code(e) for e in examples]
    flows.append(Spacer(1, 5))
    return KeepTogether(flows) if len(flows) < 4 else flows


def _flatten(items):
    """Platypus stories must be flat flowables (multiBuild does not nest)."""
    out = []
    for it in items:
        if isinstance(it, (list, tuple)):
            out.extend(_flatten(it))
        else:
            out.append(it)
    return out


def build() -> Path:
    """Render the full guide and return the PDF path."""
    story: list = []

    # ---------------------------------------------------------------- cover
    story += [Spacer(1, 14 * mm)]
    logo = _find_logo()
    if logo is not None:
        img = ImageReader(str(logo))
        iw, ih = img.getSize()
        side = 72 * mm
        story += [Image(str(logo), width=side, height=side * ih / iw, hAlign="CENTER")]
        story += [Spacer(1, 10 * mm)]
    story += [
        Paragraph("SentinelsX", S["title"]),
        Paragraph("User Guide &mdash; Command Line and Web Console", S["subtitle"]),
        Spacer(1, 6 * mm),
        Paragraph("a SentinelStack product", S["brand"]),
        Spacer(1, 10 * mm),
        Paragraph(f"Version {VERSION} &middot; {date.today().isoformat()}", S["covermeta"]),
        Paragraph("Penetration-testing framework: reconnaissance, scanning, exploitation, defense, reporting", S["covermeta"]),
        Spacer(1, 30 * mm),
        Paragraph("AUTHORIZED USE ONLY &mdash; run SentinelsX only against systems you own or are explicitly authorised to test.", S["warn"]),
        PageBreak(),
    ]

    # ------------------------------------------------------------------- toc
    story += [
        Paragraph("Table of Contents", S["h1"]),
        None,  # placeholder replaced below
    ]
    toc = TableOfContents()
    toc.levelStyles = [S["toch1"], S["toch2"]]
    story[-1] = toc

    # ------------------------------------------------------ 1. introduction
    story += [
        h1("1. About SentinelsX"),
        p(
            "SentinelsX is a modular, offline-first penetration-testing framework. "
            "One Python package provides reconnaissance, port scanning with service/OS "
            "fingerprinting, offline CVE correlation, web-application testing, credential "
            "auditing, exploit and payload tooling, defensive analysis, and reporting - through "
            "three consistent front-ends: the <b>command line</b>, an <b>interactive REPL</b>, and a "
            "<b>web console</b>."
        ),
        p("Headline capabilities:"),
        *bullets(
            [
                "Native port scanning (connect/SYN/ACK/UDP) without the nmap binary, plus optional nmap delegation; resumable scans with progress checkpoints.",
                "Offline CVE correlation against a curated map (no cloud dependency).",
                "Recon with subdomain enumeration, DNS hygiene checks (SPF/DMARC/DNSSEC/DNSBL), WHOIS and technology fingerprinting.",
                "Web-app assessment: crawler, XSS/SQLi probes (error-based, boolean differential and time-based blind, on query params and form fields), NoSQL operator injection (with auth-bypass detection), LFI, open redirect, security headers, directory enumeration, WAF fingerprinting.",
                "Findings spine: every module maps results to canonical findings, persisted with run ids for baseline diffing and CI gating (SARIF 2.1.0 output).",
                "Engagement scope control: YAML scope files, signed tamper-evident engagements, and a hardened mode that refuses unsauthorised or unsigned runs.",
                "Interactive REPL and a browser console with JWT login, RBAC and CSRF protection.",
                "Plugin API letting external Python modules subscribe to framework events.",
            ]
        ),
        h2("1.1 Safety and threat model"),
        p(
            "SentinelsX enforces <b>authorisation</b> (scope checks, signed engagements) and "
            "<b>tamper-evidence</b> (an HMAC-chained audit log; signed engagement files). It does not "
            "defend against a local attacker with full disk access - keys live in the local encrypted "
            "vault by design. Run it on systems you control, and keep the web console bound to "
            "localhost unless you deliberately expose it with HTTPS and authentication."
        ),
        h2("1.2 Installation"),
        code(
            "python -m pip install -e C:\\xampp\\htdocs\\StrikeX   # or your checkout path\n"
            "sentinelsx --version          # short form once installed\n"
            "python -m sentinelsx.cli.main --version   # works without installation"
        ),
        p(
            "Extra runtime components: <b>scapy</b> (SYN/ICMP/traceroute; Npcap on Windows), the "
            "<b>nmap binary</b> (optional --use-nmap), <b>PySocks</b> (SOCKS proxies), <b>Flask</b> "
            "(web console) and <b>msfvenom</b> (optional exotic payload formats)."
        ),
        h2("1.3 Conventions used in this guide"),
        *bullets(
            [
                "<font name='Courier'>sentinelsx</font> is the console command; substitute <font name='Courier'>python -m sentinelsx.cli.main</font> when not installed.",
                "Almost every command accepts <font name='Courier'>--json</font> for machine-readable output and <font name='Courier'>--help</font> for its own reference.",
                "Exit codes: 0 = success, 1 = error, 2 = usage error or unauthorised target (scope refusal), 130 = interrupted (resume hint printed).",
                "Target arguments accept an IP, hostname, CIDR, or a full URL (scheme/path stripped; an explicit URL port is merged into the port spec).",
            ]
        ),
    ]

    # --------------------------------------------------------------- 2. repl
    story += [
        h1("2. The interactive REPL"),
        p(
            "Run <font name='Courier'>sentinelsx repl</font> for a persistent session in which every "
            "line is executed exactly like a CLI command - same flags, scope checks and exit codes. "
            "Your bash history becomes muscle memory; per-line errors never end the session."
        ),
        code(
            "sentinelsx repl\n"
            "sx> recon --target example.com --dns --dns-security\n"
            "sx> scan --target 10.0.0.5 --ports 1-1000 --version-detect\n"
            "sx> findings --summary\n"
            "sx> exit"
        ),
        table(
            ["Built-in", "Behavior"],
            [
                ["exit / quit / q", "Leave the REPL"],
                ["help / ?", "Show the top-level command help"],
                ["!cmd", "Run a raw console command, e.g. <font name='Courier'>!dir</font>"],
                ["blank / #comment", "Ignored"],
            ],
            widths=[48 * mm, None],
        ),
        p("One-shot and scriptable: <font name='Courier'>sentinelsx repl -e \"scan --target 127.0.0.1\"</font> "
           "(repeatable <font name='Courier'>-e</font>), or pipe lines into <font name='Courier'>repl</font>."),
    ]

    # ------------------------------------------------------------ 3. commands
    story += [
        h1("3. CLI command reference"),
        p(
            "Every command supports <font name='Courier'>--json</font> (raw JSON) unless noted. "
            "Flags marked <i>(opt-in)</i> exist but are only enforced when you pass them."
        ),
        cmd_ref(
            "scan",
            "Port scanning with service/version detection, OS fingerprinting, service probes and traceroute.",
            "sentinelsx scan --target T [options]",
            [
                ["--target T", "IP, hostname, CIDR or URL (see 1.3)"],
                ["--ports SPEC", "Port spec: 1-1000, 22,80,443, ranges mixed (default 1-1000)"],
                ["--scan-type TYPE", "connect (no privileges), syn, ack, udp"],
                ["--timeout SEC", "Per-probe timeout"],
                ["--version-detect", "Banner grabbing + protocol service probes"],
                ["--scripts PROBES", "Native probes: default or http,ssh,redis,mysql,vnc,... (NSE with nmap)"],
                ["--os-fingerprint", "Heuristic OS guess from SYN-ACK TTL/window"],
                ["--timing 0-5", "Rate/parallelism template (native and nmap)"],
                ["--traceroute", "Hop path to the target (scapy)"],
                ["--discover", "Host-discovery sweep instead of port scan (IP/CIDR/hostname)"],
                ["--use-nmap", "Delegate to the nmap binary; enables --aggressive/--decoys"],
                ["--no-persist", "Do not write to the findings database"],
                ["--scope PATH", "Engagement scope (opt-in)"],
                ["--resume TOKEN|latest", "Resume an interrupted scan checkpoint"],
                ["--chunk-size N", "Ports per checkpoint when resuming (default 2000)"],
                ["--cve", "Offline CVE correlation of captured banners (persists findings)"],
                ["--json", "Raw JSON output"],
            ],
            [
                "sentinelsx scan --target 10.0.0.5 --ports 1-1000 --version-detect --os-fingerprint --timing 3\n"
                "sentinelsx scan --target https://myedu.unizik.edu.ng/ --ports 80,443 --cve\n"
                "sentinelsx scan --target 192.168.1.0/24 --discover --timing 0\n"
                "# interrupted long scan: Ctrl+C prints a token, then:\n"
                "sentinelsx scan --target 10.0.0.5 --ports 1-65535 --resume latest"
            ],
        ),
        cmd_ref(
            "recon",
            "Reconnaissance: subdomain enumeration, DNS records, WHOIS, zone-transfer attempts, technology fingerprinting and DNS hygiene.",
            "sentinelsx recon --target T [options]",
            [
                ["--passive", "Passive subdomain enumeration (crt.sh/HackerTarget)"],
                ["--active", "Active subdomain brute force (wordlist DNS)"],
                ["--zone-transfer", "Attempt DNS zone transfer (AXFR)"],
                ["--dns", "Resolve A/AAAA/MX/NS/TXT/SOA/CNAME"],
                ["--whois", "WHOIS registration data"],
                ["--tech URL", "Fingerprint technologies at a URL"],
                ["--wordlist PATH", "Custom wordlist for --active"],
                ["--dns-security", "SPF/DMARC policy, DNSSEC presence, DNSBL reputation"],
                ["--proxy URL", "HTTP/SOCKS proxy for module lookups"],
                ["--save", "Persist findings (zone transfer, technologies, DNS security)"],
                ["--scope PATH", "Engagement scope (opt-in)"],
            ],
            [
                "sentinelsx recon --target example.com --passive --dns --whois\n"
                "sentinelsx recon --target example.com --dns-security --save\n"
                "sentinelsx recon --target https://example.com/ --tech https://example.com --proxy http://127.0.0.1:8080"
            ],
        ),
        cmd_ref(
            "webapp",
            "Web application assessment: crawl, vulnerability probes, directory enumeration, WAF fingerprinting.",
            "sentinelsx webapp --target http://host:8080 [options]",
            [
                ["--crawl / --max-pages N", "Crawl pages/forms with a page cap"],
                ["--scan / --no-scan", "Vulnerability probes: reflected XSS, SQLi (error-based, boolean differential, time-based blind), NoSQL operator injection (incl. auth bypass), LFI, open redirect, headers - on by default"],
                ["--dirs", "Directory/file enumeration"],
                ["--wordlist PATH / --extensions .php,.bak", "Directory enumeration tuning"],
                ["--delay SEC", "Politeness delay between requests"],
                ["--allow-subdomains", "Follow links to subdomains too"],
                ["--waf", "Fingerprint a WAF"],
                ["--proxy URL", "HTTP/SOCKS proxy for all web requests"],
                ["--save", "Persist findings"],
                ["--scope PATH", "Engagement scope (opt-in)"],
            ],
            [
                "sentinelsx webapp --target http://127.0.0.1:8080 --crawl --dirs --waf --save\n"
                "sentinelsx webapp --target https://example.com --crawl --max-pages 50 --proxy socks5://127.0.0.1:1080"
            ],
        ),
        cmd_ref(
            "exploit",
            "Built-in exploit database: list/search/run against a target.",
            "sentinelsx exploit [options]",
            [
                ["--list / --search QUERY", "List or search exploits (name/CVE/description)"],
                ["--target T", "Target IP or hostname"],
                ["--exploit NAME", "Exploit to run"],
                ["--option KEY=VALUE", "Override an exploit option (repeatable)"],
                ["--reverse-shell", "Spawn a reverse shell via the injection exploit"],
                ["--lhost/--lport", "Callback listener address/port"],
                ["--user NAME", "Audit-log attribution"],
            ],
            [
                "sentinelsx exploit --list\n"
                "sentinelsx exploit --search shellshock\n"
                "sentinelsx exploit --target 10.0.0.5 --exploit shellshock --option path=/cgi-bin/test"
            ],
        ),
        cmd_ref(
            "payload",
            "Payload generation: native scripts (powershell/python/bash) and msfvenom delegation.",
            "sentinelsx payload -p TYPE --lhost H --lport P [options]",
            [
                ["-p/--payload TYPE", "e.g. windows/powershell_reverse_tcp (see --list)"],
                ["--lhost/--lport", "Callback address and port"],
                ["-f/--format FMT", "ps1/py/sh/bin natively; exe/dll/elf/apk via msfvenom"],
                ["-e/--encoder / -i ITER", "Encoder (sentinelsx/base64|xor|chr) and layers"],
                ["-o/--output", "Output file (default data/payloads/)"],
            ],
            [
                "sentinelsx payload --list\n"
                "sentinelsx payload -p windows/powershell_reverse_tcp --lhost 10.0.0.9 --lport 4444 -f ps1 -e sentinelsx/xor -i 2"
            ],
        ),
        cmd_ref(
            "handler",
            "Multi-handler console that accepts reverse-shell callbacks and logs every session event (Ctrl+C to stop).",
            "sentinelsx handler --lhost 0.0.0.0 --lport 4444",
            [
                ["--lhost/--lport", "Listen address and port"],
                ["--duration SEC", "Auto-stop after N seconds (default: run until Ctrl+C)"],
            ],
            ["sentinelsx handler --lhost 0.0.0.0 --lport 4444"],
        ),
        cmd_ref(
            "password",
            "Password auditing: offline hash cracking, online brute force, wordlists and candidate generation.",
            "sentinelsx password ACTION [options]  - actions: crack | brute | lists | generate",
            [
                ["crack --hash HASH --wordlist W", "Crack a hash (md5..sha512, bcrypt auto-detected); --hash-file for many"],
                ["crack --mutations", "Also try leet/digit mutations"],
                ["brute --target T --service S", "http-basic, http-form, ssh or tcp; --username repeatable; --ssl, --path for HTTP"],
                ["brute --proxy URL", "HTTP/SOCKS proxy for HTTP service checks"],
                ["brute --max-workers N / --delay SEC", "Parallelism vs politeness"],
                ["generate --word W", "Candidate mutations (years, suffixes, leet; --no-* to tune)"],
                ["--save", "Persist results - usernames or hash prefixes only, never passwords"],
                ["--scope PATH", "Scope enforcement (brute)"],
            ],
            [
                "sentinelsx password crack --hash 5f4dcc3b... --algorithm md5 --wordlist 10k --mutations\n"
                "sentinelsx password brute --target 10.0.0.5 --service http-form --path /login --username admin\n"
                "sentinelsx password generate --word CompanyName --output candidates.txt"
            ],
        ),
        cmd_ref(
            "transform",
            "Data transformation pipeline (encoder/decoder chains) - the classic Burp-style decoder, scriptable.",
            "sentinelsx transform \"text\" [--recipe ops] / --input-file PATH",
            [
                ["--recipe OPS", "Comma-separated operations, e.g. from_base64,to_hex"],
                ["--recipe-file PATH", "A saved recipe JSON"],
                ["--list", "List all available operations"],
            ],
            [
                "sentinelsx transform \"SGVsbG8=\" --recipe from_base64,to_hex\n"
                "sentinelsx transform --input-file payload.bin --list"
            ],
        ),
        cmd_ref(
            "defensive",
            "Defensive analysis: hardening assessment of scan data, log analysis, IOC detection.",
            "sentinelsx defensive --action X [options]",
            [
                ["assess --scan-result PATH", "Assess a scan result JSON for weaknesses (--persist via --save)"],
                ["harden --scan-result PATH", "Concrete hardening recommendations"],
                ["analyze-log --log-file PATH", "Suspicious-activity analysis of a log file"],
                ["detect --data TEXT", "Scan free text for malicious indicators"],
            ],
            [
                "sentinelsx defensive --action assess --scan-result scan.json --save\n"
                "sentinelsx defensive --action analyze-log --log-file auth.log"
            ],
        ),
        cmd_ref(
            "findings",
            "Query and triage the canonical findings table written by every module (with --save, and automatically by scan).",
            "sentinelsx findings [filters]   |   sentinelsx findings --id UUID --set-status STATUS",
            [
                ["--summary", "Per-severity/per-module summary"],
                ["--severity S", "info..critical"],
                ["--module M / --category C", "scan|recon|webapp|password|defensive|..."],
                ["--status S / --confidence C / --tag T", "Workflow filters (new..closed, confirmed/possible, label)"],
                ["--target PREFIX", "Filter by target prefix"],
                ["--assignee A", "Filter by the current assignee (exact)"],
                ["--run ID", "Only findings produced by this run (see runs)"],
                ["--limit N / --json", "Row cap / raw JSON"],
                ["--export PATH / --format FMT", "Write the selection as jsonl (full records), csv (stable columns) or sarif (CI-ready)"],
                ["--id UUID | --all", "Selection for the triage actions below"],
                ["--set-status S", "Move the selection through the legal transitions"],
                ["--add-tag T / --remove-tag T", "Label findings (repeatable)"],
                ["--assign OP / --unassign", "Set or clear the assignee"],
                ["--note TEXT", "Audited justification for the change (max 2000 chars)"],
            ],
            [
                "sentinelsx findings --summary\n"
                "sentinelsx findings --severity high --module scan --limit 20\n"
                "sentinelsx findings --id 4f2c... --set-status confirmed --add-tag sqli --note 'reproduced'\n"
                "sentinelsx findings --all --target 10.0.0.5 --assign alice\n"
                "sentinelsx findings --assignee alice\n"
                "sentinelsx findings --run 42 --summary\n"
                "sentinelsx findings --status confirmed --export audit.csv --format csv\n"
                "sentinelsx findings --severity high --export ci.sarif --format sarif"
            ],
        ),
        cmd_ref(
            "runs",
            "List the shared run ledger: every module that persisted findings, including clean runs with zero findings.",
            "sentinelsx runs [filters]",
            [
                ["--module M", "Only runs from this module"],
                ["--target PREFIX", "Filter by target prefix"],
                ["--status S", "running|finished|failed"],
                ["--limit N / --offset N", "Paging (default 50)"],
                ["--json", "Machine-readable output"],
            ],
            [
                "sentinelsx runs --limit 20\n"
                "sentinelsx runs --module webapp --status failed --json\n"
                "sentinelsx findings --run 42"
            ],
        ),
        cmd_ref(
            "workflow",
            "List, validate, show or execute multi-step workflow profiles (recon -> scan -> webapp -> defensive -> report).",
            "sentinelsx workflow ACTION [options]",
            [
                ["list", "Every built-in and data/profiles profile with validation status"],
                ["show", "Print one profile as YAML (--profile NAME or --file PATH)"],
                ["validate", "Check steps and parameters without running anything (exit 2 when invalid)"],
                ["run", "Execute the workflow and record one workflow run"],
                ["--target HOST", "Override the target of every target-taking step"],
                ["--scope PATH", "Engagement scope YAML; checked for every target before the first step"],
                ["--persist", "Save each step's findings (default: off for manual runs)"],
                ["--json", "Machine-readable output"],
            ],
            [
                "sentinelsx workflow list\n"
                "sentinelsx workflow validate --profile full-assessment\n"
                "sentinelsx workflow run --profile full-assessment --target 10.0.0.5 --scope scope.yaml\n"
                "sentinelsx workflow run --file nightly.yaml --persist --json"
            ],
            note="a scheduled workflow persists findings by default; a manual run only does so with --persist.",
        ),
        cmd_ref(
            "schedule",
            "Manage persisted recurring workflows: create, inspect, pause, run now, or host the scheduler daemon.",
            "sentinelsx schedule ACTION [options]",
            [
                ["list / show", "List schedules or inspect one (--id ID; --json)"],
                ["add", "Create a schedule from --profile/--file with --daily HH:MM or --interval MINUTES"],
                ["--name NAME", "Stable schedule name (default: workflow name; 1-64 safe characters)"],
                ["--target HOST / --scope PATH", "Target override and engagement scope stored with the schedule"],
                ["--no-persist / --disabled", "Create without saving findings / start paused"],
                ["remove / enable / disable", "Delete a schedule or toggle it (--id ID)"],
                ["run", "Execute a schedule immediately, even when paused (--id ID)"],
                ["daemon", "Run enabled schedules until Ctrl+C (exit 130)"],
            ],
            [
                "sentinelsx schedule add --profile full-assessment --daily 02:30 --target 10.0.0.5\n"
                "sentinelsx schedule add --file nightly.yaml --interval 360 --name nightly --scope scope.yaml\n"
                "sentinelsx schedule list --json\n"
                "sentinelsx schedule run --id 3\n"
                "sentinelsx schedule daemon"
            ],
            note="schedules are stored in the database (schema v9) and survive restarts; each stores a validated workflow snapshot.",
        ),
        cmd_ref(
            "targets",
            "Curate the persisted target/asset inventory: add hosts, tags, criticality, lifecycle status and an owner, then list rollups, review coverage/freshness and trends, or import/export the list.",
            "sentinelsx targets ACTION [options]",
            [
                ["list", "Inventory rows with open/total findings, runs and last run; filter by --status/--criticality/--tag/--search"],
                ["summary", "Coverage, freshness, open findings and the riskiest assets (--json for pipelines)"],
                ["stale", "Assets due for a scan: last run older than --days (default 30) or never scanned"],
                ["trend --id ID", "Per-run finding counts with new/resolved deltas for one asset (--limit N)"],
                ["changes --id ID", "Named new/resolved findings between the two latest runs (--limit N)"],
                ["drift", "Portfolio-wide ranked changes between each asset's latest two runs (--include-retired/--include-unchanged)"],
                ["show", "One row and its full rollup (--id ID or --host HOST)"],
                ["add HOST", "Create a row from a host, IP or URL (stored as the bare host)"],
                ["update --id ID", "Change --name/--ip/--description/--tag/--criticality/--status/--owner"],
                ["remove --id ID", "Delete the row; its runs are detached and its findings are kept"],
                ["import PATH / export PATH", "Upsert CSV/JSON assets or write the inventory (--format auto|csv|json)"],
                ["--clear-tags / --clear-owner", "Clear labels/ownership during an update"],
                ["--json", "Machine-readable output"],
            ],
            [
                "sentinelsx targets summary --json\n"
                "sentinelsx targets stale --days 30\n"
                "sentinelsx targets trend --id 3 --limit 10\n"
                "sentinelsx targets changes --id 3\n"
                "sentinelsx targets drift --limit 20\n"
                "sentinelsx targets list --status active --criticality high\n"
                "sentinelsx targets add https://app.example.com --tag prod --tag pci --owner alice\n"
                "sentinelsx targets update --id 3 --status retired --clear-owner\n"
                "sentinelsx targets show --host 10.0.0.5 --json\n"
                "sentinelsx targets import assets.csv && sentinelsx targets export assets.json"
            ],
            note="tags are lower-cased and de-duplicated; deleting a target never deletes findings; trend, changes, drift and scan-due views use exact-host matching.",
        ),
        cmd_ref(
            "notify",
            "POST high-signal findings to an http(s) webhook for cron/CI alerting. Evidence and raw module payloads are never included.",
            "sentinelsx notify --webhook URL [options]",
            [
                ["--webhook URL", "Endpoint (default: notifications.webhook_url)"],
                ["--min-severity S", "Include S and worse (default: high)"],
                ["--status S", "Only this workflow state (default: skip dismissed)"],
                ["--module M / --target PREFIX", "Narrow the corpus"],
                ["--limit N / --timeout S", "Cap findings (100) / request timeout"],
                ["--dry-run", "Print the exact JSON payload; send nothing"],
                ["--json", "Machine-readable result"],
            ],
            [
                "sentinelsx notify --webhook https://alerts.example/hook --min-severity critical\n"
                "sentinelsx notify --dry-run --min-severity high\n"
                "sentinelsx notify --webhook https://alerts.example/hook --status confirmed"
            ],
            note="triaged-away findings are skipped unless --status names the state.",
        ),
        cmd_ref(
            "diff",
            "Baseline diffing - either the two most recent persisted runs of a target, or two report files.",
            "sentinelsx diff --target T   |   sentinelsx diff --old A.json --new B.json",
            [
                ["--target T", "Run-diff: new/resolved findings between the last two runs"],
                ["--old A.json --new B.json", "Report-diff: hosts/ports gained/lost, findings NEW/RESOLVED/CHANGED"],
                ["--fail-on SEV", "CI gating: exit 2 when a NEW finding reaches this severity"],
                ["--include-triaged", "Also gate on findings an operator already triaged away"],
                ["--json", "Machine-readable output (includes the gate verdict)"],
            ],
            [
                "sentinelsx diff --target 10.0.0.5 --fail-on high\n"
                "sentinelsx diff --old week1.json --new week2.json --fail-on high"
            ],
            note="report mode also fails on severity escalations (low -> high).",
        ),
        cmd_ref(
            "ci",
            "Continuous-integration gate: convert a results JSON into findings, summarise, optionally emit SARIF and gate the pipeline.",
            "sentinelsx ci --input results.json [options]",
            [
                ["--module M", "adapter: auto,scan,webapp,defensive,recon,password"],
                ["--fail-on SEV", "Threshold to fail (exit 1); default high"],
                ["--respect-triage", "Exclude findings whose persisted fingerprint was triaged away"],
                ["--format FMT", "table, json or sarif (SARIF 2.1.0 needs --output)"],
                ["--output PATH", "Write formatted output to a file"],
            ],
            [
                "sentinelsx ci --input scan.json --fail-on high --format sarif --output scan.sarif\n"
                "sentinelsx ci --input webapp.json --module webapp --format json"
            ],
        ),
        cmd_ref(
            "scope",
            "Engagement scope management: authorisation lists plus tamper-evident signing.",
            "sentinelsx scope check|template|sign|verify [options]",
            [
                ["check --target T --scope S", "Check targets against a scope YAML (exit 2 = not in scope)"],
                ["template", "Write a starter scope YAML"],
                ["sign --file S --operator NAME --days N --out E", "Sign scope into an engagement (.sx)"],
                ["verify --file E", "Verify a signed engagement (detects edits)"],
            ],
            [
                "sentinelsx scope template > scope.yaml\n"
                "sentinelsx scope check --target 10.0.0.5 --scope scope.yaml\n"
                "sentinelsx scope sign --file scope.yaml --operator alice --days 14 --out scope.sx\n"
                "sentinelsx scope verify --file scope.sx"
            ],
        ),
        cmd_ref(
            "topology",
            "Render an attack-surface topology graph (mermaid, graphviz DOT or JSON) and export it.",
            "sentinelsx topology --input data.json [--format F] [--output PATH]",
            [
                ["--format F", "mermaid (default), dot, json"],
                ["--output PATH", "File instead of stdout"],
            ],
            ["sentinelsx topology --input scan.json --format dot --output topo.dot"],
        ),
        cmd_ref(
            "config",
            "Inspect, validate and trace the layered configuration (defaults, installed file, user file, project sentinelsx.yaml, SENTINELSX__a__b environment overrides, --config PATH).",
            "sentinelsx config [show|sources|check|path] [--key DOTTED.KEY] [--json]",
            [
                ["show", "Effective values after the merge"],
                ["sources", "Which layer supplied how many keys"],
                ["check", "Validate types and report unknown keys (exit 1 on errors)"],
                ["path", "Files/layers that would be read"],
                ["--key K", "Print a single setting (exit 1 when unset)"],
            ],
            [
                "sentinelsx config check\n"
                "sentinelsx config show --key network.scan.max_workers\n"
                "sentinelsx config sources --json"
            ],
        ),
        cmd_ref(
            "plugins",
            "List plugins and their event subscriptions (plugin API v2: PLUGIN_META + setup(api); events after_scan/after_recon/after_webapp/after_password/after_defensive).",
            "sentinelsx plugins [--dir PATH] [--json] [--check]",
            [
                ["--dir PATH", "Override the plugin directory (default bundled plugins/, or SENTINELSX_PLUGIN_DIR)"],
                ["--check", "Exit 1 when any plugin failed to load (CI gate)"],
                ["--json", "Names, versions, API version, events, config keys, errors"],
            ],
            ["sentinelsx plugins --json", "sentinelsx plugins --check"],
        ),
        cmd_ref(
            "report",
            "Render a report from data JSON, or straight from the persisted findings table.",
            "sentinelsx report (--input data.json | --from-db) --format F --output out",
            [
                ["--format F", "json, html (self-contained incl. severity chart and topology graph) or pdf"],
                ["--input/--output", "Data JSON in; formatted report out"],
                ["--from-db", "Query persisted findings (honours --target/--module/--severity/--status/--tag/--limit)"],
                ["--include-triaged", "Keep false_positive/accepted/closed findings (default: excluded)"],
                ["--title T", "Report title for a --from-db report"],
                ["--inventory", "Add the asset-inventory coverage section to a --from-db report"],
            ],
            [
                "sentinelsx report --input scan.json --format html --output report.html\n"
                "sentinelsx report --from-db --target 10.0.0.5 --format pdf --output client.pdf\n"
                "sentinelsx report --from-db --inventory --format html --output assets.html"
            ],
            note="a --from-db report records the filters and the number of excluded dismissed findings in its meta block.",
        ),
        cmd_ref(
            "auth",
            "Manage the local CLI login session. While a session exists every command is authorised against the account's role and refusals are audited.",
            "sentinelsx auth ACTION [options]   - actions: login | logout | whoami",
            [
                ["login --username USER", "Authenticate and store the session (password prompted when --password is omitted)"],
                ["logout", "Revoke the token and delete the session file"],
                ["whoami [--json]", "Show the current identity and role (exit 1 when not logged in)"],
            ],
            [
                "sentinelsx auth login --username alice\n"
                "sentinelsx auth whoami\n"
                "sentinelsx auth logout"
            ],
            note="the session lives in config/cli_session.json with owner-only permissions; without a session the CLI keeps its historical local-admin behaviour.",
        ),
        cmd_ref(
            "admin",
            "User, secrets, audit and retention administration (the console's /audit page is read-only).",
            "sentinelsx admin ACTION [options]  - actions: create-user | init-vault | unlock-vault | generate-keys | rotate-audit-key | verify-audit | prune | prune-runs | storage",
            [
                ["create-user", "Create admin/operator/viewer accounts"],
                ["init-vault --master-password ...", "Create the encrypted secrets vault"],
                ["generate-keys", "Write JWT/audit signing keys into the vault"],
                ["rotate-audit-key", "Archive the chain and its key, start a fresh chain"],
                ["verify-audit [--log P] [--key-file P]", "Verify an HMAC chain (exit 1 when tampered)"],
                ["prune --older-than DAYS", "Retention: delete findings older than DAYS (dry run unless --yes)"],
                ["prune-runs --older-than DAYS", "Run retention: clear old raw archives (--raw-only) or delete old runs; findings are kept (dry run unless --yes)"],
                ["storage [--json]", "Report database, run, finding and raw-archive storage usage"],
            ],
            [
                "sentinelsx admin init-vault --master-password 'change-me-now'\n"
                "sentinelsx admin generate-keys --master-password 'change-me-now'\n"
                "sentinelsx admin create-user --username bob --password 'S3cure!Pass' --role viewer\n"
                "sentinelsx admin rotate-audit-key   # after a key exposure\n"
                "sentinelsx admin prune --older-than 90 --yes --vacuum\n"
                "sentinelsx admin prune-runs --older-than 90 --raw-only --yes\n"
                "sentinelsx admin storage --json\n"
                "sentinelsx admin verify-audit --json"
            ],
            note="viewer accounts may only run password/transform commands; see section 4.4. Run retention never deletes findings.",
        ),
    ]

    # ------------------------------------------------------------- 4. web gui
    story += [
        h1("4. The web console (GUI)"),
        h2("4.1 Starting the server"),
        p("Launching without authentication is for local use only - anyone able to reach the port can execute tooling:"),
        code(
            "python -m sentinelsx.cli.main web                     # http://127.0.0.1:5000 (no login)\n"
            "python -m sentinelsx.cli.main web --auth --admin-password \"S3cure!Pass\"   # JWT login + RBAC + CSRF"
        ),
        *bullets(
            [
                "First run with --auth bootstraps the <b>admin</b> account with your password (omit --admin-password for a generated one, printed once).",
                "<font name='Courier'>--host 0.0.0.0</font> listens on the LAN - do this only together with <font name='Courier'>--tls-cert/--tls-key</font> HTTPS.",
                "<font name='Courier'>--vault-password</font> unlocks the vault to read the JWT secret (fallback: local config/jwt.key).",
            ]
        ),
        code(
            "python -m sentinelsx.cli.main web --auth --admin-password \"S3cure!Pass\" \\\n"
            "    --host 0.0.0.0 --port 8443 --tls-cert cert.pem --tls-key key.pem --no-browser"
        ),
        h2("4.2 Signing in"),
        p(
            "Open <font name='Courier'>http://localhost:8443</font> (or 127.0.0.1:5000). With --auth you are redirected to the "
            "login page; enter account and password. The session token is an HttpOnly, SameSite=Lax cookie; CSRF is handled "
            "automatically (double-submit cookie + header) - you do not need to manage tokens. Without --auth the console is "
            "immediately usable with no login."
        ),
        *bullets(
            [
                "Failed logins are rate limited: 5 per account and client IP per 60 s, plus 20 per client IP across all "
                "accounts, which stops credential stuffing and username spraying. A successful login clears the budget.",
                "The cookie is additionally marked <b>Secure</b> when the console is served over TLS, so it never travels "
                "in the clear. A plain-HTTP deployment (the default localhost console) keeps working unchanged.",
                "Logging out revokes the session server-side: the token stops working immediately instead of staying valid "
                "until its 8-hour expiry, and the logout itself is audited under the account that signed in.",
            ]
        ),
        h2("4.3 What you see"),
        table(
            ["Area", "Purpose"],
            [
                ["Tool forms", "One card per tool: recon, scan, webapp, exploit, payload, handler, password, transform, defensive - fields mirror the CLI flags."],
                ["Execute", "Runs the tool in-process and shows the CLI-style output below the form."],
                ["Jobs", "Start a long task as a background job; list, poll and cancel it (cancel needs operator)."],
                ["Listener", "Start/stop a reverse-shell handler from the browser (operator)."],
                ["Sessions", "See bound sessions, inspect one, run commands inside it, close it (operator)."],
                ["Targets", "Browse the asset inventory with findings/runs rollups, coverage and freshness; see the top portfolio drift between latest runs; open one asset for exact findings/runs/schedules, its finding trend and the latest new/resolved changes; add or retire hosts, tag and own them (mutations need operator)."],
                ["Workflows", "Browse profiles, validate them and start a background run with an optional target/scope (operator)."],
                ["Schedules", "Create and manage persisted recurring runs; enabled schedules execute while the console runs (operator)."],
                ["Appearance", "The floating button in the bottom-right corner switches the color scheme (auto, GitHub Dark, Midnight, Ocean, Light, High contrast) and sets a custom accent color. The choice is kept in this browser only."],
            ],
            widths=[40 * mm, None],
        ),
        p("The admin command (users, vault) is deliberately <b>not</b> reachable from the browser - manage accounts from the CLI only."),
        h2("4.4 Roles"),
        table(
            ["Capability", "viewer", "operator", "admin"],
            [
                ["password / transform tools", "yes", "yes", "yes"],
                ["password brute (online)", "no", "yes", "yes"],
                ["recon, scan, webapp, exploit, payload, handler, defensive", "no", "yes", "yes"],
                ["background jobs / cancel", "no", "yes", "yes"],
                ["listener start/stop", "no", "yes", "yes"],
                ["sessions: list / run / close", "no", "yes", "yes"],
                ["workflow run / schedule create, pause, delete, run now", "no", "yes", "yes"],
                ["target add / update / delete", "no", "yes", "yes"],
                ["workflow, schedule and target lists", "yes", "yes", "yes"],
            ],
            widths=[86 * mm, 20 * mm, 24 * mm, 24 * mm],
        ),
        p("Create additional users with <font name='Courier'>sentinelsx admin create-user</font>. Give collaborators viewer accounts: "
           "they see only the password (offline actions) and transform cards, and cannot add free-form CLI flags."),
        p("The same policy governs the command line. <font name='Courier'>sentinelsx auth login</font> stores a local "
           "session; while it exists every command is checked against the role above and a refusal is audited as "
           "<i>auth.rbac.denied</i>. Without a session the CLI keeps its historical behaviour - local shell access to the "
           "tool already implies full control over its own database - and a stored session that cannot be verified "
           "(expired, revoked, unreachable database) is refused rather than silently downgraded."),
        code(
            "sentinelsx auth login --username alice\n"
            "sentinelsx auth whoami\n"
            "sentinelsx auth logout"
        ),
        h2("4.5 Hardening the GUI"),
        *bullets(
            [
                "Always use --auth on any non-loopback interface, and HTTPS for anything beyond localhost.",
                "JWT signing keys come from the encrypted vault (admin generate-keys) or a local key file - keep both off the internet.",
                "Every login, dispatch decision and plugin message lands in the HMAC-chained audit log (see 5.3).",
                "Failed logins are rate limited per account and per client IP; logging out revokes the session server-side.",
                "Session and CSRF cookies are HttpOnly, SameSite=Lax and Secure whenever the console runs over TLS.",
            ]
        ),
        h2("4.6 Operations endpoints and the JSON API"),
        p(
            "<font name='Courier'>/healthz</font> is a liveness/readiness probe (status, version, uptime, database, job "
            "counters) and <font name='Courier'>/metrics</font> exposes Prometheus counters (uptime, jobs started/finished/"
            "failed/cancelled/running, findings by severity and status). Both stay reachable without a login, but they only "
            "return aggregate state - never findings, targets or credentials. The metrics cache follows the database file, "
            "so a scan finishing between two scrapes is reflected on the next one."
        ),
        p(
            "Authenticated automation can use the stable JSON API under <font name='Courier'>/api/v1</font>: "
            "<font name='Courier'>/api/v1/version</font> (discovery), <font name='Courier'>/api/v1/findings</font> "
            "(the same filters as the findings command plus <i>limit</i>/<i>offset</i>, status, confidence, tag and "
            "<i>run_id</i>; responses carry <i>total</i>, <i>count</i>, <i>offset</i> and an <i>X-Total-Count</i> header, "
            "and pages walk from newest to oldest), <font name='Courier'>/api/v1/findings/&lt;id&gt;</font> "
            "(detail, <font name='Courier'>/history</font> for the triage timeline, <font name='Courier'>/triage</font> "
            "to change it), <font name='Courier'>/api/v1/findings/export</font> (csv/jsonl/sarif downloads), "
            "<font name='Courier'>/api/v1/findings/summary</font> (severity/status/module/confidence counts for the same "
            "filters), <font name='Courier'>/api/v1/runs</font> and <font name='Courier'>/api/v1/runs/&lt;id&gt;</font> "
            "(run history, incl. clean/failed runs and their findings), "
            "<font name='Courier'>/api/v1/runs/storage</font> (storage accounting) and "
            "<font name='Courier'>/api/v1/runs/prune</font> (admin-only retention; dry-run default), "
            "<font name='Courier'>/api/v1/workflows</font> (profile catalogue) and "
            "<font name='Courier'>POST /api/v1/workflows/run</font> (start a workflow job; operator), "
            "<font name='Courier'>/api/v1/schedules[/&lt;id&gt;]</font> (list stays readable; create/update/delete "
            "and execute require operator), "
            "<font name='Courier'>/api/v1/targets[/&lt;id&gt;]</font> and "
            "<font name='Courier'>/api/v1/targets/summary</font>, "
            "<font name='Courier'>/api/v1/targets/stale</font>, "
            "<font name='Courier'>/api/v1/targets/&lt;id&gt;/profile</font>, "
            "<font name='Courier'>/api/v1/targets/&lt;id&gt;/trend</font> and "
            "<font name='Courier'>/api/v1/targets/&lt;id&gt;/changes</font> and "
            "<font name='Courier'>/api/v1/targets/drift</font> (inventory reads are open to viewers; "
            "create/update/delete require operator), "
            "<font name='Courier'>/api/v1/audit</font> "
            "(operator/admin audit trail + chain verdict) and "
            "<font name='Courier'>/api/v1/jobs[/&lt;id&gt;]</font> for background job state and output. "
            "<font name='Courier'>/api/v1/jobs/&lt;id&gt;/stream</font> is a Server-Sent Events feed: it replays the "
            "captured output as <i>event: output</i> frames, sends <i>event: status</i> on every state change and "
            "<i>event: end</i> when the job finishes, so a dashboard does not have to poll. With --auth these endpoints "
            "require the session cookie; without it they behave like the local console."
        ),
        code(
            "curl -s http://127.0.0.1:5000/healthz\n"
            "curl -s http://127.0.0.1:5000/api/v1/findings?severity=high&limit=5&offset=0\n"
            "curl -s http://127.0.0.1:5000/api/v1/runs?limit=5\n"
            "curl -N http://127.0.0.1:5000/api/v1/jobs/<id>/stream"
        ),
        p(
            "Every error response uses the same envelope - an <font name='Courier'>api</font> version and an "
            "<font name='Courier'>error</font> message - so a client can branch on the shape instead of guessing:"
        ),
        code(
            "{\"api\": \"v1\", \"error\": \"unknown command 'scan'}\""
        ),
        h2("4.7 Findings browser and triage"),
        p(
            "The console's <font name='Courier'>/findings</font> page is a browser for the persisted findings table: "
            "filter by severity, workflow status, module, target prefix, tag, assignee or run id, then page through the results "
            "(pages walk from newest to oldest). Viewers get a read-only table; operators and admins also get a per-row "
            "status control. Clicking a title opens <font name='Courier'>/findings/&lt;id&gt;</font>, which shows the "
            "evidence, remediation, references, raw module data and the audited triage timeline for that finding, plus a "
            "fuller triage form (status, extra tags, assignee and a justification note)."
        ),
        *bullets(
            [
                "Triage follows the same workflow transitions as the CLI: an illegal move is refused (HTTP 409) rather than "
                "silently applied.",
                "Every effective change is written to the HMAC-chained audit log as findings.triage, with the actor, the "
                "finding id and the old -> new status (plus tag/assignee deltas). This covers CLI and API triage alike; "
                "GET /api/v1/findings/&lt;id&gt;/history returns the same events (newest first) for one finding.",
                "The control posts to /api/v1/findings/&lt;id&gt;/triage with status, add_tags, remove_tags, assignee or "
                "clear_assignee. A batch variant takes {ids, ...} at POST /api/v1/findings/triage (up to 500 ids), applies "
                "what it can and reports per-id errors. With --auth both need an operator/admin session and the CSRF header "
                "(the page reads the sx_csrf cookie for you); without --auth the local console stays trusted like every "
                "other action.",
                "The toolbar's csv / jsonl / sarif links (and GET /api/v1/findings/export?format=...) download exactly the "
                "current filters. Exports include every workflow state by default; add include_triaged=0 to leave out "
                "false_positive/accepted/closed findings. The CLI equivalent is findings --export PATH --format sarif.",
            ]
        ),
        code(
            "curl -X POST http://127.0.0.1:5000/api/v1/findings/<id>/triage \\\n"
            "  -H 'Content-Type: application/json' -H 'X-SX-CSRF: <sx_csrf cookie>' \\\n"
            "  -d '{\"status\": \"confirmed\", \"add_tags\": [\"verified\"]}'\n"
            "curl -s 'http://127.0.0.1:5000/api/v1/findings/<id>/history'\n"
            "curl -s 'http://127.0.0.1:5000/api/v1/findings/export?format=sarif&severity=high' -o findings.sarif"
        ),
    ]

    # ------------------------------------------------- 4.8 dashboard + audit
    story += [
        h2("4.8 Dashboard, audit trail and retention"),
        p(
            "The findings page opens with <b>dashboard chips</b>: how many findings exist per severity and per workflow "
            "state, with the dismissed (false_positive/accepted/closed) total called out separately. Each chip is a "
            "link that applies that filter to the table, so an operator can go from the corpus overview to the critical "
            "queue in one click. Programmatic clients get the same numbers from "
            "<font name='Courier'>GET /api/v1/findings/summary</font>, which accepts every list filter "
            "(module, severity, target, category, status, confidence, tag, assignee, run_id) and returns "
            "<i>total</i>, <i>dismissed</i>, <i>by_severity</i>, <i>by_status</i>, <i>by_module</i> and "
            "<i>by_confidence</i> (zero buckets are omitted). The chip counts are cached for a few seconds; the "
            "cache is keyed on the database the console is actually using, so a scan that lands in between is "
            "reflected on the next request and two databases never share a count."
        ),
        p(
            "The <font name='Courier'>/audit</font> page turns the HMAC chain into an operator view: a green banner shows "
            "how many entries were verified (or the exact broken line), and the table lists the newest events with "
            "timestamp, actor, action, details and source address. Filter by action or user and cap the page at 1-500 "
            "rows. <font name='Courier'>/api/v1/audit</font> returns the same data as JSON with a "
            "<i>verify</i> object (<i>ok</i>, <i>message</i>, <i>entries</i>). Audit history is restricted to "
            "operators and admins; viewers receive 403 even though the rest of the read API stays open to them. When the "
            "console runs without --auth, the local user is trusted like everywhere else."
        ),
        p(
            "Old observations accumulate. <font name='Courier'>sentinelsx admin prune</font> removes findings whose "
            "last_seen_at (falling back to discovered_at for legacy rows) is older than the cutoff. It is a "
            "<b>dry run by default</b> and only deletes with <font name='Courier'>--yes</font>; scope it with "
            "<font name='Courier'>--target PREFIX</font> or <font name='Courier'>--only-dismissed</font>, and add "
            "<font name='Courier'>--vacuum</font> to reclaim the SQLite file afterwards. Real deletions append a "
            "<i>findings.prune</i> audit event with the count, cutoff, prefix and actor, so retention itself is "
            "accountable."
        ),
        p(
            "Run metadata and raw network archives accumulate too. <font name='Courier'>admin storage</font> reports "
            "the SQLite file size, run/finding counts, linked findings and the raw-archive total. "
            "<font name='Courier'>admin prune-runs --older-than DAYS --raw-only</font> clears only old "
            "<i>scans.raw_result</i> payloads while keeping every run row and finding link - the safest way to reclaim "
            "space. Without <font name='Courier'>--raw-only</font> it deletes completed run rows older than the cutoff; "
            "their findings are <b>never deleted</b>, only detached (<i>run_id</i> becomes NULL), while raw archives and "
            "legacy child vulnerability rows go with the run. Running/pending runs are always skipped. Both forms are "
            "dry runs unless <font name='Courier'>--yes</font>, accept <font name='Courier'>--module</font> and "
            "<font name='Courier'>--target PREFIX</font>, and real changes append a <i>runs.prune</i> audit event."
        ),
        code(
            "sentinelsx admin prune --older-than 90                    # dry run: what would go\n"
            "sentinelsx admin prune --older-than 90 --target legacy --yes\n"
            "sentinelsx admin prune --older-than 30 --only-dismissed --yes --vacuum --json\n"
            "sentinelsx admin storage --json\n"
            "sentinelsx admin prune-runs --older-than 90 --raw-only --yes\n"
            "sentinelsx admin prune-runs --older-than 90 --target legacy --yes --vacuum\n"
            "curl -s 'http://127.0.0.1:5000/api/v1/findings/summary?severity=high'\n"
            "curl -s 'http://127.0.0.1:5000/api/v1/runs/storage'\n"
            "curl -s 'http://127.0.0.1:5000/api/v1/audit?action=findings.triage&limit=20'"
        ),
    ]

    # ------------------------------------------------- 4.9 automation tokens
    story += [
        h2("4.9 API tokens, triage notes and assignee filters"),
        p(
            "CI jobs and scripts should not share an interactive password or juggle session cookies. "
            "<font name='Courier'>sentinelsx admin create-token --username analyst --name ci --days 30</font> issues a "
            "credential shown exactly once; only its SHA-256 digest is stored, so a database leak cannot be replayed. The "
            "token inherits the account's role (a viewer token cannot triage), stops working when the account is "
            "deactivated, expires after the requested lifetime (<font name='Courier'>--days 0</font> = never) and can be "
            "revoked with <font name='Courier'>admin revoke-token --id N</font>. "
            "<font name='Courier'>admin list-tokens</font> shows the lifecycle metadata (never the secret). Creation and "
            "revocation append <i>auth.token.create</i> / <i>auth.token.revoke</i> audit events."
        ),
        p(
            "Send the token as <font name='Courier'>Authorization: Bearer sx_...</font>. Because it travels in a header "
            "rather than a cookie, the CSRF double-submit check is not required, so a one-line curl works. Tokens only "
            "exist when the console runs with <font name='Courier'>--auth</font>."
        ),
        code(
            "sentinelsx admin create-token --username analyst --name ci --days 30\n"
            "curl -s http://127.0.0.1:5000/api/v1/findings -H 'Authorization: Bearer sx_...'\n"
            "curl -X POST http://127.0.0.1:5000/api/v1/findings/<id>/triage \\\n"
            "  -H 'Authorization: Bearer sx_...' -H 'Content-Type: application/json' \\\n"
            "  -d '{\"status\": \"confirmed\", \"note\": \"reproduced on staging\"}'\n"
            "sentinelsx findings --id <id> --set-status confirmed --note 'reproduced on staging'\n"
            "sentinelsx findings --assignee analyst"
        ),
        p(
            "Triage changes accept an optional <i>note</i> (CLI <font name='Courier'>--note</font>, API <i>note</i>, "
            "detail-page field). It is folded into the <i>findings.triage</i> audit detail as operator justification; a "
            "note alone counts as an audited update and leaves the status untouched. Assignees can be filtered with "
            "<font name='Courier'>--assignee</font> and the <i>assignee</i> query parameter on the list, summary, export "
            "and page endpoints."
        ),
    ]

    # ------------------------------------------------- 4.10 alerts + live jobs
    story += [
        h2("4.10 Alerts and live background jobs"),
        p(
            "<font name='Courier'>sentinelsx notify</font> is the opt-in alerting path for cron and CI. It selects "
            "findings at or above <font name='Courier'>--min-severity</font> (default high) and POSTs a compact JSON "
            "envelope to an http(s) webhook. Triaged-away findings (false_positive / accepted / closed) are skipped "
            "unless <font name='Courier'>--status</font> names a state explicitly, so triage also silences alerts. "
            "The payload carries identity, classification, target, CVSS/CWE, tags, references, remediation and "
            "timestamps - never the evidence text or raw module data, which may contain credentials."
        ),
        p(
            "Configure a default endpoint and threshold in <font name='Courier'>settings.yaml</font> "
            "(<i>notifications.webhook_url</i>, <i>notifications.min_severity</i>, <i>notifications.timeout</i>); "
            "<font name='Courier'>--webhook</font>/<font name='Courier'>--min-severity</font>/"
            "<font name='Courier'>--timeout</font> override it. <font name='Courier'>--dry-run</font> prints the exact "
            "JSON payload without network traffic, which is the safe way to validate a receiver. Redirects are refused "
            "so the payload cannot be bounced to another host, and only the scheme/host/path of the webhook is printed "
            "and audited (query strings often hold tokens). A successful delivery appends a "
            "<i>findings.notify</i> audit event; connection/HTTP failures exit 1, a missing or non-http(s) webhook "
            "exits 2, and nothing to notify exits 0."
        ),
        p(
            "The console's background-run buttons now follow the job over Server-Sent Events "
            "(<font name='Courier'>/api/jobs/&lt;id&gt;/stream</font>): output lines and status changes appear as they "
            "happen instead of on a polling tick. The final snapshot still supplies the argv line and exit code; if "
            "the stream cannot be opened or a proxy buffers it, the page falls back to the classic polling loop "
            "automatically."
        ),
        p(
            "Cancelling works in both phases: a job that is still queued is removed from the pool and never runs at all, "
            "while a running job is stopped cooperatively at the next output boundary. The job history only evicts "
            "<i>finished</i> jobs, so a live job is never dropped from the list (and its status endpoint never starts "
            "answering 404 mid-run)."
        ),
        code(
            "sentinelsx notify --dry-run --min-severity critical\n"
            "sentinelsx notify --webhook https://alerts.example/hook --min-severity high --json\n"
            "sentinelsx notify --webhook https://alerts.example/hook --status confirmed --limit 50\n"
            "sentinelsx config show notifications.min_severity"
        ),
    ]

    # ------------------------------------------------- 4.11 run history
    story += [
        h2("4.11 Run history, storage and retention"),
        p(
            "Every module that persists findings records a <b>run</b>: module, target, status, start/finish timestamps, "
            "options and the finding count. Clean runs (zero findings) are recorded as well, so an empty result is "
            "distinguishable from a run that never happened; a broken result mapping or a failed database write is "
            "recorded as <i>failed</i> with the error text. The ledger replaces the old network-scan-only archive: "
            "existing scan rows are migrated in place (schema v7) and keep their findings linked by run id."
        ),
        p(
            "Use <font name='Courier'>sentinelsx runs</font> for the newest-first history, optionally narrowed by "
            "module, target prefix or status. <font name='Courier'>--json</font> is pipeline-friendly. To inspect one "
            "run's findings, pass its id to <font name='Courier'>findings --run ID</font> (the summary and export "
            "filters understand it too). The console mirrors this at <font name='Courier'>/runs</font> and "
            "<font name='Courier'>/runs/&lt;id&gt;</font>; the JSON API exposes "
            "<font name='Courier'>GET /api/v1/runs</font> and <font name='Courier'>GET /api/v1/runs/&lt;id&gt;</font> "
            "(run metadata plus the findings it produced)."
        ),
        p(
            "Each run reports the size of its raw archive (<i>raw_bytes</i>) without loading the payload into the "
            "listing. <font name='Courier'>/runs</font> adds a storage panel, and "
            "<font name='Courier'>GET /api/v1/runs/storage</font> / <font name='Courier'>admin storage</font> report "
            "the SQLite file size, run and finding counts, linked findings and the raw-archive total. Raw network "
            "archives are the bulky part: <font name='Courier'>admin prune-runs --older-than DAYS --raw-only</font> "
            "clears them while keeping run rows and finding links. Without <font name='Courier'>--raw-only</font> the "
            "command deletes completed run rows older than the cutoff, detaches their findings (<i>run_id</i> becomes "
            "NULL; findings are never deleted) and removes legacy child vulnerability rows. Both forms are dry runs "
            "unless <font name='Courier'>--yes</font> and skip running/pending runs; real changes are audited as "
            "<i>runs.prune</i>. The same policy is available to automation as the admin-only "
            "<font name='Courier'>POST /api/v1/runs/prune</font>: body "
            "<font name='Courier'>{older_than_days, raw_only, module, target, vacuum, dry_run, confirm}</font>, where "
            "a dry run is the default and applying requires both <i>dry_run=false</i> and <i>confirm=true</i>."
        ),
        code(
            "sentinelsx runs --limit 20\n"
            "sentinelsx runs --module webapp --status failed --json\n"
            "sentinelsx findings --run 42\n"
            "sentinelsx findings --run 42 --summary\n"
            "sentinelsx admin storage --json\n"
            "sentinelsx admin prune-runs --older-than 90 --raw-only --yes\n"
            "curl -s 'http://127.0.0.1:5000/api/v1/runs/42?limit=50'\n"
            "curl -s 'http://127.0.0.1:5000/api/v1/runs/storage'"
        ),
        p(
            "Because <font name='Courier'>diff</font> reads the ledger, a later clean run becomes the new baseline: "
            "findings that disappeared are reported as resolved instead of the previous non-empty run being reused. "
            "Runs are history, not the canonical record - triage still happens on findings, and run retention never "
            "deletes them. Deleting a run only means its findings lose the historical run link (and diff has no "
            "baseline for those old observations); use <font name='Courier'>admin prune</font> separately when the "
            "findings themselves should expire."
        ),
    ]

    # ------------------------------------------- 4.12 workflows and schedules
    story += [
        h2("4.12 Workflows and scheduled runs"),
        p(
            "A <b>workflow</b> chains steps - recon, scan, webapp, defensive, report and transform - and shares one "
            "context so later steps consume earlier output. Profiles are YAML documents under "
            "<font name='Courier'>data/profiles</font>; <font name='Courier'>full-assessment</font> (recon -> scan -> "
            "defensive -> report) is built in. Manage them from the CLI:"
        ),
        code(
            "sentinelsx workflow list\n"
            "sentinelsx workflow validate --profile full-assessment\n"
            "sentinelsx workflow run --profile full-assessment --target 10.0.0.5 --scope scope.yaml\n"
            "sentinelsx workflow run --file nightly.yaml --persist --json"
        ),
        p(
            "<font name='Courier'>workflow run</font> validates the profile first, records one "
            "<i>workflow</i> run in the ledger and lets each finding-producing step persist through its own module "
            "adapter. Manual runs are opt-in: pass <font name='Courier'>--persist</font> to save findings. "
            "<font name='Courier'>--scope PATH</font> checks every target-bearing step before the first probe, so a "
            "profile cannot scan an authorised host and then pivot to an outside one; a refusal exits 2."
        ),
        p(
            "<b>Schedules</b> make a workflow recurring and survive restarts (schema v9). A schedule stores a "
            "validated snapshot of the workflow, its trigger, an optional target override, an optional scope file "
            "and the persistence flag. Editing the profile later does not silently change what an existing schedule "
            "executes. Enabled schedules run while <font name='Courier'>sentinelsx schedule daemon</font> or the web "
            "console is running; the daemon is blocking and stops with Ctrl+C (exit 130)."
        ),
        code(
            "sentinelsx schedule add --profile full-assessment --daily 02:30 --target 10.0.0.5 --scope scope.yaml\n"
            "sentinelsx schedule add --file nightly.yaml --interval 360 --name nightly --no-persist\n"
            "sentinelsx schedule list\n"
            "sentinelsx schedule run --id 3        # run now, even if paused\n"
            "sentinelsx schedule disable --id 3\n"
            "sentinelsx schedule daemon"
        ),
        p(
            "Scheduled runs persist findings by default and record their outcome (<i>last_status</i>, "
            "<i>last_error</i>, linked run id and next fire time) on the schedule row. Times are local to the "
            "scheduler host. A manual <font name='Courier'>schedule run</font> deliberately executes even a paused "
            "schedule, which makes it useful for testing."
        ),
        p(
            "In the console, <font name='Courier'>/workflows</font> lists profiles with their validation status and "
            "starts a background run (profile, target override, scope and persist checkbox); "
            "<font name='Courier'>/schedules</font> creates schedules and offers run/pause/delete actions. Both pages "
            "are read-only for viewers; mutations require operator or admin. The JSON API mirrors this with "
            "<font name='Courier'>GET /api/v1/workflows</font>, "
            "<font name='Courier'>POST /api/v1/workflows/run</font> and "
            "<font name='Courier'>/api/v1/schedules[/&lt;id&gt;][/run]</font>. Schedules store no credentials and "
            "audit create/update/delete/run events."
        ),
        code(
            "curl -s http://127.0.0.1:5000/api/v1/workflows\n"
            "curl -s -X POST http://127.0.0.1:5000/api/v1/schedules \\\n"
            "  -H 'Content-Type: application/json' \\\n"
            "  -d '{\"name\":\"nightly\",\"profile\":\"full-assessment\",\"trigger_type\":\"interval\",\"interval_minutes\":360}'\n"
            "curl -s -X POST http://127.0.0.1:5000/api/v1/schedules/1/run"
        ),
    ]

    # ------------------------------------------- 4.13 target inventory
    story += [
        h2("4.13 The target and asset inventory"),
        p(
            "Network scans have always recorded the hosts they touched. Schema v9 turns that table into a "
            "first-class <b>asset inventory</b>: each row carries tags, a business criticality, a lifecycle "
            "status (<i>active</i>, <i>monitoring</i> or <i>retired</i>), an owner and an update timestamp. "
            "Scans still create rows automatically; the inventory commands let you curate them and add assets "
            "before the first scan."
        ),
        code(
            "sentinelsx targets add https://app.example.com --name 'billing api' \\\n"
            "  --tag prod --tag pci --criticality high --owner alice\n"
            "sentinelsx targets list --status active --criticality high\n"
            "sentinelsx targets show --host app.example.com\n"
            "sentinelsx targets update --id 3 --status retired --clear-owner\n"
            "sentinelsx targets remove --id 3"
        ),
        p(
            "Hosts are canonicalised to the bare, lower-case hostname or IP; URLs are reduced to their host and "
            "CIDR ranges are refused because an inventory row is one asset, not a scan specification. Tags are "
            "lower-cased, sorted, de-duplicated and limited to 20 per target, so tag filters and exports stay "
            "predictable. Listing adds rollups computed from the canonical tables rather than denormalised "
            "counters: total and open findings (everything except <i>closed</i> and <i>false_positive</i>), a "
            "per-severity breakdown, run count, last run time/status and the number of schedules pointing at "
            "the host."
        ),
        p(
            "Deleting an inventory row is deliberately non-destructive. Its runs keep their history but lose "
            "the inventory link (<i>target_id</i> becomes NULL) and every finding stays in the database. "
            "Inventory membership also does not grant authorisation: scope files and signed engagements are "
            "still enforced by the modules that touch the network."
        ),
        p(
            "<b>Import and export</b> make the inventory shareable. <font name='Courier'>targets export</font> "
            "writes CSV or JSON without the rollup statistics; <font name='Courier'>targets import</font> "
            "upserts by host, updates only the non-empty fields in each record and reports skipped rows instead "
            "of aborting the whole file. JSON may be a bare array or <font name='Courier'>{\"targets\": [...]}</font>; "
            "CSV needs a <i>host</i> column."
        ),
        code(
            "sentinelsx targets export assets.csv\n"
            "sentinelsx targets import assets.json --format json\n"
            "sentinelsx targets list --tag pci --json\n"
            "sentinelsx targets show --id 3 --json"
        ),
        p(
            "The console mirrors the inventory at <font name='Courier'>/targets</font>: filter by status, "
            "criticality, tag or free text, add a host, change its lifecycle status, and delete it. Reads are "
            "available to viewers; mutations require operator or admin. The JSON API is "
            "<font name='Courier'>GET/POST /api/v1/targets</font> and "
            "<font name='Courier'>GET/PATCH/DELETE /api/v1/targets/&lt;id&gt;</font>, with the same "
            "<i>status</i>, <i>criticality</i>, <i>tag</i>, <i>search</i>, <i>limit</i> and <i>offset</i> "
            "filters as the command. Every create, update, delete, import and export is audited."
        ),
        code(
            "curl -s http://127.0.0.1:5000/api/v1/targets?status=active\n"
            "curl -s -X POST http://127.0.0.1:5000/api/v1/targets \\\n"
            "  -H 'Content-Type: application/json' \\\n"
            "  -d '{\"host\":\"10.0.0.5\",\"tags\":[\"prod\"],\"criticality\":\"high\",\"owner\":\"alice\"}'\n"
            "curl -s -X PATCH http://127.0.0.1:5000/api/v1/targets/1 \\\n"
            "  -H 'Content-Type: application/json' -d '{\"status\":\"retired\"}'\n"
            "curl -s -X DELETE http://127.0.0.1:5000/api/v1/targets/1"
        ),
    ]

    # ------------------------------------------- 4.14 coverage and drill-down
    story += [
        h2("4.14 Asset coverage, risk ranking and drill-down"),
        p(
            "The inventory answers <i>what do I own?</i>; the coverage view answers <i>how well is it tested?</i> "
            "and <i>where should I look first?</i>. <font name='Courier'>sentinelsx targets summary</font> aggregates "
            "every inventory row and prints how many assets have at least one recorded run, how many are active but "
            "have never been scanned, the lifecycle/criticality mix and open findings by severity. The same data is "
            "served by <font name='Courier'>GET /api/v1/targets/summary</font>."
        ),
        code(
            "sentinelsx targets summary\n"
            "sentinelsx targets summary --json\n"
            "curl -s http://127.0.0.1:5000/api/v1/targets/summary"
        ),
        p(
            "The risk score is intentionally simple and documented so two reports can be compared: each <b>open</b> "
            "finding contributes critical 10, high 5, medium 2, low 1 and info 0; the sum is multiplied by the asset's "
            "criticality (info/low 1, medium 2, high 3, critical 5). Closed and false-positive findings do not "
            "contribute. The summary lists the ten highest-scoring assets."
        ),
        p(
            "Finding totals in the summary cover the <b>whole</b> findings table, not just inventory rows, and hosts "
            "with findings but no inventory row are reported separately as <i>unknown targets</i>. That makes gaps in "
            "the inventory visible instead of silently dropping data. Reports can embed the same view with "
            "<font name='Courier'>report --from-db --inventory</font>; the section is opt-in so existing report output "
            "and JSON consumers are unchanged."
        ),
        code(
            "sentinelsx report --from-db --inventory --format html --output coverage.html\n"
            "sentinelsx report --from-db --inventory --target example.com --format pdf --output client.pdf"
        ),
        p(
            "Every inventory host links to <font name='Courier'>/targets/&lt;id&gt;</font> (JSON: "
            "<font name='Courier'>GET /api/v1/targets/&lt;id&gt;/profile</font>), which shows the asset metadata, its "
            "risk score and only the findings, runs and schedules for that <b>exact</b> host. Matching is deliberately "
            "exact: <i>app.example.com</i> never pulls in <i>app.example.com.evil</i>, even though the findings browser "
            "keeps its historical prefix search. Missing ids return 404."
        ),
        code(
            "curl -s http://127.0.0.1:5000/api/v1/targets/3/profile\n"
            "# browser: /targets/3"
        ),
    ]

    # ------------------------------------------- 4.15 freshness and trends
    story += [
        h2("4.15 Scan freshness and finding trends"),
        p(
            "A one-off coverage percentage ages quickly. SentinelsX therefore classifies every asset by its "
            "<b>last recorded run</b>: <i>fresh</i> up to 7 days, <i>aging</i> up to 30 days, <i>stale</i> beyond "
            "that, and <i>never</i> when the asset has no run at all. The thresholds are fixed constants so two "
            "installations read a report the same way. <font name='Courier'>targets summary</font> now prints the "
            "freshness mix and how many assets need a rescan; report inventory sections include the same numbers."
        ),
        code(
            "sentinelsx targets summary\n"
            "sentinelsx targets stale                  # default: older than 30 days or never\n"
            "sentinelsx targets stale --days 14 --json"
        ),
        p(
            "The scan-due worklist covers non-retired assets only - retired assets are not expected to be tested. "
            "Never-scanned assets are always included because they are the largest gap, and rows are ordered by "
            "business criticality, current risk and age. Use <font name='Courier'>--include-retired</font> for a "
            "full audit. The JSON form is served by "
            "<font name='Courier'>GET /api/v1/targets/stale?days=30</font>."
        ),
        p(
            "<b>Finding trends</b> turn the run ledger into a per-asset time series. For a window of recent runs "
            "(newest 20 by default, old enough to cover a month of daily scans), "
            "<font name='Courier'>targets trend --id 3</font> shows each run's finding total and severity mix plus "
            "how many fingerprints were <i>new</i> or <i>resolved</i> relative to the previous run. The first row "
            "of the window is a baseline: everything in it counts as new, nothing as resolved. Runs are printed "
            "oldest first so they read like a chart."
        ),
        code(
            "sentinelsx targets trend --id 3 --limit 10\n"
            "sentinelsx targets trend --id 3 --json"
        ),
        p(
            "The asset page at <font name='Courier'>/targets/&lt;id&gt;</font> shows the same series and its "
            "risky/fresh/finding metadata; the JSON endpoint is "
            "<font name='Courier'>GET /api/v1/targets/&lt;id&gt;/trend?limit=20</font>. Both trend and scan-due "
            "views use exact-host matching, so look-alike hostnames never share history. Trends observe the "
            "findings each run produced; current risk scores still come from open findings only (section 4.14)."
        ),
    ]

    # ------------------------------------------- 4.16 asset change feed
    story += [
        h2("4.16 Named changes between runs"),
        p(
            "Trends say <i>how many</i> findings appeared or disappeared; the change feed says <i>which ones</i>. "
            "<font name='Courier'>sentinelsx targets changes --id 3</font> compares the two most recent runs for "
            "that exact host and prints two tables: findings observed by the newer run but not the older one "
            "(<i>new</i>), and findings the older run reported that the newer run no longer does (<i>resolved</i>). "
            "Comparison uses finding fingerprints, so repeated observations of the same issue are <i>unchanged</i> "
            "rather than new; if a fingerprint is unavailable the finding id is used instead."
        ),
        code(
            "sentinelsx targets changes --id 3\n"
            "sentinelsx targets changes --id 3 --limit 25 --json\n"
            "curl -s http://127.0.0.1:5000/api/v1/targets/3/changes"
        ),
        p(
            "When the asset has only one recorded run the feed runs in <b>baseline</b> mode: every finding in that "
            "run is listed as new and nothing is resolved. A first scan is therefore useful immediately, without "
            "inventing a previous state. If the two runs observed the same findings, the feed says so plainly."
        ),
        p(
            "Lists are severity-first (critical to info) and then title, capped at "
            "<font name='Courier'>--limit</font> (default 100, maximum 500) per list. The summary always carries "
            "the full <i>new</i>, <i>resolved</i> and <i>unchanged</i> totals plus a <i>truncated</i> flag, so a "
            "busy host can be paged without losing the real change volume. The asset page renders the same tables "
            "and marks truncated output; the JSON endpoint is "
            "<font name='Courier'>GET /api/v1/targets/&lt;id&gt;/changes?limit=100</font>. Like trends and "
            "scan-due views, the feed only uses runs whose target matches the asset host exactly."
        ),
    ]

    # ------------------------------------------- 4.17 portfolio drift
    story += [
        h2("4.17 Portfolio drift"),
        p(
            "The per-asset change feed is useful when you already know which host to inspect. "
            "<font name='Courier'>sentinelsx targets drift</font> answers the inverse question: across the whole "
            "inventory, where did the latest pair of runs introduce or resolve findings? It compares every "
            "non-retired asset with at least one run against its previous run, then ranks the estate by new "
            "criticals, new highs, total new findings and current open risk."
        ),
        code(
            "sentinelsx targets drift\n"
            "sentinelsx targets drift --limit 20 --json\n"
            "curl -s http://127.0.0.1:5000/api/v1/targets/drift"
        ),
        p(
            "Each row shows new/resolved/net counts, the number of new critical/high findings, the last run and a "
            "<i>baseline</i> badge when only one run exists (all of its findings count as new). Assets with no "
            "changes are hidden by default; <font name='Courier'>--include-unchanged</font> audits every scanned "
            "asset, and <font name='Courier'>--include-retired</font> adds retired hosts. Never-scanned assets have "
            "no runs, so they appear in the scan-due worklist (section 4.15) rather than here."
        ),
        p(
            "The command is capped at <font name='Courier'>--limit</font> (default 100, maximum 500) rows, but the "
            "summary always reports the whole portfolio: assets considered, assets with runs, assets changed, "
            "baseline count and the new/resolved/unchanged totals plus the new-severity breakdown. The inventory "
            "page shows the top ten and links to the JSON endpoint "
            "<font name='Courier'>GET /api/v1/targets/drift?limit=100</font>. Both surfaces use exact-host matching "
            "and are readable by viewers."
        ),
    ]

    # ------------------------------------------- 4.18 interface colors
    story += [
        h2("4.18 Interface color selection"),
        p(
            "Every page has an <b>Appearance</b> button pinned to the bottom-right corner. It opens a small "
            "panel with six color schemes and a custom accent picker, so the console can match a projector, "
            "a bright office or a dark SOC without changing any server setting."
        ),
        table(
            ["Scheme", "Look"],
            [
                ["Auto (system)", "Follows your operating system's light/dark preference and updates when it changes."],
                ["GitHub Dark", "The default dark palette with blue accents."],
                ["Midnight", "Deep navy background with violet accents."],
                ["Ocean", "Teal-tinted dark palette for low-light rooms."],
                ["Light", "Light background with blue accents for daylight or printing."],
                ["High contrast", "Black background, white borders and yellow accents for maximum legibility."],
            ],
            widths=[40 * mm, None],
        ),
        p(
            "The <b>Accent color</b> picker overrides the scheme's accent immediately; <b>reset</b> returns to "
            "the scheme default. The accent is expanded into the hover, tint and highlight tokens automatically, "
            "so links, active tabs, focus rings and table hover states stay consistent."
        ),
        *bullets(
            [
                "Selections are stored in this browser only (<font name='Courier'>localStorage</font> keys "
                "<font name='Courier'>sx_theme</font> and <font name='Courier'>sx_accent</font>); nothing is written to the database or sent to the server.",
                "The choice persists across pages and reloads, and applies before the page paints to avoid a flash of the wrong theme.",
                "The panel works on the login, 404 and 403 pages too, and closes with <b>Escape</b>, the close button or a click outside.",
                "Severity colors (low, high, critical) are theme tokens, so badges and dashboard chips remain readable in every scheme.",
                "Because it is purely client-side, the selector needs no role: viewers, operators and admins can all use it.",
            ]
        ),
        p(
            "To start over, open the panel and choose <b>Auto (system)</b>, then press <b>reset</b> next to the "
            "accent picker. Clearing site data for the console has the same effect."
        ),
    ]

    # ------------------------------------------- 4.19 accessibility
    story += [
        h2("4.19 Accessibility"),
        p(
            "The console targets <b>WCAG 2.1 AA</b> and the matching WCAG 2.2 criteria for the "
            "areas it controls directly: color contrast, keyboard operation, focus visibility and "
            "assistive-technology semantics. The color schemes added in section 4.18 were audited "
            "against those thresholds."
        ),
        table(
            ["Area", "Behaviour"],
            [
                ["Contrast", "Every scheme keeps body text at 4.5:1 or better and control boundaries at 3:1, including the high-contrast scheme and custom accents (the active-tab text is derived automatically to stay readable on its tint)."],
                ["Keyboard", "The skip link is the first tab stop on every page and moves focus to the main content when activated (the target is focusable only for that action, so it does not become a stray tab stop). Tab/Shift+Tab move through controls; the scheme list uses Arrow keys plus Home/End; Enter or Space selects; Escape closes the panel and returns focus to the Appearance button."],
                ["Forms", "Every input, select, textarea and checkbox in the tool forms has a programmatic label; the handler inputs carry explicit aria-labels. Checkboxes and small controls meet the 24px minimum target size."],
                ["Screen readers", "The Appearance panel is a labelled dialog containing a radio group with announced checked state, a hint and a hex readout of the accent. Scheme and accent changes are announced through a polite live region."],
                ["Focus", "Links, buttons, inputs and selects keep a visible 2px focus ring; the fixed Appearance control never permanently covers a focused row (pages reserve scroll space at the bottom)."],
                ["System settings", "Auto (system) follows the operating system's light/dark preference and its \"more contrast\" setting; Windows High Contrast/forced-colors mode keeps control boundaries and the selected scheme visible."],
                ["Zoom and targets", "The panel scrolls inside the viewport on short or zoomed displays, and its options and close/reset buttons meet the 24px minimum target size."],
            ],
            widths=[33 * mm, None],
        ),
        p(
            "Contrast ratios for all six schemes are enforced by <font name='Courier'>sentinelsx/tests/test_web_theme.py</font>, "
            "so a palette change that drops below AA fails the test suite. Automated checks cannot cover every "
            "assistive-technology combination: when changing the interface, also spot-check with a screen reader and "
            "browser zoom (up to 400%)."
        ),
    ]

    # --------------------------------------------------------- 5. security
    story += [
        h1("5. Scope, engagements and hardened mode"),
        p(
            "Before touching a client, define <b>who may be tested</b> in a scope YAML "
            "(<font name='Courier'>sentinelsx scope template</font>): include/exclude hosts, CIDRs and domains with an expiry date."
        ),
        code(
            "sentinelsx scope template > scope.yaml          # edit includes/excludes\n"
            "sentinelsx scope check --target 10.0.0.5 --scope scope.yaml   # exit 2 if outside"
        ),
        p(
            "Attach it with <font name='Courier'>--scope scope.yaml</font> on recon, scan, webapp and password brute: "
            "anything outside the allow-list is refused before the first packet."
        ),
        h2("5.1 Signed engagements"),
        p(
            "Sign the scope into a tamper-evident engagement file - an HMAC over the payload plus operator/issued/expiry "
            "metadata, keyed with the audit-log secret:"
        ),
        code(
            "sentinelsx scope sign --file scope.yaml --operator alice --days 14 --out scope.sx\n"
            "sentinelsx scope verify --file scope.sx   # any edit to includes/excludes/expiry is detected\n"
            "sentinelsx recon --target example.com --scope scope.sx"
        ),
        h2("5.2 Hardened mode"),
        code(
            "set SENTINELSX_REQUIRE_ENGAGEMENT=1   # Windows\n"
            "export SENTINELSX_REQUIRE_ENGAGEMENT=1   # Linux/macOS"
        ),
        p(
            "With it set, every target-taking command refuses to run without a *signed* engagement passed via --scope "
            "(plain YAML files are rejected). Useful for staffed engagements where edits to an unsigned file must never "
            "quietly widen the scope."
        ),
        h2("5.3 The audit log"),
        p(
            "Every security-relevant event (logins, scans, plugin messages, handler sessions) is appended to a "
            "<b>HMAC-chained log</b>: each entry carries the HMAC of the previous one, so deletion, reordering or editing "
            "any line breaks the chain and is caught by the built-in verifier. "
            "Run <font name='Courier'>sentinelsx admin verify-audit</font> to prove it (exit 1 and the offending line "
            "when tampered with; <font name='Courier'>--json</font> for pipelines). Rotating the key archives both the "
            "chain and the key that signed it, so an old log stays verifiable with "
            "<font name='Courier'>--log archive --key-file key.bak</font>."
        ),
        p(
            "The same events are mirrored into the <font name='Courier'>audit_log</font> database table (best effort - "
            "the file chain stays the authoritative record), joined to the user account, so an engagement trail can be "
            "queried and exported with SQL instead of parsed from the log file."
        ),
        h2("5.4 Secrets hygiene"),
        *bullets(
            [
                "Passwords are never persisted - the findings table stores usernames, or hash prefixes for cracked hashes.",
                "Signing keys (JWT, audit) live in the encrypted vault (<font name='Courier'>admin init-vault</font>/<font name='Courier'>generate-keys</font>) with a one-time local fallback file.",
                "Key material is owner-only on every platform: POSIX uses <font name='Courier'>chmod 0600</font>, Windows replaces the inherited DACL with a single grant for the current account (<font name='Courier'>icacls</font>).",
                "Database access goes through the ORM or bound parameters; the only interpolated identifiers (schema migrations) are validated against an allowlist.",
            ]
        ),
    ]

    # -------------------------------------------------------- 6. workflow
    story += [
        h1("6. Worked example: a full engagement"),
        code(
            "# 0) authorisation\n"
            "sentinelsx scope template > scope.yaml\n"
            "sentinelsx scope check --target 10.0.0.5 --scope scope.yaml\n"
            "sentinelsx scope sign --file scope.yaml --operator alice --out scope.sx\n"
            "\n"
            "# 1) reconnaissance\n"
            "sentinelsx recon --target 10.0.0.5 --passive --active --dns --dns-security --tech https://10.0.0.5 --save\n"
            "\n"
            "# 2) discovery + scanning with resumability\n"
            "sentinelsx scan --target 10.0.0.5 --ports 1-65535 --scan-type syn --version-detect --os-fingerprint --timing 3 --resume latest\n"
            "\n"
            "# 3) CVE correlation + web application pass\n"
            "sentinelsx webapp --target http://10.0.0.5 --crawl --dirs --waf\n"
            "\n"
            "# 4) findings, run history, diffs, reports\n"
            "sentinelsx findings --summary\n"
            "sentinelsx runs --limit 10\n"
            "sentinelsx diff --target 10.0.0.5\n"
            "sentinelsx topology --input scan.json --format dot --output topo.dot\n"
            "sentinelsx report --input scan.json --format html --output report.html\n"
            "sentinelsx report --from-db --target 10.0.0.5 --format pdf --output client.pdf\n"
            "\n"
            "# 5) continuous mode\n"
            "sentinelsx ci --input scan.json --fail-on high --format sarif --output scan.sarif"
        ),
        p(
            "In the REPL, the same session becomes: type each line after <font name='Courier'>sx&gt;</font>, and pipe "
            "<font name='Courier'>--json</font> outputs into your own tooling."
        ),
        p(
            "Continuous mode is triage-aware: <font name='Courier'>ci --respect-triage</font> drops findings whose "
            "fingerprint an operator already marked false_positive/accepted/closed, and "
            "<font name='Courier'>diff --fail-on</font> suppresses them by default ("
            "<font name='Courier'>--include-triaged</font> to opt out) - a decided issue never re-fails a pipeline. "
            "SARIF output only advertises <i>security-severity</i> when a finding carries a real CVSS score; triaged "
            "findings are emitted as SARIF suppressions instead of fresh alerts."
        ),
    ]

    # --------------------------------------------------- 7. troubleshooting
    story += [
        h1("7. Troubleshooting"),
        table(
            ["Symptom", "Cause / fix"],
            [
                ["\"Flask is required for the web GUI\"", "Install Flask: python -m pip install flask"],
                ["ARP errors on a hostname", "Handled: URL/hostname targets resolve to IPs before the sweep; ARP is skipped for non-local networks"],
                ["SYN/ICMP/traceroute unavailable", "Needs raw sockets: run as administrator (Windows: install Npcap)"],
                ["\"SOCKS proxy support needs PySocks\"", "python -m pip install pysocks"],
                ["Unknown-command / scan-refused exit 2", "Usage error, or scope check refused the target - widen the scope or pick another target"],
                ["Resume hint with exit 130", "Scan was interrupted (Ctrl+C); resume with the printed token or --resume latest"],
                ["\"no interrupted scan checkpoint\"", "No prior --resume run for this target; checkpoints are deleted on successful completion"],
                ["Migrations notice on first run", "The findings DB schema upgrades itself in place (v3 to v4 adds CVSS source/vector, status, tags, confidence, first/last seen and assignee) - no action needed"],
                ["A test run leaves rows in the database", "Never: the suite runs against a temporary runtime directory and empties the fallback database between tests, so it cannot touch the real data/sentinelsx.db"],
                ["The test suite is slow", "The scan tests use a two-port spec, the recon backends are stubbed and the handler test uses a 4-second window, so the full suite takes a few minutes and needs no internet access"],
                ["The type checker fails after a dependency upgrade", "Check against the newest releases: the annotations follow the current SQLAlchemy and dnspython APIs (pip install -U && python -m mypy sentinelsx)"],
                ["The CI dependency audit fails", "The audit covers the resolved dependency set of the project (pip/setuptools are excluded because the runner image manages them); a transient advisory-service outage is retried once"],
                ["The SSH password audit reports a missing backend", "Install the optional extra: pip install '.[ssh]' - the SSH brute-force backend needs paramiko"],
                ["password brute --service ssh/tcp exits with \"url must be set for HTTP services\"", "Fixed in this release: the HTTP URL is only built for HTTP services, so SSH and TCP runs now proceed normally"],
                ["handler fails with \"address already in use\" after a restart", "Fixed in this release: stopping the handler now waits for its accept/health threads, so the port is free when the command returns"],
            ],
            widths=[70 * mm, None],
        ),
        p(
            "Diagnostics: add <font name='Courier'>--verbose</font> on any command; <font name='Courier'>--json</font> gives "
            "stable machine output for automation. The runtime database is <font name='Courier'>sentinelsx/data/sentinelsx.db</font>; "
            "the audit log and its verifier are wired through <font name='Courier'>sentinelsx.core.audit</font>."
        ),
        Spacer(1, 8 * mm),
        Paragraph("End of guide - authorised use only.", S["covermeta"]),
    ]

    # ---------------------------------------------------------------- build
    class GuideDocTemplate(BaseDocTemplate):
        def afterFlowable(self, flowable):
            notify = getattr(flowable, "_guide_notify", None)
            if notify:
                level, text, key = notify
                self.notify("TOCEntry", (level, text, self.page, key))

    doc = GuideDocTemplate(
        str(OUT),
        pagesize=A4,
        rightMargin=18 * mm,
        leftMargin=18 * mm,
        topMargin=20 * mm,
        bottomMargin=18 * mm,
        title="SentinelsX User Guide",
        author="SentinelsX",
    )

    frame = Frame(18 * mm, 18 * mm, A4[0] - 36 * mm, A4[1] - 38 * mm, id="normal")

    def on_page(canvas, doc_):
        canvas.saveState()
        header = "SentinelsX User Guide"
        canvas.setFont("Helvetica", 8)
        canvas.setFillColor(ACCENT_MID)
        canvas.drawString(18 * mm, A4[1] - 13 * mm, header)
        canvas.drawRightString(A4[0] - 18 * mm, A4[1] - 13 * mm, f"v{VERSION}")
        canvas.setStrokeColor(colors.HexColor("#cbd5e1"))
        canvas.line(18 * mm, A4[1] - 14.5 * mm, A4[0] - 18 * mm, A4[1] - 14.5 * mm)
        canvas.drawCentredString(A4[0] / 2, 12 * mm, f"page {doc_.page}")
        canvas.restoreState()

    doc.addPageTemplates([PageTemplate(id="guide", frames=[frame], onPage=on_page)])
    doc.multiBuild(_flatten(story))
    return OUT


if __name__ == "__main__":
    path = build()
    print(f"written: {path} ({path.stat().st_size:,} bytes)")
