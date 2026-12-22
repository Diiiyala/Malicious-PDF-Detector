
import re, logging
logger = logging.getLogger(__name__)

# ==========================================================================================
# 1. INDICATORS (HEURISTICS / VOCABULARY SIGNALS)
# ==========================================================================================

# 1.1 URL / link-based indicators

SHORTENERS = ["bit.ly", "t.co", "goo.gl", "tinyurl.com", "is.gd", "buff.ly", "adf.ly"]

SUSPICIOUS_KEYWORDS = [
    "pastebin", "discordapp", "githubusercontent", "ngrok", "000webhost",
    "script", "image", "jonaslejon", "malicious-pdf", "deepzec", "modzero",
]

MALICIOUS_PARAMS = [
    "download", "payload", "sh", "py", "cmd", "php", "exe", "exec", "bin",
    "cSubmitAs", "cFS", "CHTTP", "xdpContent", "textEncoding", "cookie",
    "steal", "script",
]

PAGE_TEXT_GENERIC_WORDS = {"download", "script", "php", "cookie"}

# 1.2 general text / threat vocabulary

SUSPICIOUS_WORDS = [
    "exploit", "payload", "shell", "malware", "hack", "xss", "script", "eval",
    "dropper", "backdoor", "reverse_shell", "bind_shell", "stager", "obfuscated",
    "bypass", "noprofile", "hidden", "executionpolicy", "encodedcommand",
    "downloadstring", "cmd.exe", "/bin/sh", "/bin/bash", "socket", "pickle",
    "subprocess", "mimikatz", "pwdump", "keystroke", "keylogger", "credential", "token",
]

HACKING_TOOLS = [
    "metasploit", "cobalt strike", "empire", "veil", "mimikatz", "powersploit",
    "nishang", "bloodhound", "beacon", "sherlock", "brute ratel", "sliver",
    "sqlmap", "nmap", "burp suite", "wireshark", "hydra", "aircrack", "responder",
    "kali linux", "parrot os", "backbox", "pentoo", "blackarch",
]

SUSPICIOUS_SOURCE_INDICATORS = [
    "attacker", "malicious", "script", "exploit", "payload", "shell",
    "dropper", "backdoor", "stager", "bypass", "encoded", "obfuscated",
    "metasploit", "cobalt strike", "mimikatz", "powersploit", "empire",
    "burp", "collaborator", "interact.sh", "jonaslejon", "deepzec",
    "callback", "phone-home", "exfiltration", "tunneling", "beacon",
    "injection", "unauthorized", "suspicious", "leak", "harvesting",
]

# 1.3 URI-level risky schemes / extensions

SUSPICIOUS_URI_KEYWORDS = [
    "javascript:", "vbscript:", "data:", "file://", "expect://",
    "smb://", "ftp://", "ldap://", "gopher://", "ms-msdt:", "search-ms:",
    ".exe", ".bat", ".cmd", ".vbs", ".vbe", ".wsf", ".wsc", ".scr",
    ".ps1", ".sh", ".py", ".jar", ".msi", ".dll", ".sys", ".elf",
    ".docm", ".xlsm", ".pptm",
    "cmd.exe", "powershell", "wscript", "cscript", "mshta",
    "rundll32", "regsvr32", "certutil", "bitsadmin", "wmic",
]

# 1.4 PDF structure keys (Names tree / actions / AA triggers)

NAVIGATION_ACTIONS = ["/GoTo", "/Named"]

DEST_FIT_TYPES = ["/XYZ", "/Fit", "/FitH", "/FitV", "/FitR", "/FitB", "/FitBH", "/FitBV"]

SUSPICIOUS_NAME_KEYS = ["/Launch", "/SubmitForm", "/GoToE", "/RichMedia", "/XFA"]

# 1.5 Embedded-file attachments (filename / payload classification)
EXECUTABLE_EXTENSIONS = {
    "exe", "scr", "com", "pif", "bat", "cmd", "vbs", "vbe", "js", "jse", "wsf", "wsh",
    "ps1", "msi", "jar", "dll", "lnk", "hta", "cpl", "reg", "sh", "elf", "apk",
}
MACRO_EXTENSIONS = {"docm", "xlsm", "pptm", "dotm", "xlam", "xlm"}
DECOY_EXTENSIONS = {
    "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "txt", "rtf", "csv",
    "jpg", "jpeg", "png", "gif", "zip",
}
PLAIN_TEXT_EXTENSIONS = {"xml", "txt", "csv", "json"}
PLAIN_IMAGE_MAGIC = {
    "png": (b"\x89PNG",),
    "jpg": (b"\xff\xd8\xff",),
    "jpeg": (b"\xff\xd8\xff",),
    "gif": (b"GIF8",),
}
ACTIVE_MARKUP = (b"<script", b"<html", b"javascript:", b"<!entity", b"<!doctype", b"<?xml-stylesheet")
BIDI_CONTROL_CHARS = "\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069"
EXECUTABLE_MAGIC = {
    b"MZ": "Windows executable (MZ)",
    b"\x7fELF": "Linux executable (ELF)",
    b"\xcf\xfa\xed\xfe": "macOS executable (Mach-O)",
    b"\xca\xfe\xba\xbe": "Java class / Mach-O universal binary",
    b"#!": "Script (shebang)",
}

DANGEROUS_NAMES = {
    "/launch": 12, "/javascript": 12, "/js": 12, "/openaction": 12,
    "/aa": 11, "/embeddedfile": 11, "/embeddedfiles": 11, "/gotor": 11,
    "/gotoe": 11, "/submitform": 11, "/importdata": 11, "/richmedia": 11,
    "/xfa": 11, "/uri": 10, "/acroform": 9, "/objstm": 9, "/filespec": 8,
}

ACTION_DUP_KEYS = {
    "/A", "/AA", "/OpenAction", "/URI", "/JS", "/JavaScript", "/F",
    "/Dest", "/Launch", "/Names", "/EmbeddedFile", "/S", "/Filter",
}

AA_SILENT_TRIGGERS = ["/WP", "/DP", "/WC", "/WS", "/DS"]

SUSPICIOUS_STREAM_FILTERS = ["/JBIG2Decode", "/Crypt"]

# 1.6 Decoded-payload keyword heuristic

SUSPICIOUS_KEYS = [
    "eval", "exec", "cmd", "powershell", "http", "https", "script",
    "function", "fromcharcode", "atob", "document", "window",
]

# ==========================================================================================
# 2. DETECTION RULES (REGEX-BASED CONTENT ANALYSIS)
# ==========================================================================================

# 2.1 TEXT REGEX RULES (EXEC_PATTERNS + SYSTEM_THREATS)

EXEC_PATTERNS = {
    r"\beval\s*\(": ("eval() function", 12),
    r"\bexec\s*\(": ("exec() function", 12),
    r"String\.fromCharCode": ("Charcode obfuscation", 8),
    r"app\s*(?:\.\s*openDoc|\[\s*['\"]openDoc['\"]\s*\])": ("Remote document opening", 11),
    r"launchURL": ("URL launching", 11),
    r"<\s*script": ("Embedded HTML Script tag", 12),
    r"new\s+Image\s*\(": ("JS Beacon", 10),
    r"new\s+WebSocket\s*\(": ("WebSocket C2 Channel", 12),
    r"\bPost\s*\(\s*[\"'][^\"']+[\"']\s*,\s*[\"'][^\"']+[\"']\s*,\s*[\"'][^\"']+[\"']\s*,\s*[\"'][^\"']+[\"']\s*,\s*[\"']": ("FormCalc Post() Arbitrary Header Injection", 12)
}

SYSTEM_THREATS = {
    "Parameter/Header Injection Attempt": ([r"textEncoding\s*=\s*.*?&#x(?:0D|0A|D|A);?", r"textEncoding\s*=\s*.*?\\r\\n", r"X-Injected"], 12),
    "Ransomware Indicators": ([
        r"\byour\s+(?:files|documents|photos|videos|important\s+files|personal\s+files)\b[^.\n]{0,40}\bencrypted\b",
        r"\bdecrypt\s+(?:all\s+)?your\s+(?:files|documents|data)\b",
        r"\b(?:buy|purchase|get|obtain)\s+(?:the\s+)?decrypt(?:or|ion\s+(?:tool|software|key))\b",
        r"\bpay\b[^.\n]{0,40}\b(?:ransom|bitcoin|btc|monero)\b[^.\n]{0,40}\b(?:decrypt|recover|unlock)\b",
        r"\byour\s+(?:files|documents|network)\b[^.\n]{0,30}\b(?:no\s+longer|not)\s+accessible\b",
        r"\b(?:how[\s_-]?to[\s_-]?decrypt|decrypt[\s_-]?instructions?|help[\s_-]?(?:to[\s_-]?)?decrypt|restore[\s_-]?(?:my[\s_-]?)?files?|read[\s_-]?me[\s_-]?decrypt)\b",
        r"recover_files",
        r"private_key",
        r"\.(?:locked|crypted|crypt|cryptolocker|cryptowall|teslacrypt|wannacry|wncry|wcry|locky|zepto|odin|cerber|aesir|thor|vault|petya|ryuk|revil|sodinokibi|conti|lockbit|darkside|phobos|dharma|gandcrab|makop|avaddon|egregor|clop)\b",
    ], 12),
    "Registry Tampering": ([r"reg add", r"HKEY_LOCAL_MACHINE", r"Software\\Microsoft\\Windows\\CurrentVersion\\Run"], 10),
    "Security Disabling": ([r"netsh advfirewall", r"Set-MpPreference", r"DisableRealtimeMonitoring", r"taskkill /f /im"], 10),
    "Stealer/Spyware": ([
        r"document\.cookie", r"chrome\.cookies", r"(?:local|session)Storage\s*\.\s*(?:get|set)Item", r"navigator\.credentials",
        r"getField\s*\(\s*[\"'][^\"']*(?:pass(?:word|wd)?|pwd|cookie|secret|token|otp|pin|cvv|ssn|card)[^\"']*[\"']",
        r"getPageNthWord(?:Quads)?\s*\(", r"getPageNumWords\s*\(", r"wallet\.dat", r"[\\/]Login Data\b", r"[\\/]Local State\b",
        r"key[34]\.db", r"logins\.json", r"signons\.sqlite", r"cookies\.sqlite", r"\.kdbx\b", r"\.keystore\b", ], 10),
    "Environment Leak": ([r"\$\{HOME\}", r"\.env\b", r"AWS_CREDENTIALS", r"vnd\.sun\.star\.expand"], 12),
    "XFA/SOAP Attack": ([r"method=\"soap\"", r"soapAction", r"xdp:xdp", r"XSLT", r"<\?xml-stylesheet"], 13),
    "XXE Injection Attempt": ([r"<!ENTITY", r"SYSTEM\s+['\"]http", r"<!DOCTYPE"], 13),
    "EICAR Standard Anti-Virus Test File": ([r"EICAR-STANDARD-ANTIVIRUS", r"X5O!P%@AP\[4\\PZX54\(P\^\)7CC\)7\}\$EICAR"], 15)
}

# 2.2 BINARY PATTERNS (STRUCTURE + CONTENT)

STRUCTURE_PATTERNS = {
    rb"/AA\s*<<\s*/O": ("Silent page trigger (/O or /C)", 12, "BIN-STR-SILENT"),
    rb"/OpenAction(?!\s*\[\s*(?:\d+\s+\d+\s+R|\d+)\s+/(?:XYZ|Fit)[A-Za-z]*\b)": ("Automatic execution trigger (/OpenAction)", 10, "BIN-STR-OPEN"),
    rb"/Launch": ("Annotation (/Launch)", 10, "BIN-STR-LAUNCH")
}

CONTENT_PATTERNS = {
    rb"/JS\s*\(": ("Suspicious Scripting found in malformed object", 11, "BIN-JS-MALFORMED"),
    rb"/JavaScript": ("Suspicious Scripting found", 9, "BIN-JS"),
    rb"/JS\b": ("Suspicious Scripting found", 9, "BIN-JS"),
    rb"/SubmitForm": ("Form submission trigger (/SubmitForm) found in raw data", 11, "BIN-SUBMIT"),
    rb"application/x-formcalc": ("Scripting indicators found in raw binary data (FormCalc)", 13, "BIN-FORMCALC"),
    rb"<\?xml-stylesheet": ("Scripting indicators found in raw binary data (XSLT/XML)", 13, "BIN-XSLT"),
    rb"/RichMedia": ("RichMedia object (Potential exploit carrier) found in raw data", 10, "BIN-RICHMEDIA"),
    rb"/Crypt": ("Custom encryption filter (/Crypt) found in raw data", 8, "BIN-CRYPT"),
    rb"/JBIG2Decode": ("Suspicious compression filter (/JBIG2Decode) detected", 8, "BIN-JBIG2"),
    rb"<template": ("Specific threats detected: XFA/SOAP Attack", 13, "BIN-XFA-SOAP"),
    rb"<subform": ("Specific threats detected: XFA/SOAP Attack", 13, "BIN-XFA-SOAP"),
    rb"<img\s+src=": ("XSS injection attempt detected via HTML tag", 12, "BIN-XSS"),
    rb"onerror\s*=": ("XSS injection attempt detected via HTML tag", 12, "BIN-XSS"),
    rb'method="soap"': ("Specific threats detected: XFA/SOAP Attack", 13, "BIN-XFA-SOAP"),
    rb'soapAction': ("Specific threats detected: XFA/SOAP Attack", 13, "BIN-XFA-SOAP"),
    rb"vnd\.sun\.star\.expand": ("Specific threats detected: Environment Leak Pattern (LibreOffice)", 12, "BIN-ENV-LEAK"),
    rb"<!DOCTYPE": ("XXE Injection Attempt", 13, "BIN-XXE"),
    rb"<!ENTITY": ("XXE Injection Attempt", 13, "BIN-XXE"),
    rb"SYSTEM\s+[\"']": ("XXE Injection Attempt", 13, "BIN-XXE"),
    rb"PUBLIC\s+[\"']": ("XXE Injection Attempt", 13, "BIN-XXE"),
    rb"file://": ("XXE Injection Attempt", 13, "BIN-XXE"),
    rb"expect://": ("XXE Injection Attempt", 13, "BIN-XXE"),
}

# 2.3 CLASSIFICATION MAPS (SCRIPT_TYPE_MAP)

SCRIPT_TYPE_MAP = {
    rb"/JavaScript": "JavaScript",
    rb"/JS": "JavaScript",
    rb"/JS\b": "JavaScript",
    rb"/JS\s*\(": "JavaScript",
    rb"application/x-formcalc": "XFA/FormCalc",
    rb"<\?xml-stylesheet": "XSLT/XML",
    rb"<template": "XFA/XML-Form",
    rb"<subform": "XFA/XML-Form",
    rb'method="soap"': "XFA/SOAP Payload",
    rb'soapAction': "XFA/SOAP Payload",
    rb"<img\s+src=": "Stored XSS Payload",
    rb"onerror\s*=": "Stored XSS Payload",
    rb"vnd\.sun\.star\.expand": "Environment Leak Exploit",
    rb"<!DOCTYPE": "XML/XXE Payload",
    rb"<\?xml": "XML/XXE Payload"
}

AGGREGATOR_PATTERNS = set(SCRIPT_TYPE_MAP.keys())

# 2.4 Raw regex primitives

OCTAL_ESCAPE = re.compile(rb"\\[0-7]{2,3}")
HEX_ESCAPE = re.compile(rb"#[0-9A-Fa-f]{2}")

B64_PATTERN = re.compile(r'(?:[A-Za-z0-9+/]{4}){10,}(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?')
BTC_ADDRESS = re.compile(r'\b[13][a-km-zA-HJ-NP-Z1-9]{25,34}\b')

IP_PATTERN = re.compile(r'\b(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\b')
URL_PATTERN = re.compile(r'\b(?:https?|ftp|ftps|file|smb|ssh|telnet|gopher|ldap|mailto|news|nntp|irc|data|javascript|ws|wss|vnd\.sun\.star\.expand)://[^\s"\'\)\(\}\{><,]+', re.IGNORECASE)
UNC_PATTERN = re.compile(r'(?:\\\\|\\\\\\\\)(?:https?://)?[a-zA-Z0-9.-]+\\[^\s\)\>]+', re.IGNORECASE)
JS_URL_PATTERN = re.compile(
    r'(?:(?:cPath|url|uri|location|src|cURL|action|target|soapAction)\s*[:=]\s*(?:encodeURI\s*\(\s*)?["\']?|'
    r'(?:app\.launchURL|this\.getURL|getURL|launchURL)\s*\(\s*(?:encodeURI\s*\(\s*)?["\'])'
    r'([^"\'\s\)\+]+)',
    re.IGNORECASE
)

# ==========================================================================================
# INTEGRITY CHECK
# ==========================================================================================

_ALL_VOCAB = {
    "SHORTENERS": SHORTENERS,
    "SUSPICIOUS_KEYWORDS": SUSPICIOUS_KEYWORDS,
    "MALICIOUS_PARAMS": MALICIOUS_PARAMS,
    "SUSPICIOUS_WORDS": SUSPICIOUS_WORDS,
    "HACKING_TOOLS": HACKING_TOOLS,
    "SUSPICIOUS_SOURCE_INDICATORS": SUSPICIOUS_SOURCE_INDICATORS,
    "SUSPICIOUS_URI_KEYWORDS": SUSPICIOUS_URI_KEYWORDS,
    "NAVIGATION_ACTIONS": NAVIGATION_ACTIONS,
    "DEST_FIT_TYPES": DEST_FIT_TYPES,
    "SUSPICIOUS_NAME_KEYS": SUSPICIOUS_NAME_KEYS,
    "AA_SILENT_TRIGGERS": AA_SILENT_TRIGGERS,
    "SUSPICIOUS_STREAM_FILTERS": SUSPICIOUS_STREAM_FILTERS,
    "SUSPICIOUS_KEYS": SUSPICIOUS_KEYS,
}

for _name, _lst in _ALL_VOCAB.items():
    _dupes = sorted({x for x in _lst if _lst.count(x) > 1})
    if _dupes:
        logger.warning("Duplicate entries in signature list %s: %s", _name, _dupes)