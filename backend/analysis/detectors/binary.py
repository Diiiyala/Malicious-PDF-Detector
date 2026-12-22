import re, ipaddress
from analysis.utils.models import ExtractedContent, Threat
from analysis.utils.normalizer import normalize_all, decode_pdf_octal, decode_pdf_hex_names
from analysis.detectors.structure.evasion import decode_name_escapes
from analysis.signatures import (
    SUSPICIOUS_URI_KEYWORDS,
    STRUCTURE_PATTERNS,
    CONTENT_PATTERNS,
    SCRIPT_TYPE_MAP,
    AGGREGATOR_PATTERNS,
    OCTAL_ESCAPE,
    HEX_ESCAPE,
)

INLINE_STRING_WINDOW = 24

MAX_LITERAL_BYTES = 8192
MAX_LITERAL_SCAN_BYTES = 8 * 1024 * 1024
STRUCTURAL_CHECK_COST = 160
TRUNCATED_PREVIEW_CHARS = 200

LITERAL_TOKEN_PATTERN = re.compile(rb'\\.|[()]', re.DOTALL)

OPEN_ACTION_NAME = re.compile(rb"/OpenAction(?![A-Za-z0-9])", re.IGNORECASE)


def analyze_binary(content: ExtractedContent, aggregator=None) -> list[Threat]:
    threats = []
    file_content = content.raw_binary
    
    if not file_content:
        return threats
    
    # ------------------------------------------------------------------
    # 1. Extract standard paths & URIs
    # ------------------------------------------------------------------

    threats.extend(extract_embedded_paths(file_content))  
    threats.extend(extract_hidden_uris(file_content))
    
    # ------------------------------------------------------------------
    # 2. Structure-based detection
    # ------------------------------------------------------------------

    scan_view = decode_name_escapes(file_content)

    single_open_action = len(OPEN_ACTION_NAME.findall(scan_view)) == 1

    for pattern, (desc, severity, t_id) in STRUCTURE_PATTERNS.items():
        if t_id == "BIN-STR-OPEN" and content.has_plain_open_action and single_open_action:
            continue

        if any(is_structural_match(scan_view, m.start())
               for m in re.finditer(pattern, scan_view, re.IGNORECASE)):
            threats.append(Threat(
                id=t_id, category="Binary Structure", severity=severity,
                description=desc, location="Raw Binary"
            ))
                          
    # ------------------------------------------------------------------
    # 3. Content-based detection & Script Aggregation
    # ------------------------------------------------------------------
    processed_snippets = set()
    last_accepted_offset = None

    all_matches = [
        (match.start(), pattern, match, desc, severity, t_id)
        for pattern, (desc, severity, t_id) in CONTENT_PATTERNS.items()
        for match in re.finditer(pattern, file_content, re.IGNORECASE)
    ]
    all_matches.sort(key=lambda m: m[0])

    for start, pattern, match, desc, severity, t_id in all_matches:
        if not is_structural_match(file_content, start):
            continue

        # ----------------------------------------------------------
        # Contextual Detection
        # ----------------------------------------------------------

        context = detect_pdf_context(file_content, start)
        context_str = ", ".join(context)
        keyword_found = match.group(0).decode('utf-8', errors='ignore').strip()

        threats.append(Threat(
            id=t_id,
            category="Binary Content",
            severity=severity,
            description=f"{desc} (Found: '{keyword_found}')",
            location=f"Offset: {start} [Context: {context_str}]"
        ))

        # ----------------------------------------------------------
        # Aggregator Extraction
        # ----------------------------------------------------------

        if aggregator and pattern in AGGREGATOR_PATTERNS:
            detected_type = SCRIPT_TYPE_MAP.get(pattern, "Binary Discovery")

            if last_accepted_offset is not None and abs(start - last_accepted_offset) < 1500:
                continue

            if detected_type in ["XFA/SOAP Payload", "XML/XXE Payload", "Environment Leak Exploit", "XFA/XML-Form", "XSLT/XML"]:
                raw_chunk = file_content[start:start + 1500]
                snippet = raw_chunk.decode('utf-8', errors='ignore')

                if "xml-stylesheet" in snippet and "?>" in snippet:
                    snippet = snippet.split("?>")[0] + "?>"
                elif "endstream" in snippet:
                    snippet = snippet.split("endstream")[0] + "endstream"
                elif "</xdp:xdp>" in snippet:
                    snippet = snippet.split("</xdp:xdp>")[0] + "</xdp:xdp>"
                elif "</template>" in snippet:
                    snippet = snippet.split("</template>")[0] + "</template>"

                clean_snippet = snippet.strip()
            else:
                raw_chunk = file_content[start:start + 1000]
                paren_start = raw_chunk.find(b'(', 0, INLINE_STRING_WINDOW)

                if paren_start != -1:
                    depth = 0
                    chunk_content = bytearray()

                    for i in range(paren_start, len(raw_chunk)):
                        char = raw_chunk[i]
                        if char == ord(b'('):
                            depth += 1
                            chunk_content.append(char)
                        elif char == ord(b')'):
                            depth -= 1
                            chunk_content.append(char)
                            if depth == 0:
                                break
                            continue
                        else:
                            chunk_content.append(char)

                    snippet = chunk_content.decode('utf-8', errors='ignore')
                else:
                    continue

                clean_snippet = snippet.strip()
                while True:
                    prev_len = len(clean_snippet)
                    clean_snippet = re.sub(r'^(?:/JavaScript|/JS)\b', '', clean_snippet, flags=re.IGNORECASE).strip()
                    clean_snippet = re.sub(r'^\(\s*', '', clean_snippet).strip()

                    if len(clean_snippet) == prev_len:
                        break

                if clean_snippet.endswith(')'):
                    clean_snippet = clean_snippet[:-1].strip()

            normalized_snippet = normalize_all(clean_snippet)

            if not is_readable_snippet(normalized_snippet):
                continue

            if normalized_snippet not in processed_snippets and normalized_snippet.strip():
                last_accepted_offset = start
                processed_snippets.add(normalized_snippet)
                aggregator.add_script(normalized_snippet, f"Raw Binary Scan (Pos: {start})", script_type=detected_type)

    return threats

# -----------------------------------------------------------------------
#  Helpers
# -----------------------------------------------------------------------     
        
def is_readable_snippet(text: str, min_printable: float = 0.9, min_length: int = 3) -> bool:

    if not text or len(text.strip()) < min_length:
        return False

    printable = sum(1 for c in text if 32 <= ord(c) <= 126 or c in "\t\n\r")
    return printable / len(text) >= min_printable


def is_structural_match(file_content: bytes, position: int, radius: int = 80) -> bool:

    lo = max(0, position - radius)
    hi = min(len(file_content), position + radius)
    window = file_content[lo:hi]
    if not window:
        return False
    printable = sum(1 for b in window if 32 <= b <= 126 or b in (9, 10, 13))
    return printable / len(window) >= 0.80


def detect_pdf_context(file_content, position):
    search_window = file_content[max(0, position - 3000):position]

    context_checks = [
        (rb"/AcroForm", "/AcroForm"),
        (rb"/XFA", "/XFA stream"),
        (rb"/Metadata", "/Metadata"),
        (rb"/Subtype\s*/XML", "XML stream"),
        (rb"/EmbeddedFile", "/EmbeddedFile stream"),
        (rb"/ObjStm", "/ObjStm"),
        (rb"/Names", "/Names object"),
        (rb"/EmbeddedFiles", "/EmbeddedFiles object"),
    ]

    detected = []
    for pattern, label in context_checks:
        if re.search(pattern, search_window, re.IGNORECASE):
            detected.append(label)

    return detected or ["/Unknown"]

def decode_pdf_literal(raw: bytes) -> str:
    value = raw.decode("utf-8", errors="ignore").strip()
    value = decode_pdf_octal(value)
    return decode_pdf_hex_names(value)


def is_valid_ip(text: str) -> bool:
    try:
        ipaddress.ip_address(text)
        return True
    except Exception:
        return False

def contains_ip(text: str) -> bool:
    candidates = re.findall(r'(?:\d{1,3}\.){3}\d{1,3}', text)
    for candidate in candidates:
        if is_valid_ip(candidate):
            return True
    return False

def extract_pdf_literal_raw(data: bytes, start_pos: int) -> tuple[bytes, bool]:

    end = min(len(data), start_pos + MAX_LITERAL_BYTES)
    depth = 1

    for token in LITERAL_TOKEN_PATTERN.finditer(data, start_pos, end):
        if token.group() == b"(":
            depth += 1
        elif token.group() == b")":
            depth -= 1
            if depth == 0:
                return data[start_pos:token.start()], False

    return data[start_pos:end], end < len(data)


class LiteralScan:

    def __init__(self, data: bytes, pattern: bytes):
        self.data = data
        self.pattern = pattern
        self.truncated = False
        self.budget_exhausted = False

    def __iter__(self):
        budget = MAX_LITERAL_SCAN_BYTES

        for match in re.finditer(self.pattern, self.data):
            if budget <= 0:
                self.budget_exhausted = True
                return

            budget -= STRUCTURAL_CHECK_COST
            if not is_structural_match(self.data, match.start()):
                continue

            raw, truncated = extract_pdf_literal_raw(self.data, match.end())
            budget -= len(raw)
            self.truncated = self.truncated or truncated
            yield raw, truncated

    def limit_threats(self, key: str) -> list[Threat]:
        threats = []

        if self.truncated:
            threats.append(Threat(
                id="BIN-LITERAL-LONG", category="Binary Structure", severity=9,
                description=f"Unterminated or oversized {key} string (only the first {MAX_LITERAL_BYTES} bytes were analyzed)",
                location="Raw Binary"
            ))

        if self.budget_exhausted:
            threats.append(Threat(
                id="BIN-SCAN-LIMIT", category="Binary Structure", severity=10,
                description=f"Excessive {key} strings, scan limit reached and the rest were not analyzed (Potential Denial of Service)",
                location="Raw Binary"
            ))

        return threats


def preview(value: str, truncated: bool) -> str:
    return value[:TRUNCATED_PREVIEW_CHARS] + "..." if truncated else value


def extract_hidden_uris(file_content: bytes) -> list[Threat]:
    threats = []

    scan = LiteralScan(file_content, rb'/URI\s*\(')

    for raw_value, truncated in scan:
        uri = decode_pdf_literal(raw_value)

        if not uri:
            continue

        uri_lower = uri.lower()
        suspicious = (any(k in uri_lower for k in SUSPICIOUS_URI_KEYWORDS) or contains_ip(uri))
        obfuscated = bool(OCTAL_ESCAPE.search(raw_value) or HEX_ESCAPE.search(raw_value))

        if obfuscated:
            threats.append(Threat(
                id="URI-OBFUSCATED", category="Network / Links",
                severity=10 if suspicious else 9,
                description=f"Obfuscated URI detected (escaped encoding decodes to '{preview(uri, truncated)}')",
                location="Raw Binary"
            ))

        elif suspicious:
            threats.append(Threat(
                id="URI-DETECTED", category="Network / Links", severity=8,
                description=f"Suspicious URI detected ('{preview(uri, truncated)}')", location="Raw Binary"
            ))

    threats.extend(scan.limit_threats("/URI"))

    for match in re.finditer(rb'/URI\s*<([0-9A-Fa-f]+)>', file_content):
        if not is_structural_match(file_content, match.start()):
            continue
        try:
            uri = bytes.fromhex(match.group(1).decode()).decode("utf-8", errors="ignore").strip()

            if not uri:
                continue

            uri_lower = uri.lower()
            suspicious = (any(k in uri_lower for k in SUSPICIOUS_URI_KEYWORDS) or contains_ip(uri))

            threats.append(Threat(
                id="URI-DETECTED-HEX", category="Network / Links",
                severity=10 if suspicious else 9,
                description=f"Hex-encoded URI detected ('{uri}')", location="Raw Binary"
            ))
        except Exception:
            pass

    return threats

def extract_embedded_paths(file_content) -> list[Threat]:
    threats = []

    scan = LiteralScan(file_content, rb'/F\s*\(')

    for raw_value, truncated in scan:
        path = decode_pdf_literal(raw_value)

        if not path: continue
        if "endstream" in path.lower() or "endobj" in path.lower(): continue

        path_lower = path.lower()

        suspicious = (
            any(k in path_lower for k in SUSPICIOUS_URI_KEYWORDS)
            or contains_ip(path)
        )

        very_long = len(path) > 500 and not truncated

        if suspicious or very_long:
            severity = 11

            if re.search(r'(powershell|cmd\.exe|wscript|cscript)', path_lower):
                severity = 12

            threats.append(Threat(
                id="BIN-REMOTE-PATH", category="Binary Discovery", severity=severity,
                description=f"Remote path detected (/F) ('{preview(path, truncated)}')", location="Raw Binary"
            ))

    threats.extend(scan.limit_threats("/F"))
    return threats