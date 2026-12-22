import re, logging
from pypdf.errors import LimitReachedError
from analysis.utils.models import Threat
from analysis.detectors.structure.collector import ThreatCollector
from analysis.detectors.content import scan_text
from analysis.detectors.structure.names import (
    PLAIN_ATTACHMENT_SEVERITY, classify_embedded_files, is_plain_attachment,
)
from analysis.signatures import SUSPICIOUS_STREAM_FILTERS, AA_SILENT_TRIGGERS

logger = logging.getLogger(__name__)

MAX_OBJECTS = 500_000
MAX_UNINDEXED_OBJECTS = 200
FREE_GENERATION = 65535
OBJECT_HEADER_PATTERN = re.compile(rb"(?<!\d)(\d{1,10})\s{1,8}\d{1,5}\s{1,8}obj\b")

PS_FUNC_MAX_BYTES = 256 * 1024
PS_SPLIT_PATTERN = re.compile(r"[\s{}\[\]]+")
PS_NUMBER_PATTERN = re.compile(r"^[+-]?(\d+#[0-9A-Za-z]+|\d+\.?\d*([eE][+-]?\d+)?|\.\d+([eE][+-]?\d+)?)$")
PS_CALCULATOR_OPERATORS = {
    "abs", "add", "atan", "ceiling", "cos", "cvi", "cvr", "div", "exp", "floor",
    "idiv", "ln", "log", "mod", "mul", "neg", "round", "sin", "sqrt", "sub", "truncate",
    "and", "bitshift", "eq", "false", "ge", "gt", "le", "lt", "ne", "not", "or", "true", "xor",
    "copy", "dup", "exch", "index", "pop", "roll", "if", "ifelse",
}


def decode_pdf_text(raw: bytes) -> str:
    if raw[:2] in (b"\xfe\xff", b"\xff\xfe"):
        return raw.decode("utf-16", errors="ignore")
    return raw.decode("utf-8", errors="ignore")


def resolve_script_text(value):
    if value is None:
        return None

    if hasattr(value, "get_object"):
        value = value.get_object()

    if hasattr(value, "get_data"):
        return decode_pdf_text(value.get_data())

    if isinstance(value, bytes):
        return decode_pdf_text(value)

    if isinstance(value, str):
        return str(value)

    return None


def collect_object_numbers(reader, raw_binary=b""):
    indexed = set(reader.xref_objStm)
    for generation, entries in reader.xref.items():
        if generation != FREE_GENERATION:
            indexed.update(entries)

    unindexed = set()
    truncated = False
    for match in OBJECT_HEADER_PATTERN.finditer(raw_binary):
        number = int(match.group(1))
        if number in indexed or number in unindexed:
            continue
        if len(unindexed) >= MAX_UNINDEXED_OBJECTS:
            truncated = True
            break
        unindexed.add(number)

    numbers = sorted(indexed) + sorted(unindexed)
    if len(numbers) > MAX_OBJECTS:
        truncated = True
        numbers = numbers[:MAX_OBJECTS]

    return numbers, truncated


def analyze_streams_and_objects(reader, aggregator=None, raw_binary=b"", incomplete=None, scanned_files=()) -> list[Threat]:
    threats = []
    collector = ThreatCollector("Stream/Object")
    add_threat = collector.add
    visited_objects = set()
    all_obj_nums, truncated = collect_object_numbers(reader, raw_binary)

    def mark_incomplete():
        if incomplete is not None:
            incomplete.add("structure")

    if truncated:
        mark_incomplete()

    # ---------------------------------------------------------------------
    # Process Individual Objects
    # ---------------------------------------------------------------------

    def process_obj(obj, location_label):
        try:
            if hasattr(obj, "get_object"):
                obj = obj.get_object()

            if obj is None: return

            obj_id = id(obj)
            if obj_id in visited_objects: return
            visited_objects.add(obj_id)

            if isinstance(obj, dict):

                # 1. Metadata XML / XXE Scan
                if obj.get("/Type") == "/Metadata":
                    try:
                        raw_xml = obj.get_data().decode("utf-8", errors="ignore")
                        xml_threats = scan_text(raw_xml, aggregator=aggregator)
                        for t in xml_threats:
                            t.category = "Stream/Object"
                            t.location = f"{location_label} (Metadata XML)"
                            threats.append(t)
                    except (MemoryError, LimitReachedError):
                        logger.warning("Metadata stream in %s exceeded memory limits while decompressing", location_label)
                        add_threat("STR-OBJ-BOMB", 10, "Metadata stream exceeded memory limits while decompressing (Potential Decompression Bomb)", location_label)
                    except Exception as e:
                        logger.warning("Metadata XML stream analysis failed: %s", e)
                        mark_incomplete()

                # 2. FontMatrix Injection Detection (CVE-2024-4367)
                if "/FontMatrix" in obj:
                    matrix_str = str(obj["/FontMatrix"])
                    if re.search(r'[a-zA-Z]{4,}', matrix_str):
                        keywords = ["fetch", "eval", "function", "xmlhttp", "axios", "xml", "script"]
                        if any(k in matrix_str.lower() for k in keywords):
                            add_threat("STR-OBJ-FONT-JS", 12, "Scripting indicator found in font object", location_label)

                # 3. Remote Resource References
                if "/F" in obj:
                    f_val = obj.get("/F")
                    if hasattr(f_val, "get_object"): f_val = f_val.get_object()

                    attachment = None
                    if isinstance(f_val, int) and "/FS" in obj:
                        f_val = obj.get("/FS")
                        if hasattr(f_val, "get_object"): f_val = f_val.get_object()
                        if isinstance(f_val, dict) and "/EF" in f_val:
                            attachment = f_val

                    if attachment is not None:
                        name = str(attachment.get("/UF") or attachment.get("/F") or "Unnamed")
                        severity = PLAIN_ATTACHMENT_SEVERITY if is_plain_attachment(attachment) else 9
                        add_threat("STR-ANNOT-EMBEDDED", severity, f"Embedded file attached to a page: '{name}'", location_label)
                        for t in classify_embedded_files({name: attachment}):
                            t.location = location_label
                            threats.append(t)

                    elif obj.get("/Subtype") == "/Image" or "/FS" in obj:
                        f_path = str(f_val.get("/F")) if isinstance(f_val, dict) and "/F" in f_val else str(f_val)
                        add_threat("STR-OBJ-REMOTE-RES", 12, f"Remote resource reference detected (Path: {f_path})", location_label)

                # 4. JavaScript Injection
                if "/JS" in obj or "/JavaScript" in obj:
                    js_content = obj.get("/JS")
                    if js_content is None:
                        js_content = obj.get("/JavaScript")

                    content_to_scan = None
                    try:
                        content_to_scan = resolve_script_text(js_content)
                    except (MemoryError, LimitReachedError):
                        add_threat("STR-OBJ-BOMB", 10, "JavaScript stream exceeded memory limits while decompressing (Potential Decompression Bomb)", location_label)
                    except Exception as e:
                        logger.warning("Could not decode JS stream: %s", e)
                        mark_incomplete()

                    if not content_to_scan or not content_to_scan.strip():
                        logger.debug("No script text carried by /JS entry in %s", location_label)
                    else:
                        try:
                            if aggregator:
                                aggregator.add_script(content_to_scan, location_label, source_object=location_label)

                            c_threats = scan_text(content_to_scan, aggregator=aggregator)
                            for t in c_threats:
                                t.category = "Stream/Object"
                                t.location = f"{location_label} (JS Stream)"
                                threats.append(t)
                        except Exception as e:
                            logger.warning("JS stream analysis failed: %s", e)
                            mark_incomplete()


                # 5. XFA / FormCalc Injection
                if "/XFA" in obj:
                    xfa_data = obj.get("/XFA")
                    try:
                        xfa_obj = xfa_data.get_object()
                        raw_xfa_bytes = xfa_obj.get_data() if hasattr(xfa_obj, "get_data") else (xfa_obj if isinstance(xfa_obj, bytes) else None)
                        if raw_xfa_bytes:
                            xfa_text = raw_xfa_bytes.decode('utf-8', errors='ignore')
                            if aggregator:
                                aggregator.add_script(xfa_text, location_label, script_type="XFA/XML-Form")

                            xfa_threats = scan_text(xfa_text, aggregator=aggregator)
                            for t in xfa_threats:
                                t.category = "Stream/Object"
                                t.location = f"{location_label} (XFA Stream)"
                                threats.append(t)
                    except (MemoryError, LimitReachedError):
                        logger.warning("XFA stream in %s exceeded memory limits while decompressing", location_label)
                        add_threat("STR-OBJ-BOMB", 10, "XFA stream exceeded memory limits while decompressing (Potential Decompression Bomb)", location_label)
                    except Exception as e:
                        logger.warning("XFA stream analysis failed: %s", e)
                        mark_incomplete()

                # 6. PostScript Calculator Function (Type 4) Injection
                if obj.get("/FunctionType") == 4 and hasattr(obj, "get_data"):
                    try:
                        ps_text = decode_pdf_text(obj.get_data()[:PS_FUNC_MAX_BYTES])
                        ps_tokens = {t for t in PS_SPLIT_PATTERN.split(ps_text) if t}
                        foreign = sorted(
                            t for t in ps_tokens
                            if t not in PS_CALCULATOR_OPERATORS and not PS_NUMBER_PATTERN.match(t)
                        )
                        if foreign:
                            shown = ", ".join(t[:60] for t in foreign[:5])
                            add_threat("STR-OBJ-PS-FUNC", 12,
                                       f"Suspicious code was found in a PostScript calculation function (Found: '{shown}')",
                                       location_label)
                            if aggregator:
                                aggregator.add_script(ps_text, location_label, script_type="PostScript Function")
                        for t in scan_text(ps_text, aggregator=aggregator):
                            t.category = "Stream/Object"
                            t.location = f"{location_label} (PostScript Function)"
                            threats.append(t)
                    except (MemoryError, LimitReachedError):
                        add_threat("STR-OBJ-BOMB", 10, "PostScript function stream exceeded memory limits while decompressing (Potential Decompression Bomb)", location_label)
                    except Exception as e:
                        logger.warning("PostScript function analysis failed: %s", e)
                        mark_incomplete()

                # 7. Suspicious Compression Filters
                filt = obj.get("/Filter")
                if filt:
                    filt_list = filt if isinstance(filt, list) else [filt]
                    for f in filt_list:
                        f_name = str(f)
                        for s_filt in SUSPICIOUS_STREAM_FILTERS:
                            if s_filt in f_name:
                                add_threat("STR-OBJ-SUSP-FILTER", 8, f"Suspicious stream filter ({f_name}) detected", location_label)

                # 8. Deep EmbeddedFile Stream Scan (HTML / JS Carriers)
                is_image = obj.get("/Subtype") == "/Image" and obj.get("/Type") != "/EmbeddedFile"
                if obj.get("/Type") == "/EmbeddedFile" or "/Subtype" in obj:
                    try:
                        if hasattr(obj, "get_data"):
                            raw_stream_data = obj.get_data()
                            if raw_stream_data:
                                decoded_stream_text = raw_stream_data.decode('utf-8', errors='ignore')
                                control = sum(1 for c in decoded_stream_text if ord(c) < 32 and c not in "\t\r\n")
                                text_like = decoded_stream_text and (control / len(decoded_stream_text)) <= 0.05
                                has_markup = any(k in decoded_stream_text.lower() for k in ["<script", "<html", "javascript:"])
                                if text_like and has_markup:
                                    if aggregator:
                                        aggregator.add_script(decoded_stream_text, f"{location_label} (Embedded)", script_type="Embedded HTML/JS Payload")

                                    reference = getattr(obj, "indirect_reference", None)
                                    already_scanned = reference is not None and reference.idnum in scanned_files
                                    emb_threats = [] if already_scanned else scan_text(decoded_stream_text, aggregator=aggregator)
                                    for t in emb_threats:
                                        t.category = "Stream/Object"
                                        t.location = f"{location_label} (Embedded File)"
                                        threats.append(t)
                    except (MemoryError, LimitReachedError):
                        logger.warning("Embedded-file stream in %s exceeded memory limits while decompressing", location_label)
                        if not is_image:
                            add_threat("STR-OBJ-BOMB", 10, "Embedded-file stream exceeded memory limits while decompressing (Potential Decompression Bomb)", location_label)
                    except Exception as e:
                        logger.warning("Embedded-file stream analysis failed: %s", e)
                        if not is_image:
                            mark_incomplete()

                # 9. Recursive Traversal of Nested Objects / Arrays
                for key, value in obj.items():
                    if isinstance(value, dict) or isinstance(value, list):
                        process_obj(value, location_label)

                # 10. Execution Triggers (Zero-Click & Events)
                if "/AA" in obj:
                    aa = obj.get("/AA")
                    try:
                        aa_obj = aa.get_object() if hasattr(aa, "get_object") else aa
                        if isinstance(aa_obj, dict):
                            if "/E" in aa_obj:
                                add_threat("STR-OBJ-AA-E", 12, "Event-based execution trigger (Mouse-over /E)", location_label)
                            elif "/PV" in aa_obj or "/PC" in aa_obj:
                                add_threat("STR-OBJ-AA-PAGE", 12, "Event-based execution trigger (Page Visibility/Close)", location_label)
                            else:
                                found_keys = [k for k in AA_SILENT_TRIGGERS if k in aa_obj]
                                if found_keys:
                                    add_threat("STR-OBJ-AA-SILENT", 12, f"Silent background trigger detected (Found: '{', '.join(found_keys)}')", location_label)
                    except Exception as e:
                        logger.debug("/AA silent-trigger analysis failed: %s", e)

                if "/Names" in obj:
                    names = obj.get("/Names")
                    try:
                        names_obj = names.get_object() if hasattr(names, "get_object") else names
                        if isinstance(names_obj, dict) and "/JavaScript" in names_obj:
                            add_threat("STR-OBJ-NAMES-JS", 12, "Document-level automatic execution trigger (/Names -> /JavaScript)", location_label)
                    except Exception as e:
                        logger.debug("/Names -> /JavaScript analysis failed: %s", e)

            elif isinstance(obj, list):
                for index, item in enumerate(obj, start=1):
                    process_obj(item, f"{location_label} (Element {index})")

        except Exception as e:
            logger.warning("Object processing failed for %s: %s", location_label, e)
            mark_incomplete()

    # ---------------------------------------------------------------------
    # Iterate Through All PDF Objects
    # ---------------------------------------------------------------------

    for obj_num in all_obj_nums:
        try:
            obj = reader.get_object(obj_num)
            if obj is not None:
                process_obj(obj, f"Obj {obj_num}")
        except Exception as e:
            logger.debug("Could not process object %s: %s", obj_num, e)
            continue

    # ---------------------------------------------------------------------
    # Deep Font Scan Inside Pages
    # ---------------------------------------------------------------------

    try:
        for i, page in enumerate(reader.pages):
            if "/Resources" in page and "/Font" in page["/Resources"]:
                fonts = page["/Resources"]["/Font"].get_object()
                for f_name in fonts:
                    process_obj(fonts[f_name], f"Page {i+1} Font:{f_name}")
    except Exception as e:
        logger.debug("Page font processing failed: %s", e)

    # ---------------------------------------------------------------------
    # Build Final Threats
    # ---------------------------------------------------------------------
    threats.extend(collector.render())
    return threats
