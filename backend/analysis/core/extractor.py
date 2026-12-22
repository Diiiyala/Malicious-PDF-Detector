import logging
from analysis.utils.models import ExtractedContent
from analysis.utils.text_extractor import extract_text_and_visuals
from analysis.detectors.binary import LiteralScan, decode_pdf_literal

logger = logging.getLogger(__name__)

def extract_all_data(reader, raw_file_content, filename) -> ExtractedContent:
    content = ExtractedContent(filename=filename, raw_binary=raw_file_content)
    
    # 1. Metadata
    if reader and reader.metadata:
        content.metadata_dict = reader.metadata
        
    # 2. Text
    if reader:
        try:
            text_data = extract_text_and_visuals(reader) 
            content.extracted_text = text_data["text"]
            content.visual_anomalies = text_data["anomalies"]
            content.image_only_pages = text_data["image_only_pages"]
            content.has_malformed_pages_tree = text_data["malformed_tree"]
            if text_data["incomplete"]:
                content.incomplete_modules.add("text_extraction")
            
        except Exception as e:
            logger.warning("Text extraction failed: %s", e)
            content.extracted_text = ""
            content.incomplete_modules.add("text_extraction")
        
    # 3. URI
    for raw_uri, _ in LiteralScan(raw_file_content, rb'/URI\s*\('):
        uri = decode_pdf_literal(raw_uri)
        if uri:
            content.extracted_urls.add(uri)
    
    # 4. Encryption Status
    if reader and reader.is_encrypted:
        content.has_encryption = True

    return content