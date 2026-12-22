import re
from analysis.signatures import (
    SHORTENERS, SUSPICIOUS_KEYWORDS, MALICIOUS_PARAMS, PAGE_TEXT_GENERIC_WORDS,
    IP_PATTERN, URL_PATTERN, UNC_PATTERN, JS_URL_PATTERN,
)

def analyze_links(text, page_text=False):
    findings = []
    indicators = {"network": False}
    current_found_urls = []
    
    js_links = JS_URL_PATTERN.findall(text)
    staged_urls = set()
    
    # -------------------------------------------------------------------------
    # 1. Detect JS-staged URLs
    # -------------------------------------------------------------------------
    
    for link in js_links:
        current_found_urls.append(link)
        if URL_PATTERN.match(link) or IP_PATTERN.search(link):
            staged_urls.add(link)
            indicators["network"] = True
    
    if staged_urls:
        sorted_urls_str = ", ".join(sorted(list(staged_urls)))
        findings.append(f"ALERT: Hidden JS-staged URLs detected: [ {sorted_urls_str} ]")
            
    # -------------------------------------------------------------------------
    # 2. Detect suspicious paths & URLs
    # -------------------------------------------------------------------------
    
    unc_paths = UNC_PATTERN.findall(text)
    for unc in unc_paths:
        findings.append(f"ALERT: UNC path detected (Potential NTLM Hash Theft): {unc}")
        indicators["network"] = True
        
    urls = URL_PATTERN.findall(text)
    suspicious_hosts = []
    
    for url in urls:
        c_url = url.strip('()<>[]"\'').lower()
        
        base_url, _, query = c_url.partition("?")
        matched = {
            x for x in MALICIOUS_PARAMS
            if re.search(r'\b' + re.escape(x) + r'\b', query)
            or (not (page_text and x in PAGE_TEXT_GENERIC_WORDS)
                and re.search(r'\b' + re.escape(x) + r'\b', base_url))
        }

        if matched:
            findings.append(f"ALERT: Suspicious link detected ({url})")
            indicators["network"] = True
            
        domain_match = re.search(r'https?://([^/]+)', c_url)
        domain = domain_match.group(1) if domain_match else ""

        if IP_PATTERN.search(domain):
            findings.append(f"ALERT: Direct IP access detected: {domain}")
            indicators["network"] = True

        is_shortener = any(domain == s or domain.endswith("." + s) for s in SHORTENERS)
        if is_shortener or any(k in domain for k in SUSPICIOUS_KEYWORDS):
            suspicious_hosts.append(domain)
            indicators["network"] = True
        
        query_params = re.findall(r'[?&]([^=&]+)', c_url)
        if any(p in MALICIOUS_PARAMS for p in query_params):
            findings.append(f"ALERT: Malicious parameter key detected in URL")
            indicators["network"] = True

    if suspicious_hosts:
        unique_hosts = sorted(list(set(suspicious_hosts)))
        findings.append(f"ALERT: Suspicious hosts detected: {', '.join(unique_hosts)}")
            
    return findings, indicators, unc_paths, current_found_urls