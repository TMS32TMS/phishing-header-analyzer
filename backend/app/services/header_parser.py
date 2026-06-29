"""
Email header parsing service.

This module handles the extraction of structured data from raw email headers.
It uses Python's built-in 'email' library (from the standard library) which
implements RFC 2822/5322 compliant message parsing.

SOC Analyst Context:
Manual header analysis requires reading through dozens of lines of technical
text. This parser automates the extraction of key forensic indicators:
- The true sending path (Received headers)
- Authentication results (SPF, DKIM, DMARC verdicts)
- Structural anomalies (mismatched Return-Path, suspicious Message-ID)
"""

from email.parser import HeaderParser
from email.policy import default
import re
from typing import List
from app.models import HopInfo, AuthenticationResults


def parse_raw_headers(raw_headers: str) -> dict:
    """
    Parse a raw email header string and extract structured information.
    
    Args:
        raw_headers: Complete email headers as a single string
        
    Returns:
        Dictionary containing extracted header fields and parsed data
        
    How It Works:
        1. Python's email.parser reads the headers and creates a message object
        2. We extract standard fields using dictionary-style access
        3. Received headers are parsed individually to extract hop details
        4. Authentication-Results header is parsed for SPF/DKIM/DMARC verdicts
    """
    
    # Step 1: Parse the raw headers into a structured message object
    # The HeaderParser class handles the RFC-compliant parsing
    # 'default' policy ensures modern email format compliance
    parser = HeaderParser(policy=default)
    message = parser.parsestr(raw_headers)
    
    # Step 2: Extract standard headers
    # These are simple key-value lookups
    from_address = message.get('From', '')
    to_address = message.get('To', '')
    subject = message.get('Subject', '')
    date = message.get('Date', '')
    return_path = message.get('Return-Path', '')
    message_id = message.get('Message-ID', '')
    
    # Step 3: Parse Received headers
    # get_all() returns all occurrences of a header (there can be multiple Received headers)
    # They come in order from newest (top) to oldest (bottom)
    received_headers = message.get_all('Received', [])
    hops = _parse_received_headers(received_headers)
    
    # Step 4: Parse Authentication-Results header
    auth_header = message.get('Authentication-Results', '')
    authentication = _parse_authentication_results(auth_header)

    # Step 5: Extract DKIM signature details
    dkim_details = extract_dkim_signature_details(raw_headers)
    
    return {
        'from_address': from_address.strip(),
        'to_address': to_address.strip(),
        'subject': subject.strip(),
        'date': date.strip(),
        'return_path': return_path.strip(),
        'message_id': message_id.strip(),
        'received_hops': hops,
        'authentication': authentication,
        'dkim_details': dkim_details
    }


def _parse_received_headers(received_headers: List[str]) -> List[HopInfo]:
    """
    Parse individual Received headers to extract hop details.
    
    Each Received header contains information about one server that
    handled the email. The format is typically:
    Received: from [sending_server] ([IP]) by [receiving_server] with [protocol]; [timestamp]
    
    Args:
        received_headers: List of raw Received header strings
        
    Returns:
        List of HopInfo objects, ordered from origin (first) to destination (last)
        
    SOC Analyst Context:
    Received headers are the most important forensic evidence in an email.
    They cannot be forged by the attacker for servers they don't control.
    Reading them bottom-to-top reveals the true path of the email.
    """
    
    hops = []
    
    # Process headers in reverse order (oldest first = origin of the email)
    for i, header in enumerate(reversed(received_headers)):
        hop_data = {
            'hop_number': i + 1,
        }
        
        # Extract 'from' portion: the server that sent this email to the next hop
        from_match = re.search(r'from\s+(\S+)', header, re.IGNORECASE)
        if from_match:
            hop_data['from_server'] = from_match.group(1)
        
        # Extract 'by' portion: the server that received this email
        by_match = re.search(r'by\s+(\S+)', header, re.IGNORECASE)
        if by_match:
            hop_data['by_server'] = by_match.group(1)
        
        # Extract protocol: ESMTPS, SMTP, ESMTP, etc.
        protocol_match = re.search(r'with\s+(\S+)', header, re.IGNORECASE)
        if protocol_match:
            hop_data['protocol'] = protocol_match.group(1)
        
        # Extract timestamp: when this hop occurred
        # Timestamps are typically at the end of the header, separated by semicolon
        timestamp_match = re.search(r';(.+)$', header)
        if timestamp_match:
            hop_data['timestamp'] = timestamp_match.group(1).strip()
        
        # Extract IP address from square brackets
        # IPs in Received headers are usually enclosed in [brackets]
        ip_match = re.search(r'\[(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\]', header)
        if ip_match:
            hop_data['ip_address'] = ip_match.group(1)
        
        hops.append(HopInfo(**hop_data))
    
    return hops

def extract_dkim_signature_details(raw_headers: str) -> dict:
    """
    Extract DKIM signature parameters from raw headers.
    
    This parses the DKIM-Signature header to extract the domain (d=)
    and selector (s=) needed for DNS verification of the public key.
    
    Professional Context:
    Multiple DKIM signatures can exist on a single email (e.g., when
    forwarded through mailing lists, each server may add its own signature).
    We extract all of them and analyze each.
    
    Args:
        raw_headers: Complete raw email headers
        
    Returns:
        Dictionary with list of DKIM signatures found
    """
    
    signatures = []
    
    # Find all DKIM-Signature headers (there can be multiple)
    # The header may span multiple lines (folded headers)
    # We use a regex that captures multi-line folded values
    
    # Pattern matches from "DKIM-Signature:" until the next header or end
    dkim_pattern = r'DKIM-Signature:(.*?)(?=\n\S|\Z)'
    dkim_matches = re.findall(dkim_pattern, raw_headers, re.DOTALL | re.IGNORECASE)
    
    for dkim_text in dkim_matches:
        sig_data = {}
        
        # Extract domain (d=)
        d_match = re.search(r'd=([^;]+)', dkim_text)
        if d_match:
            sig_data['domain'] = d_match.group(1).strip()
        
        # Extract selector (s=)
        s_match = re.search(r's=([^;]+)', dkim_text)
        if s_match:
            sig_data['selector'] = s_match.group(1).strip()
        
        # Extract algorithm (a=)
        a_match = re.search(r'a=([^;]+)', dkim_text)
        if a_match:
            sig_data['algorithm'] = a_match.group(1).strip()
        
        # Extract signed headers (h=)
        h_match = re.search(r'h=([^;]+)', dkim_text)
        if h_match:
            # Split the header list on colons
            headers_raw = h_match.group(1).strip()
            sig_data['signed_headers'] = [h.strip() for h in headers_raw.split(':')]
        
        # Extract body hash (bh=) - just store first 20 chars for display
        bh_match = re.search(r'bh=([^;]+)', dkim_text)
        if bh_match:
            bh_value = bh_match.group(1).strip()
            sig_data['body_hash'] = bh_value[:20] + "..." if len(bh_value) > 20 else bh_value
        
        if sig_data:
            signatures.append(sig_data)
    
    return {
        'dkim_signatures': signatures,
        'signature_count': len(signatures)
    }


def _parse_authentication_results(auth_header: str) -> AuthenticationResults:
    """
    Parse the Authentication-Results header to extract SPF, DKIM, DMARC verdicts.
    
    This header is added by the receiving mail server and contains the results
    of all authentication checks it performed. Major providers (Gmail, Outlook)
    add this header automatically.
    
    Format example:
    Authentication-Results: mx.google.com;
           spf=pass (google.com: domain of sender@example.com designates 1.2.3.4 as permitted sender) smtp.mailfrom=sender@example.com;
           dkim=pass header.i=@example.com;
           dmarc=pass (p=REJECT sp=REJECT dis=NONE) header.from=example.com
    
    Args:
        auth_header: Raw Authentication-Results header string
        
    Returns:
        AuthenticationResults object with parsed verdicts
    """
    
    result = AuthenticationResults()
    
    if not auth_header:
        return result
    
    # Extract SPF result
    spf_match = re.search(r'spf=(\w+)', auth_header)
    if spf_match:
        result.spf_result = spf_match.group(1)
    
    # Extract SPF domain (the domain that was checked)
    spf_domain_match = re.search(r'smtp\.mailfrom=(\S+)', auth_header)
    if spf_domain_match:
        result.spf_domain = spf_domain_match.group(1)
    
    # Extract DKIM result
    dkim_match = re.search(r'dkim=(\w+)', auth_header)
    if dkim_match:
        result.dkim_result = dkim_match.group(1)
    
    # Extract DKIM domain (the signing domain)
    dkim_domain_match = re.search(r'header\.i=@(\S+)', auth_header)
    if dkim_domain_match:
        result.dkim_domain = dkim_domain_match.group(1)
    
    # Extract DMARC result
    dmarc_match = re.search(r'dmarc=(\w+)', auth_header)
    if dmarc_match:
        result.dmarc_result = dmarc_match.group(1)
    
    # Extract DMARC policy
    dmarc_policy_match = re.search(r'p=(\w+)', auth_header)
    if dmarc_policy_match:
        result.dmarc_policy = dmarc_policy_match.group(1)
    
    return result