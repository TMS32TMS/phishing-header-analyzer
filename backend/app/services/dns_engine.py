"""
DNS Investigation Engine for email authentication verification.

This module independently queries DNS records to verify SPF, DKIM, and DMARC
authentication. Rather than trusting the Authentication-Results header (which
could be forged in compromised environments), we perform our own lookups.

SOC Analyst Context:
Independent DNS verification is critical in advanced phishing investigations.
Attackers may compromise internal mail servers that add legitimate-looking
Authentication-Results headers. Our outbound DNS queries provide a second,
trustworthy source of truth.

DNS Record Locations:
- SPF: TXT record at the domain itself (example.com)
- DKIM: TXT record at {selector}._domainkey.{domain}
- DMARC: TXT record at _dmarc.{domain}
"""

import dns.resolver
import re
from typing import Optional, Dict, List
from dataclasses import dataclass


# Configure DNS resolver
# We create a resolver instance that can be reused across lookups
# Using Google's public DNS (8.8.8.8) for reliability
# In production, you might use your organization's internal DNS
DEFAULT_RESOLVER = dns.resolver.Resolver()
DEFAULT_RESOLVER.nameservers = ['8.8.8.8', '1.1.1.1']  # Google and Cloudflare
DEFAULT_RESOLVER.timeout = 5      # 5 second timeout per query
DEFAULT_RESOLVER.lifetime = 10    # 10 second total lifetime per lookup


@dataclass
class SPFResult:
    """
    Results of SPF record lookup and validation.
    
    Attributes:
        record_found: Whether an SPF record exists
        raw_record: The complete SPF TXT record string
        mechanisms: Parsed mechanisms (ip4, include, etc.)
        qualifier: The default qualifier (-all, ~all, ?all, +all)
        explanation: Human-readable analysis
    """
    record_found: bool = False
    raw_record: Optional[str] = None
    mechanisms: List[str] = None
    qualifier: Optional[str] = None
    explanation: str = ""

    def __post_init__(self):
        if self.mechanisms is None:
            self.mechanisms = []


@dataclass
class DKIMResult:
    """
    Results of DKIM record lookup.
    
    Attributes:
        record_found: Whether a DKIM public key record exists
        selector: The selector used to find the key
        domain: The signing domain
        raw_record: The complete DKIM TXT record
        key_type: Algorithm (rsa, ed25519)
        public_key: The base64-encoded public key (truncated for display)
        explanation: Human-readable analysis
    """
    record_found: bool = False
    selector: Optional[str] = None
    domain: Optional[str] = None
    raw_record: Optional[str] = None
    key_type: Optional[str] = None
    public_key: Optional[str] = None
    explanation: str = ""


@dataclass
class DMARCResult:
    """
    Results of DMARC policy lookup.
    
    Attributes:
        record_found: Whether a DMARC record exists
        raw_record: The complete DMARC TXT record
        policy: The main policy (none, quarantine, reject)
        subdomain_policy: Policy for subdomains
        percentage: Percentage of emails to apply policy
        rua: Aggregate report destination
        ruf: Forensic report destination
        explanation: Human-readable analysis
    """
    record_found: bool = False
    raw_record: Optional[str] = None
    policy: Optional[str] = None
    subdomain_policy: Optional[str] = None
    percentage: int = 100
    rua: Optional[str] = None
    ruf: Optional[str] = None
    explanation: str = ""


def query_spf(domain: str) -> SPFResult:
    """
    Query and parse the SPF record for a domain.
    
    SPF records are published as TXT records at the domain's apex.
    A domain can have multiple TXT records, but only one should start
    with 'v=spf1'. We filter to find the correct one.
    
    Args:
        domain: The domain to query (e.g., 'example.com')
        
    Returns:
        SPFResult with parsed record and analysis
    
    Real-World Example:
        Domain: gmail.com
        Query: TXT gmail.com
        Expected: "v=spf1 include:_netblocks.google.com ~all"
    
    Common Mistake:
        Not filtering for 'v=spf1' prefix. Domains often have multiple
        TXT records for various purposes (verification tokens, DKIM, etc.)
    """
    
    result = SPFResult()
    
    try:
        # Query TXT records for the domain
        answers = DEFAULT_RESOLVER.resolve(domain, 'TXT')
        
        # A domain can have multiple TXT records
        # We need the one that starts with 'v=spf1'
        for answer in answers:
            # TXT records are returned as strings but may need decoding
            txt_string = answer.to_text().strip('"')
            
            if txt_string.startswith('v=spf1'):
                result.record_found = True
                result.raw_record = txt_string
                
                # Parse mechanisms (space-separated parts)
                parts = txt_string.split()
                result.mechanisms = parts[1:]  # Skip 'v=spf1'
                
                # Find the default qualifier (the all mechanism)
                for part in parts:
                    if part.endswith('all'):
                        # Extract the qualifier character before 'all'
                        result.qualifier = part
                        break
                
                # Generate explanation based on the qualifier
                if result.qualifier:
                    if result.qualifier == '-all':
                        result.explanation = "SPF record present with HARD FAIL policy. Unauthorized senders should be rejected."
                    elif result.qualifier == '~all':
                        result.explanation = "SPF record present with SOFT FAIL policy. Unauthorized senders are suspicious but not definitively rejected."
                    elif result.qualifier == '?all':
                        result.explanation = "SPF record present with NEUTRAL policy. No assertion about unauthorized senders."
                    elif result.qualifier == '+all':
                        result.explanation = "WARNING: SPF record allows ALL senders. This is a security risk and should never be used in production."
                else:
                    result.explanation = "SPF record found but no 'all' mechanism. This is incomplete and may not provide adequate protection."
                
                break  # Found the SPF record
        
        if not result.record_found:
            result.explanation = f"No SPF record found for {domain}. This domain has not configured SPF, making it easier to spoof."
    
    except dns.resolver.NXDOMAIN:
        # The domain itself doesn't exist
        result.explanation = f"Domain {domain} does not exist (NXDOMAIN)."
    except dns.resolver.NoAnswer:
        # Domain exists but no TXT records
        result.explanation = f"No TXT records found for {domain}."
    except dns.exception.Timeout:
        result.explanation = f"DNS query timed out for {domain}. The DNS server may be unreachable."
    except Exception as e:
        result.explanation = f"Error querying SPF for {domain}: {str(e)}"
    
    return result


def query_dkim(domain: str, selector: str) -> DKIMResult:
    """
    Query and parse a DKIM public key record.
    
    DKIM records are published at a specific subdomain:
    {selector}._domainkey.{domain}
    
    For example, if selector='20230601' and domain='example.com':
    Query: TXT 20230601._domainkey.example.com
    
    Args:
        domain: The signing domain (from d= tag)
        selector: The key selector (from s= tag)
        
    Returns:
        DKIMResult with parsed record and analysis
    
    Professional Insight:
    The selector allows key rotation. Organizations publish new keys
    under new selectors while keeping old ones active for a grace period,
    ensuring in-transit emails can still be verified.
    """
    
    result = DKIMResult()
    result.selector = selector
    result.domain = domain
    
    # Construct the DKIM record location
    dkim_domain = f"{selector}._domainkey.{domain}"
    
    try:
        answers = DEFAULT_RESOLVER.resolve(dkim_domain, 'TXT')
        
        for answer in answers:
            txt_string = answer.to_text().strip('"')
            
            if 'v=DKIM1' in txt_string or 'k=' in txt_string:
                result.record_found = True
                result.raw_record = txt_string
                
                # Extract key type
                key_match = re.search(r'k=(\w+)', txt_string)
                if key_match:
                    result.key_type = key_match.group(1)
                
                # Extract public key (truncate for display)
                pubkey_match = re.search(r'p=([^;]+)', txt_string)
                if pubkey_match:
                    full_key = pubkey_match.group(1)
                    # Truncate long keys for display (show first 40 chars)
                    result.public_key = full_key[:40] + "..." if len(full_key) > 40 else full_key
                
                result.explanation = f"DKIM public key found for {selector}._domainkey.{domain}. Key type: {result.key_type or 'unknown'}."
                break
        
        if not result.record_found:
            result.explanation = f"No DKIM record found at {dkim_domain}. The selector may be invalid or keys have been rotated."
    
    except dns.resolver.NXDOMAIN:
        result.explanation = f"DKIM record location {dkim_domain} does not exist. Invalid selector or domain."
    except dns.exception.Timeout:
        result.explanation = f"DNS query timed out for DKIM record at {dkim_domain}."
    except Exception as e:
        result.explanation = f"Error querying DKIM for {dkim_domain}: {str(e)}"
    
    return result


def query_dmarc(domain: str) -> DMARCResult:
    """
    Query and parse the DMARC policy for a domain.
    
    DMARC records are published at: _dmarc.{domain}
    
    For example, for 'example.com': Query TXT _dmarc.example.com
    
    Args:
        domain: The domain from the From header (what users see)
        
    Returns:
        DMARCResult with parsed policy and analysis
    
    Security Note:
    DMARC is the strongest email authentication mechanism because it
    requires alignment between the authenticated identity (SPF/DKIM)
    and the user-visible From address. A domain with p=reject is
    very difficult to successfully spoof.
    """
    
    result = DMARCResult()
    
    dmarc_domain = f"_dmarc.{domain}"
    
    try:
        answers = DEFAULT_RESOLVER.resolve(dmarc_domain, 'TXT')
        
        for answer in answers:
            txt_string = answer.to_text().strip('"')
            
            if txt_string.startswith('v=DMARC1'):
                result.record_found = True
                result.raw_record = txt_string
                
                # Parse policy
                policy_match = re.search(r'p=(\w+)', txt_string)
                if policy_match:
                    result.policy = policy_match.group(1)
                
                # Parse subdomain policy
                sp_match = re.search(r'sp=(\w+)', txt_string)
                if sp_match:
                    result.subdomain_policy = sp_match.group(1)
                
                # Parse percentage
                pct_match = re.search(r'pct=(\d+)', txt_string)
                if pct_match:
                    result.percentage = int(pct_match.group(1))
                
                # Parse reporting addresses
                rua_match = re.search(r'rua=([^;]+)', txt_string)
                if rua_match:
                    result.rua = rua_match.group(1).strip()
                
                ruf_match = re.search(r'ruf=([^;]+)', txt_string)
                if ruf_match:
                    result.ruf = ruf_match.group(1).strip()
                
                # Generate explanation
                if result.policy == 'reject':
                    result.explanation = f"STRONG PROTECTION: DMARC policy is REJECT. Emails failing authentication should be blocked."
                elif result.policy == 'quarantine':
                    result.explanation = f"MODERATE PROTECTION: DMARC policy is QUARANTINE. Failing emails should be sent to spam."
                elif result.policy == 'none':
                    result.explanation = f"MONITORING ONLY: DMARC policy is NONE. No enforcement, but reports are collected."
                else:
                    result.explanation = f"DMARC record found but policy could not be determined."
                
                break
        
        if not result.record_found:
            result.explanation = f"No DMARC record found for {domain}. This domain has no DMARC protection against spoofing."
    
    except dns.resolver.NXDOMAIN:
        result.explanation = f"DMARC record location {dmarc_domain} does not exist."
    except dns.exception.Timeout:
        result.explanation = f"DNS query timed out for DMARC record at {dmarc_domain}."
    except Exception as e:
        result.explanation = f"Error querying DMARC for {dmarc_domain}: {str(e)}"
    
    return result


def extract_domain_from_email(email_string: str) -> Optional[str]:
    """
    Extract the domain part from an email address.
    
    Handles various formats found in email headers:
    - user@example.com
    - <user@example.com>
    - "Display Name" <user@example.com>
    
    Args:
        email_string: Raw email address from headers
        
    Returns:
        Lowercase domain or None if extraction fails
    """
    if not email_string:
        return None
    
    # Remove display name and angle brackets
    cleaned = email_string.strip()
    
    # Check for angle bracket format
    bracket_match = re.search(r'<([^>]+)>', cleaned)
    if bracket_match:
        cleaned = bracket_match.group(1)
    
    # Extract domain after @
    domain_match = re.search(r'@([\w.-]+)', cleaned)
    if domain_match:
        return domain_match.group(1).lower()
    
    return None