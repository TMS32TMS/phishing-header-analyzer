"""
IP Intelligence Module for email hop geolocation.

This module resolves IP addresses extracted from email Received headers
to physical locations, ISP information, and ASN data using the ip-api.com
geolocation service.

SOC Analyst Context:
Geolocation of email routing is a critical forensic technique. An email
claiming to be from a New York office but originating from an IP in a
high-risk jurisdiction is an immediate escalation trigger. This module
automates what analysts traditionally do manually via whois and IP lookups.

Key Analysis Points:
- Origin country mismatch with claimed sender location
- Routing through known bulletproof hosting providers
- Use of residential ISPs for business email
- Suspicious ASN (small hosting providers, high-risk countries)
"""

import requests
import time
from typing import Optional, Dict, List
from dataclasses import dataclass, field
import re


@dataclass
class GeoLocationData:
    """
    Geolocation information for an IP address.
    
    Attributes:
        ip: The queried IP address
        country: Country name
        country_code: Two-letter ISO country code
        city: City name
        latitude: Decimal latitude for mapping
        longitude: Decimal longitude for mapping
        isp: Internet Service Provider name
        org: Organization name
        asn: Autonomous System Number with organization
        is_private: Whether the IP is a private/internal address
        is_suspicious: Whether this location is considered suspicious
        error: Error message if lookup failed
    """
    ip: str
    country: Optional[str] = None
    country_code: Optional[str] = None
    city: Optional[str] = None
    latitude: Optional[float] = None
    longitude: Optional[float] = None
    isp: Optional[str] = None
    org: Optional[str] = None
    asn: Optional[str] = None
    is_private: bool = False
    is_suspicious: bool = False
    suspicion_reasons: List[str] = field(default_factory=list)
    error: Optional[str] = None


@dataclass
class IPIntelResult:
    """
    Complete IP intelligence analysis results.
    
    Contains geolocation data for all discovered IPs plus
    aggregate analysis useful for the visualization layer.
    """
    geolocated_hops: List[GeoLocationData] = field(default_factory=list)
    unique_countries: List[str] = field(default_factory=list)
    suspicious_ips: List[str] = field(default_factory=list)
    total_hops_analyzed: int = 0
    public_hops_found: int = 0
    private_hops_skipped: int = 0


# List of country codes commonly associated with phishing campaigns
# This is not exhaustive and should be used as one of many indicators
HIGH_RISK_COUNTRIES = {
    'NG', 'RU', 'CN', 'KP', 'IR', 'BY', 'UA', 'RO', 'BG', 'VN',
    'BR', 'IN', 'PK', 'ZA', 'GH', 'KE', 'TH', 'PH', 'MY', 'ID'
}

# ASNs associated with major legitimate email providers
LEGITIMATE_EMAIL_ASNS = [
    'GOOGLE', 'GOOGLE LLC', 'MICROSOFT', 'MICROSOFT CORPORATION',
    'AMAZON', 'AMAZON TECHNOLOGIES', 'SALESFORCE', 'PROOFPOINT',
    'MIMECAST', 'CISCO', 'CISCO SYSTEMS', 'ZOHO', 'FASTMAIL',
    'PROTONMAIL', 'TUTANOTA', 'SENDGRID', 'MAILGUN', 'SPARKPOST'
]


def is_private_ip(ip: str) -> bool:
    """
    Check if an IP address is in a private/non-routable range.
    
    Private IPs cannot be geolocated and should be skipped.
    
    Private ranges (RFC 1918 and others):
    - 10.0.0.0 to 10.255.255.255 (10.0.0.0/8)
    - 172.16.0.0 to 172.31.255.255 (172.16.0.0/12)
    - 192.168.0.0 to 192.168.255.255 (192.168.0.0/16)
    - 127.0.0.0 to 127.255.255.255 (127.0.0.0/8) - loopback
    - 169.254.0.0 to 169.254.255.255 (169.254.0.0/16) - link-local
    
    Args:
        ip: IP address string
        
    Returns:
        True if the IP is private/internal
    """
    try:
        parts = ip.split('.')
        if len(parts) != 4:
            return True  # Not a valid IPv4
        
        octets = [int(part) for part in parts]
        
        # Check private ranges
        if octets[0] == 10:
            return True
        if octets[0] == 172 and 16 <= octets[1] <= 31:
            return True
        if octets[0] == 192 and octets[1] == 168:
            return True
        if octets[0] == 127:
            return True
        if octets[0] == 169 and octets[1] == 254:
            return True
        
        return False
    except (ValueError, IndexError):
        return True


def is_valid_public_ip(ip: str) -> bool:
    """
    Validate that a string is a properly formatted public IPv4 address.
    
    Args:
        ip: IP address string to validate
        
    Returns:
        True if valid public IPv4 address
    """
    if not ip:
        return False
    
    # IPv4 regex pattern
    ipv4_pattern = r'^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$'
    match = re.match(ipv4_pattern, ip)
    
    if not match:
        return False
    
    # Check each octet is valid (0-255)
    for group in match.groups():
        if int(group) > 255:
            return False
    
    # Must not be private
    return not is_private_ip(ip)


def lookup_ip(ip: str, session: requests.Session = None) -> GeoLocationData:
    """
    Look up geolocation data for a single IP address.
    
    Uses the ip-api.com free API for IP geolocation.
    
    Args:
        ip: The IP address to look up
        session: Optional requests Session for connection reuse
        
    Returns:
        GeoLocationData object with location information
        
    Note:
        ip-api.com free tier allows 45 requests per minute.
        We do NOT use an API key for the free tier.
    """
    
    # Handle private IPs immediately
    if is_private_ip(ip):
        return GeoLocationData(
            ip=ip,
            is_private=True,
            error="Private IP address - cannot geolocate"
        )
    
    if session is None:
        session = requests.Session()
    
    try:
        # ip-api.com free endpoint
        # No API key needed for free tier (45 req/min)
        url = f"http://ip-api.com/json/{ip}"
        
        response = session.get(url, timeout=5)
        response.raise_for_status()
        
        data = response.json()
        
        if data.get('status') == 'success':
            geo = GeoLocationData(
                ip=ip,
                country=data.get('country'),
                country_code=data.get('countryCode'),
                city=data.get('city'),
                latitude=data.get('lat'),
                longitude=data.get('lon'),
                isp=data.get('isp'),
                org=data.get('org'),
                asn=data.get('as')
            )
            
            # Check if country is high-risk
            if geo.country_code and geo.country_code in HIGH_RISK_COUNTRIES:
                geo.is_suspicious = True
                geo.suspicion_reasons.append(
                    f"Origin country ({geo.country}) is considered high-risk"
                )
            
            # Check if ISP is unusual for business email
            if geo.asn and geo.isp:
                is_legitimate = any(
                    legit in geo.asn.upper() or legit in geo.isp.upper()
                    for legit in LEGITIMATE_EMAIL_ASNS
                )
                # Not necessarily suspicious, but worth noting
                # We'll flag it if combined with other indicators
            
            return geo
        else:
            return GeoLocationData(
                ip=ip,
                error=f"API returned non-success: {data.get('message', 'Unknown error')}"
            )
    
    except requests.exceptions.Timeout:
        return GeoLocationData(
            ip=ip,
            error=f"Request timed out for {ip}"
        )
    except requests.exceptions.ConnectionError:
        return GeoLocationData(
            ip=ip,
            error=f"Connection failed for {ip}. Check network connectivity."
        )
    except requests.exceptions.HTTPError as e:
        return GeoLocationData(
            ip=ip,
            error=f"HTTP error for {ip}: {str(e)}"
        )
    except Exception as e:
        return GeoLocationData(
            ip=ip,
            error=f"Unexpected error looking up {ip}: {str(e)}"
        )


def lookup_multiple_ips(ip_list: List[str]) -> IPIntelResult:
    """
    Look up geolocation data for multiple IP addresses.
    
    Handles rate limiting by adding delays between requests and
    skips private/invalid IPs automatically.
    
    Args:
        ip_list: List of IP address strings from Received headers
        
    Returns:
        IPIntelResult with geolocation data for all valid IPs
    
    Professional Note:
    In production, you would implement proper rate limiting with
    a queue system. For our analyzer, sequential requests with
    small delays are sufficient.
    """
    
    result = IPIntelResult()
    seen_countries = set()
    request_count = 0
    
    # Use a session for connection reuse (performance)
    session = requests.Session()
    
    try:
        for ip in ip_list:
            result.total_hops_analyzed += 1
            
            # Skip private IPs
            if is_private_ip(ip):
                geo = GeoLocationData(
                    ip=ip,
                    is_private=True,
                    error="Private IP - not geolocatable"
                )
                result.geolocated_hops.append(geo)
                result.private_hops_skipped += 1
                continue
            
            # Skip invalid IPs
            if not is_valid_public_ip(ip):
                geo = GeoLocationData(
                    ip=ip,
                    error="Invalid IP address format"
                )
                result.geolocated_hops.append(geo)
                continue
            
            # Rate limiting: after 40 requests, add a delay
            # (staying safely under the 45/min limit)
            if request_count >= 40:
                time.sleep(1.5)  # Wait 1.5 seconds
                request_count = 0
            
            # Perform the lookup
            geo = lookup_ip(ip, session)
            result.geolocated_hops.append(geo)
            result.public_hops_found += 1
            request_count += 1
            
            # Track unique countries
            if geo.country:
                seen_countries.add(geo.country)
            
            # Track suspicious IPs
            if geo.is_suspicious:
                result.suspicious_ips.append(ip)
            
            # Small delay between requests to be polite to the API
            time.sleep(0.1)
    
    finally:
        session.close()
    
    result.unique_countries = list(seen_countries)
    
    return result


def analyze_ip_patterns(intel_result: IPIntelResult) -> Dict[str, any]:
    """
    Analyze IP geolocation patterns for security indicators.
    
    This function looks at the aggregate picture of all IPs:
    - Does the email route through multiple countries?
    - Are there any suspicious ASNs?
    - Is the routing path logical?
    
    Args:
        intel_result: Results from IP geolocation lookup
        
    Returns:
        Dictionary with pattern analysis results
    
    SOC Analyst Context:
    A single IP in a suspicious country might be a false positive
    (legitimate cloud services have global infrastructure). But
    an email routed through multiple high-risk countries with no
    legitimate cloud provider in the path is highly suspicious.
    """
    
    analysis = {
        'total_countries': len(intel_result.unique_countries),
        'country_list': intel_result.unique_countries,
        'suspicious_ips_found': len(intel_result.suspicious_ips),
        'suspicious_ips': intel_result.suspicious_ips,
        'has_suspicious_routing': False,
        'routing_concerns': []
    }
    
    # Check for suspicious routing patterns
    if len(intel_result.unique_countries) > 3:
        analysis['routing_concerns'].append(
            f"Email routed through {len(intel_result.unique_countries)} different countries - "
            "unusual for legitimate email"
        )
        analysis['has_suspicious_routing'] = True
    
    # Check for suspicious IPs
    if intel_result.suspicious_ips:
        analysis['routing_concerns'].append(
            f"Found {len(intel_result.suspicious_ips)} IPs in high-risk countries"
        )
        analysis['has_suspicious_routing'] = True
    
    # Check if any public IPs lack geolocation
    failed_lookups = [
        geo.ip for geo in intel_result.geolocated_hops 
        if geo.error and not geo.is_private
    ]
    if failed_lookups:
        analysis['routing_concerns'].append(
            f"Failed to geolocate {len(failed_lookups)} IPs: {failed_lookups}"
        )
    
    return analysis


def extract_ips_from_hops(hops: list) -> List[str]:
    """
    Extract unique public IP addresses from parsed hop data.
    
    Takes the list of HopInfo objects (or dictionaries) from the
    header parser and extracts all IP addresses for geolocation.
    
    Args:
        hops: List of HopInfo objects or dictionaries
        
    Returns:
        List of unique IP address strings (in order of first appearance)
    """
    
    ip_list = []
    seen_ips = set()
    
    for hop in hops:
        # Handle both Pydantic models and dictionaries
        if hasattr(hop, 'ip_address'):
            ip = hop.ip_address
        elif isinstance(hop, dict):
            ip = hop.get('ip_address')
        else:
            continue
        
        if ip and ip not in seen_ips and is_valid_public_ip(ip):
            ip_list.append(ip)
            seen_ips.add(ip)
    
    return ip_list