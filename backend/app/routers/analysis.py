"""
API router for email header analysis.

This module defines the endpoint that the React frontend calls when
a user submits email headers for analysis. It orchestrates the parsing,
DNS verification, IP intelligence, and threat assessment pipeline.

SOC Analyst Context:
In a production SOC environment, this endpoint could be called by:
- A phishing analysis tool integrated with the email gateway
- A SOAR playbook that automatically analyzes reported emails
- A ticketing system where users forward suspicious emails
"""

from fastapi import APIRouter, HTTPException
from app.models import (
    HeaderAnalysisRequest,
    HeaderAnalysisResponse,
    RiskIndicators,
    ThreatAssessmentResponse,
    ThreatEvidenceItem
)
from app.services.header_parser import parse_raw_headers
from app.services.dns_engine import (
    query_spf, query_dkim, query_dmarc,
    SPFResult, DKIMResult, DMARCResult
)
from app.services.policy_analyzer import assess_domain_protection
from app.services.ip_intel import (
    lookup_multiple_ips,
    extract_ips_from_hops,
    analyze_ip_patterns,
    IPIntelResult
)
from app.services.threat_engine import assess_threat
import re

# Create a router instance
router = APIRouter(prefix="/api", tags=["analysis"])


@router.post("/analyze", response_model=HeaderAnalysisResponse)
async def analyze_email_headers(request: HeaderAnalysisRequest):
    """
    Analyze raw email headers for phishing indicators.
    
    Performs four layers of analysis:
    1. Header parsing: Extract all structured data from raw headers
    2. DNS verification: Independently query DNS for SPF, DKIM, DMARC
    3. IP intelligence: Geolocate all IPs in the email's routing path
    4. Threat assessment: Comprehensive scoring with evidence
    
    Args:
        request: Contains the raw_headers string from the user
        
    Returns:
        HeaderAnalysisResponse with complete analysis
    """
    
    # Initialize variables that might not be set in try block
    parsed_data = {}
    dns_results = {}
    ip_intel_result = None
    ip_pattern_analysis = None
    hops = []
    policy_assessment = None
    
    try:
        # Layer 1: Parse the raw headers
        parsed_data = parse_raw_headers(request.raw_headers)
        
        # Layer 2: Independent DNS verification
        dns_results = _perform_dns_verification(parsed_data)
        
        # Layer 3: IP Intelligence - geolocate all IPs in routing path
        hops = parsed_data.get('received_hops', [])
        ip_list = extract_ips_from_hops(hops)
        
        if ip_list:
            ip_intel_result = lookup_multiple_ips(ip_list)
            ip_pattern_analysis = analyze_ip_patterns(ip_intel_result)
            
            # Enrich hop data with geolocation
            _enrich_hops_with_geolocation(hops, ip_intel_result)
        
        # Step 4: Assess domain protection level
        from_domain = _extract_domain_from_email(parsed_data.get('from_address', ''))
        if from_domain:
            policy_assessment = assess_domain_protection(
                from_domain,
                dns_results.get('spf_result'),
                dns_results.get('dkim_results', []),
                dns_results.get('dmarc_result')
            )
        
    except Exception as e:
        raise HTTPException(
            status_code=400,
            detail=f"Failed to process email headers: {str(e)}"
        )
    
    # Step 5: Perform comprehensive threat assessment
    threat_assessment = assess_threat(
        parsed_data,
        dns_results,
        ip_pattern_analysis,
        policy_assessment
    )
    
    # Build and return the complete response
    return HeaderAnalysisResponse(
        from_address=parsed_data.get('from_address'),
        to_address=parsed_data.get('to_address'),
        subject=parsed_data.get('subject'),
        date=parsed_data.get('date'),
        return_path=parsed_data.get('return_path'),
        message_id=parsed_data.get('message_id'),
        received_hops=hops,
        authentication=parsed_data.get('authentication'),
        risk_indicators=RiskIndicators(
            spf_fail=any(
                e.indicator == "SPF Hard Fail" or e.indicator == "SPF Soft Fail"
                for e in threat_assessment.evidence_items
            ),
            dkim_fail=any(
                "DKIM" in e.indicator
                for e in threat_assessment.evidence_items
            ),
            dmarc_fail=any(
                "DMARC" in e.indicator
                for e in threat_assessment.evidence_items
            ),
            domain_mismatch=any(
                e.category == "Domain Deception"
                for e in threat_assessment.evidence_items
            ),
            suspicious_geolocation=any(
                e.category == "Suspicious Email Routing"
                for e in threat_assessment.evidence_items
            ),
            suspicious_asn=any(
                "ASN" in e.indicator or "IP" in e.indicator
                for e in threat_assessment.evidence_items
            ),
            return_path_mismatch=any(
                "Return-Path" in e.indicator
                for e in threat_assessment.evidence_items
            )
        ),
        risk_score=threat_assessment.risk_score,
        risk_level=threat_assessment.risk_level,
        summary=threat_assessment.verdict,
        threat_assessment=ThreatAssessmentResponse(
            risk_score=threat_assessment.risk_score,
            risk_level=threat_assessment.risk_level,
            confidence=threat_assessment.confidence,
            verdict=threat_assessment.verdict,
            recommended_actions=threat_assessment.recommended_actions,
            technical_summary=threat_assessment.technical_summary,
            evidence_items=[
                ThreatEvidenceItem(
                    category=e.category.value,
                    strength=e.strength.value,
                    indicator=e.indicator,
                    description=e.description,
                    recommendation=e.recommendation
                )
                for e in threat_assessment.evidence_items
            ],
            threat_categories=threat_assessment.threat_categories_detected,
            definitive_count=threat_assessment.definitive_indicators,
            strong_count=threat_assessment.strong_indicators,
            moderate_count=threat_assessment.moderate_indicators,
            weak_count=threat_assessment.weak_indicators
        )
    )


def _perform_dns_verification(parsed_data: dict) -> dict:
    """
    Perform independent DNS verification of email authentication.
    
    Uses extracted DKIM signature details for true verification
    rather than guessing selectors.
    
    Args:
        parsed_data: Dictionary from header_parser (includes dkim_details)
        
    Returns:
        Dictionary with SPF, DKIM, and DMARC query results
    """
    
    dns_results = {
        'spf_result': None,
        'dkim_results': [],
        'dmarc_result': None,
    }
    
    # Extract domains for lookup
    return_path = parsed_data.get('return_path', '')
    from_address = parsed_data.get('from_address', '')
    
    return_domain = _extract_domain_from_email(return_path)
    from_domain = _extract_domain_from_email(from_address)
    
    # SPF check: SPF authenticates the Return-Path domain
    if return_domain:
        dns_results['spf_result'] = query_spf(return_domain)
    elif from_domain:
        dns_results['spf_result'] = query_spf(from_domain)
    
    # DKIM check: Use extracted signatures for true verification
    dkim_details = parsed_data.get('dkim_details', {})
    dkim_signatures = dkim_details.get('dkim_signatures', [])
    
    if dkim_signatures:
        for sig in dkim_signatures:
            domain = sig.get('domain')
            selector = sig.get('selector')
            
            if domain and selector:
                dkim_check = query_dkim(domain, selector)
                dns_results['dkim_results'].append({
                    'domain': domain,
                    'selector': selector,
                    'result': dkim_check
                })
    else:
        if from_domain:
            dns_results['dkim_results'].append({
                'domain': from_domain,
                'selector': None,
                'result': DKIMResult(
                    explanation=f"No DKIM signature found for {from_domain}. "
                                "Legitimate business domains typically sign their emails."
                )
            })
    
    # DMARC check: DMARC protects the From header domain
    if from_domain:
        dns_results['dmarc_result'] = query_dmarc(from_domain)
    
    return dns_results


def _enrich_hops_with_geolocation(hops: list, ip_intel_result) -> None:
    """
    Enrich hop data with geolocation information.
    
    Mutates the hop objects in place by adding geolocation data
    from the IP intelligence lookup.
    
    Args:
        hops: List of HopInfo objects to enrich
        ip_intel_result: Results from IP geolocation
    """
    
    if not ip_intel_result:
        return
    
    geo_map = {}
    for geo in ip_intel_result.geolocated_hops:
        geo_map[geo.ip] = geo
    
    for hop in hops:
        if hasattr(hop, 'ip_address'):
            ip = hop.ip_address
        elif isinstance(hop, dict):
            ip = hop.get('ip_address')
        else:
            continue
        
        if ip and ip in geo_map:
            geo = geo_map[ip]
            geolocation_data = {
                'ip': geo.ip,
                'country': geo.country,
                'city': geo.city,
                'latitude': geo.latitude,
                'longitude': geo.longitude,
                'isp': geo.isp,
                'asn': geo.asn
            }
            
            if hasattr(hop, 'geolocation'):
                hop.geolocation = geolocation_data
            elif isinstance(hop, dict):
                hop['geolocation'] = geolocation_data


def _extract_domain_from_email(email_string: str) -> str:
    """
    Extract the domain part from an email address string.
    
    Handles various formats:
    - user@example.com -> example.com
    - <user@example.com> -> example.com
    - "Display Name" <user@example.com> -> example.com
    
    Args:
        email_string: Raw email address string from headers
        
    Returns:
        Lowercase domain string or empty string if extraction fails
    """
    
    if not email_string:
        return ""
    
    cleaned = email_string.strip().strip('<>').strip('"')
    
    bracket_match = re.search(r'<([^>]+)>', cleaned)
    if bracket_match:
        cleaned = bracket_match.group(1)
    
    match = re.search(r'@([\w.-]+)', cleaned)
    if match:
        return match.group(1).lower()
    
    return ""