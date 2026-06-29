"""
Email security policy analyzer.

This module evaluates the quality and completeness of a domain's
email authentication setup. Beyond just checking if records exist,
we assess whether they provide meaningful protection against spoofing.

SOC Analyst Context:
A domain with SPF but no DMARC is still highly vulnerable to spoofing.
A domain with DMARC p=none is only monitoring, not protecting.
Our analyzer grades domains so analysts can quickly identify weak configurations.
"""

from dataclasses import dataclass
from enum import Enum
from typing import Optional


class ProtectionLevel(Enum):
    """Domain protection level against email spoofing."""
    STRONG = "strong"       # DMARC reject with SPF and DKIM
    MODERATE = "moderate"   # DMARC quarantine or comprehensive SPF/DKIM
    WEAK = "weak"           # SPF or DKIM only, no DMARC enforcement
    NONE = "none"           # No authentication configured
    UNKNOWN = "unknown"     # Could not determine


@dataclass
class PolicyAssessment:
    """
    Comprehensive assessment of a domain's email authentication.
    
    Maps to the analysis an email security consultant would perform
    when evaluating an organization's email infrastructure.
    """
    domain: str
    has_spf: bool = False
    spf_policy: Optional[str] = None  # -all, ~all, ?all, +all
    has_dkim: bool = False
    has_dmarc: bool = False
    dmarc_policy: Optional[str] = None  # reject, quarantine, none
    protection_level: ProtectionLevel = ProtectionLevel.UNKNOWN
    vulnerabilities: list = None
    recommendations: list = None
    
    def __post_init__(self):
        if self.vulnerabilities is None:
            self.vulnerabilities = []
        if self.recommendations is None:
            self.recommendations = []


def assess_domain_protection(from_domain: str, spf_result, dkim_results: list, dmarc_result) -> PolicyAssessment:
    """
    Assess how well a domain is protected against email spoofing.
    
    This is the kind of analysis a penetration tester would perform
    when evaluating an organization's email security posture.
    
    Args:
        from_domain: The domain from the From header (what users see)
        spf_result: SPFResult from DNS query
        dkim_results: List of DKIM query results
        dmarc_result: DMARCResult from DNS query
        
    Returns:
        PolicyAssessment with protection level and recommendations
    """
    
    assessment = PolicyAssessment(domain=from_domain)
    
    # Evaluate SPF
    if spf_result and spf_result.record_found:
        assessment.has_spf = True
        if spf_result.qualifier:
            assessment.spf_policy = spf_result.qualifier
    
    # Evaluate DKIM
    if dkim_results:
        for dkim_check in dkim_results:
            result = dkim_check.get('result')
            if result and result.record_found:
                assessment.has_dkim = True
                break
    
    # Evaluate DMARC
    if dmarc_result and dmarc_result.record_found:
        assessment.has_dmarc = True
        assessment.dmarc_policy = dmarc_result.policy
    
    # Determine protection level
    if dmarc_result and dmarc_result.record_found and dmarc_result.policy == 'reject':
        if assessment.has_spf and assessment.has_dkim:
            assessment.protection_level = ProtectionLevel.STRONG
        else:
            assessment.protection_level = ProtectionLevel.MODERATE
    elif dmarc_result and dmarc_result.record_found and dmarc_result.policy == 'quarantine':
        assessment.protection_level = ProtectionLevel.MODERATE
    elif assessment.has_spf or assessment.has_dkim:
        assessment.protection_level = ProtectionLevel.WEAK
    else:
        assessment.protection_level = ProtectionLevel.NONE
    
    # Identify vulnerabilities
    if not assessment.has_spf:
        assessment.vulnerabilities.append(
            "No SPF record: Anyone can send emails claiming to be from this domain."
        )
    elif assessment.spf_policy == '?all':
        assessment.vulnerabilities.append(
            "Weak SPF policy (?all): SPF is configured but makes no assertion about unauthorized senders."
        )
    elif assessment.spf_policy == '+all':
        assessment.vulnerabilities.append(
            "DANGEROUS SPF policy (+all): All servers are authorized. This is a critical misconfiguration."
        )
    
    if not assessment.has_dkim:
        assessment.vulnerabilities.append(
            "No DKIM configured: Emails cannot be cryptographically verified."
        )
    
    if not assessment.has_dmarc:
        assessment.vulnerabilities.append(
            "No DMARC record: Domain is highly vulnerable to spoofing. Attackers can impersonate this domain."
        )
    elif assessment.dmarc_policy == 'none':
        assessment.vulnerabilities.append(
            "Weak DMARC policy (p=none): Monitoring only, no protection. Spoofed emails will be delivered."
        )
    
    # Generate recommendations
    if not assessment.has_spf:
        assessment.recommendations.append(
            "Publish an SPF record listing authorized mail servers."
        )
    elif assessment.spf_policy in ('?all', '~all'):
        assessment.recommendations.append(
            "Consider changing SPF policy to -all for maximum protection once all legitimate servers are listed."
        )
    
    if not assessment.has_dkim:
        assessment.recommendations.append(
            "Configure DKIM signing on all outbound mail servers."
        )
    
    if not assessment.has_dmarc:
        assessment.recommendations.append(
            "Publish a DMARC record starting with p=none for monitoring, then progress to p=reject."
        )
    elif assessment.dmarc_policy == 'none':
        assessment.recommendations.append(
            "Upgrade DMARC policy from 'none' to 'quarantine' or 'reject' once monitoring shows no legitimate failures."
        )
    
    return assessment