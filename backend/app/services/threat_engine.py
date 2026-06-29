"""
Threat Analysis Engine

This module provides comprehensive threat assessment by correlating
all analysis layers: header parsing, DNS verification, IP intelligence,
and authentication results. It produces a detailed, evidence-based
security report suitable for SOC analyst decision-making.

SOC Analyst Context:
A good threat report doesn't just say "this is malicious." It explains:
- WHAT was detected (specific indicators)
- WHY it matters (what each indicator means)
- HOW confident we are (based on indicator quality and quantity)
- WHAT action to take (based on organizational policy)

This engine transforms raw data into actionable intelligence.
"""

from dataclasses import dataclass, field
from typing import List, Dict, Optional, Any
from enum import Enum


class ThreatCategory(Enum):
    """Categories of threats that can be detected."""
    SPOOFING = "Domain Spoofing"
    AUTHENTICATION_FAILURE = "Authentication Failure"
    SUSPICIOUS_ROUTING = "Suspicious Email Routing"
    DOMAIN_DECEPTION = "Domain Deception"
    CONFIGURATION_WEAKNESS = "Security Configuration Weakness"


class EvidenceStrength(Enum):
    """How strong a piece of evidence is."""
    DEFINITIVE = "definitive"    # Almost certainly malicious
    STRONG = "strong"            # Highly indicative
    MODERATE = "moderate"        # Suggestive but not conclusive
    WEAK = "weak"                # Minor indicator
    INFORMATIONAL = "info"       # Context only, not suspicious


@dataclass
class ThreatEvidence:
    """
    A single piece of evidence supporting a threat assessment.
    
    Each piece of evidence explains one specific finding and why
    it matters for the overall threat assessment.
    """
    category: ThreatCategory
    strength: EvidenceStrength
    indicator: str
    description: str
    recommendation: str


@dataclass
class ThreatAssessment:
    """
    Complete threat assessment for an analyzed email.
    
    Contains the overall score, all evidence items, and
    a structured verdict with recommended actions.
    """
    # Overall assessment
    risk_score: int = 0
    risk_level: str = "INFO"
    confidence: float = 0.0  # 0.0 to 1.0
    
    # Evidence collection
    evidence_items: List[ThreatEvidence] = field(default_factory=list)
    
    # Summary
    verdict: str = ""
    recommended_actions: List[str] = field(default_factory=list)
    technical_summary: str = ""
    
    # Detailed breakdown
    threat_categories_detected: List[str] = field(default_factory=list)
    definitive_indicators: int = 0
    strong_indicators: int = 0
    moderate_indicators: int = 0
    weak_indicators: int = 0


def assess_threat(
    parsed_data: Dict[str, Any],
    dns_results: Dict[str, Any],
    ip_pattern_analysis: Optional[Dict[str, Any]],
    policy_assessment: Optional[Any]
) -> ThreatAssessment:
    """
    Perform comprehensive threat assessment using all available data.
    
    This is the main entry point for threat analysis. It correlates
    findings from all analysis layers to produce a detailed security
    assessment.
    
    Args:
        parsed_data: Results from header parser
        dns_results: Results from DNS engine
        ip_pattern_analysis: Results from IP intelligence
        policy_assessment: Results from policy analyzer
        
    Returns:
        ThreatAssessment with complete analysis
    """
    
    assessment = ThreatAssessment()
    
    # Gather evidence from each analysis layer
    _analyze_authentication(assessment, parsed_data, dns_results)
    _analyze_routing(assessment, parsed_data, ip_pattern_analysis)
    _analyze_domains(assessment, parsed_data, dns_results)
    _analyze_configuration(assessment, dns_results, policy_assessment)
    
    # Calculate the final score
    _calculate_final_score(assessment)
    
    # Generate the verdict and recommendations
    _generate_verdict(assessment)
    
    return assessment


def _analyze_authentication(
    assessment: ThreatAssessment,
    parsed_data: Dict[str, Any],
    dns_results: Dict[str, Any]
) -> None:
    """
    Analyze email authentication results for threats.
    
    Authentication failures are the strongest indicators of spoofing
    because they represent actual protocol-level verification failures.
    """
    
    auth = parsed_data.get('authentication')
    dmarc_result = dns_results.get('dmarc_result')
    spf_result = dns_results.get('spf_result')
    dkim_results = dns_results.get('dkim_results', [])
    
    # DMARC Analysis
    if auth and auth.dmarc_result:
        if auth.dmarc_result.lower() == 'fail':
            # Check the DMARC policy for context
            policy = auth.dmarc_policy or 'unknown'
            
            if policy.lower() == 'reject':
                assessment.evidence_items.append(ThreatEvidence(
                    category=ThreatCategory.AUTHENTICATION_FAILURE,
                    strength=EvidenceStrength.DEFINITIVE,
                    indicator="DMARC Reject Policy Failed",
                    description=(
                        "DMARC authentication failed with a 'reject' policy. "
                        "The sending domain explicitly requires all unauthenticated "
                        "emails to be rejected. This email failed that check, making "
                        "it almost certainly a spoofing attempt."
                    ),
                    recommendation=(
                        "Immediately quarantine this email. The domain owner's policy "
                        "states this should have been rejected at the gateway."
                    )
                ))
            elif policy.lower() == 'quarantine':
                assessment.evidence_items.append(ThreatEvidence(
                    category=ThreatCategory.AUTHENTICATION_FAILURE,
                    strength=EvidenceStrength.STRONG,
                    indicator="DMARC Quarantine Policy Failed",
                    description=(
                        "DMARC authentication failed with a 'quarantine' policy. "
                        "The sending domain wants suspicious emails sent to spam."
                    ),
                    recommendation="Quarantine this email and notify the security team."
                ))
            else:
                assessment.evidence_items.append(ThreatEvidence(
                    category=ThreatCategory.AUTHENTICATION_FAILURE,
                    strength=EvidenceStrength.STRONG,
                    indicator="DMARC Authentication Failed",
                    description="DMARC verification failed for this email.",
                    recommendation="Investigate further and consider quarantining."
                ))
    
    # SPF Analysis
    if auth and auth.spf_result:
        if auth.spf_result.lower() == 'fail':
            assessment.evidence_items.append(ThreatEvidence(
                category=ThreatCategory.AUTHENTICATION_FAILURE,
                strength=EvidenceStrength.STRONG,
                indicator="SPF Hard Fail",
                description=(
                    "SPF check returned 'fail'. The sending server is explicitly "
                    "NOT authorized to send emails for the claimed domain."
                ),
                recommendation="Verify the sender through alternative channels."
            ))
        elif auth.spf_result.lower() == 'softfail':
            assessment.evidence_items.append(ThreatEvidence(
                category=ThreatCategory.AUTHENTICATION_FAILURE,
                strength=EvidenceStrength.MODERATE,
                indicator="SPF Soft Fail",
                description=(
                    "SPF check returned 'softfail'. The sending server is not "
                    "listed as authorized, but the domain hasn't set a strict policy."
                ),
                recommendation="Exercise caution—treat as suspicious."
            ))
    
    # DKIM Analysis
    if auth and auth.dkim_result:
        if auth.dkim_result.lower() == 'fail':
            assessment.evidence_items.append(ThreatEvidence(
                category=ThreatCategory.AUTHENTICATION_FAILURE,
                strength=EvidenceStrength.STRONG,
                indicator="DKIM Signature Invalid",
                description="The DKIM signature could not be verified.",
                recommendation="The email may have been tampered with."
            ))
        elif auth.dkim_result.lower() in ('temperror', 'permerror'):
            assessment.evidence_items.append(ThreatEvidence(
                category=ThreatCategory.AUTHENTICATION_FAILURE,
                strength=EvidenceStrength.MODERATE,
                indicator=f"DKIM {auth.dkim_result.upper()}",
                description=(
                    f"DKIM verification encountered a {auth.dkim_result}. "
                    "The signing key may be misconfigured or the signature is forged."
                ),
                recommendation="Investigate DKIM configuration for the signing domain."
            ))
    
    # Independent DNS verification
    if dmarc_result and not dmarc_result.record_found:
        assessment.evidence_items.append(ThreatEvidence(
            category=ThreatCategory.CONFIGURATION_WEAKNESS,
            strength=EvidenceStrength.MODERATE,
            indicator="No DMARC Record Found",
            description=(
                "The sending domain has no DMARC record, making it vulnerable "
                "to spoofing. Attackers can easily impersonate this domain."
            ),
            recommendation="The organization should implement DMARC protection."
        ))
    
    if spf_result and not spf_result.record_found:
        assessment.evidence_items.append(ThreatEvidence(
            category=ThreatCategory.CONFIGURATION_WEAKNESS,
            strength=EvidenceStrength.WEAK,
            indicator="No SPF Record Found",
            description="The domain has no SPF record for sender verification.",
            recommendation="Implement SPF to prevent unauthorized sending."
        ))


def _analyze_routing(
    assessment: ThreatAssessment,
    parsed_data: Dict[str, Any],
    ip_pattern_analysis: Optional[Dict[str, Any]]
) -> None:
    """
    Analyze email routing for suspicious patterns.
    
    Legitimate business email follows predictable paths through known
    email infrastructure. Deviations from this pattern suggest compromise.
    """
    
    if not ip_pattern_analysis:
        return
    
    # Check for suspicious IPs
    suspicious_ips = ip_pattern_analysis.get('suspicious_ips', [])
    if suspicious_ips:
        assessment.evidence_items.append(ThreatEvidence(
            category=ThreatCategory.SUSPICIOUS_ROUTING,
            strength=EvidenceStrength.STRONG,
            indicator="Suspicious IP Addresses Detected",
            description=(
                f"Found {len(suspicious_ips)} IP(s) in high-risk countries: "
                f"{', '.join(suspicious_ips)}. Legitimate business email rarely "
                "routes through these regions."
            ),
            recommendation=(
                "Investigate whether the organization has legitimate operations "
                "in these countries. If not, this is a strong phishing indicator."
            )
        ))
    
    # Check for unusual country count
    country_list = ip_pattern_analysis.get('country_list', [])
    if len(country_list) > 3:
        assessment.evidence_items.append(ThreatEvidence(
            category=ThreatCategory.SUSPICIOUS_ROUTING,
            strength=EvidenceStrength.MODERATE,
            indicator="Excessive Routing Path",
            description=(
                f"Email routed through {len(country_list)} different countries "
                f"({', '.join(country_list)}). Legitimate email typically uses "
                "direct routing through 1-2 countries."
            ),
            recommendation="Review the routing path for anomalies."
        ))
    
    # Check routing concerns
    routing_concerns = ip_pattern_analysis.get('routing_concerns', [])
    for concern in routing_concerns:
        assessment.evidence_items.append(ThreatEvidence(
            category=ThreatCategory.SUSPICIOUS_ROUTING,
            strength=EvidenceStrength.MODERATE,
            indicator="Routing Anomaly Detected",
            description=concern,
            recommendation="Review the complete routing path."
        ))


def _analyze_domains(
    assessment: ThreatAssessment,
    parsed_data: Dict[str, Any],
    dns_results: Dict[str, Any]
) -> None:
    """
    Analyze domains for deception and mismatch indicators.
    
    Domain mismatches between different headers reveal spoofing attempts
    that casual observation would miss.
    """
    
    from_address = parsed_data.get('from_address', '')
    return_path = parsed_data.get('return_path', '')
    message_id = parsed_data.get('message_id', '')
    
    # Extract domains
    from_domain = _extract_domain(from_address)
    return_domain = _extract_domain(return_path)
    message_id_domain = _extract_domain(message_id)
    
    # Check Return-Path vs From mismatch
    if from_domain and return_domain and from_domain != return_domain:
        assessment.evidence_items.append(ThreatEvidence(
            category=ThreatCategory.DOMAIN_DECEPTION,
            strength=EvidenceStrength.STRONG,
            indicator="Return-Path / From Domain Mismatch",
            description=(
                f"The visible From address uses '{from_domain}' but the actual "
                f"envelope sender (Return-Path) is '{return_domain}'. "
                "This is a common technique to pass SPF for one domain while "
                "spoofing a different domain in the From header."
            ),
            recommendation=(
                "Check if the Return-Path domain is associated with the sender. "
                "Legitimate mailing services sometimes use different bounce domains, "
                "but this should be verified."
            )
        ))
    
    # Check Message-ID domain
    if message_id_domain and from_domain:
        if message_id_domain != from_domain:
            assessment.evidence_items.append(ThreatEvidence(
                category=ThreatCategory.DOMAIN_DECEPTION,
                strength=EvidenceStrength.MODERATE,
                indicator="Message-ID Domain Mismatch",
                description=(
                    f"The Message-ID domain '{message_id_domain}' does not match "
                    f"the From domain '{from_domain}'. The Message-ID is generated "
                    "by the originating mail server."
                ),
                recommendation="Investigate whether the Message-ID domain is legitimate."
            ))
    
    # Check DKIM signing domain
    dkim_details = parsed_data.get('dkim_details', {})
    dkim_signatures = dkim_details.get('dkim_signatures', [])
    
    for sig in dkim_signatures:
        dkim_domain = sig.get('domain', '')
        if dkim_domain and from_domain and dkim_domain != from_domain:
            assessment.evidence_items.append(ThreatEvidence(
                category=ThreatCategory.DOMAIN_DECEPTION,
                strength=EvidenceStrength.MODERATE,
                indicator="DKIM Signing Domain Mismatch",
                description=(
                    f"The email was DKIM-signed by '{dkim_domain}' but claims "
                    f"to be from '{from_domain}'. The signing domain should "
                    "align with the sender."
                ),
                recommendation="Verify if this is a legitimate third-party sender."
            ))
    
    # Check for no DKIM signature at all
    if not dkim_signatures and from_domain:
        assessment.evidence_items.append(ThreatEvidence(
            category=ThreatCategory.CONFIGURATION_WEAKNESS,
            strength=EvidenceStrength.WEAK,
            indicator="No DKIM Signature Present",
            description=(
                f"No DKIM signature found. Most legitimate business domains "
                "sign their emails to prevent tampering."
            ),
            recommendation="Absence of DKIM alone is not definitive but adds to suspicion."
        ))


def _analyze_configuration(
    assessment: ThreatAssessment,
    dns_results: Dict[str, Any],
    policy_assessment: Optional[Any]
) -> None:
    """
    Analyze the sending domain's security configuration.
    
    Weak configurations don't necessarily indicate a malicious email,
    but they do mean the domain is easier to spoof successfully.
    """
    
    if policy_assessment:
        # Check protection level
        if hasattr(policy_assessment, 'protection_level'):
            level = str(policy_assessment.protection_level.value)
            
            if level in ('weak', 'none'):
                assessment.evidence_items.append(ThreatEvidence(
                    category=ThreatCategory.CONFIGURATION_WEAKNESS,
                    strength=EvidenceStrength.INFORMATIONAL,
                    indicator=f"Domain Protection: {level.upper()}",
                    description=(
                        f"The sender's domain has {level} email authentication "
                        "protection. This makes it easier for attackers to spoof."
                    ),
                    recommendation=(
                        "This is informational only—the email could still be legitimate. "
                        "However, exercise extra caution with domains that lack protection."
                    )
                ))
        
        # Add specific vulnerabilities
        if hasattr(policy_assessment, 'vulnerabilities'):
            for vuln in policy_assessment.vulnerabilities:
                assessment.evidence_items.append(ThreatEvidence(
                    category=ThreatCategory.CONFIGURATION_WEAKNESS,
                    strength=EvidenceStrength.WEAK,
                    indicator="Security Configuration Issue",
                    description=vuln,
                    recommendation="Domain owner should address this vulnerability."
                ))


def _calculate_final_score(assessment: ThreatAssessment) -> None:
    """
    Calculate the final risk score and level from all evidence.
    
    Uses weighted scoring where:
    - DEFINITIVE evidence: 40 points each
    - STRONG evidence: 25 points each
    - MODERATE evidence: 15 points each
    - WEAK evidence: 5 points each
    - INFORMATIONAL: 0 points (doesn't affect score)
    
    The score is capped at 100.
    """
    
    score = 0
    
    for evidence in assessment.evidence_items:
        if evidence.strength == EvidenceStrength.DEFINITIVE:
            score += 40
            assessment.definitive_indicators += 1
        elif evidence.strength == EvidenceStrength.STRONG:
            score += 25
            assessment.strong_indicators += 1
        elif evidence.strength == EvidenceStrength.MODERATE:
            score += 15
            assessment.moderate_indicators += 1
        elif evidence.strength == EvidenceStrength.WEAK:
            score += 5
            assessment.weak_indicators += 1
    
    assessment.risk_score = min(score, 100)
    
    # Calculate confidence based on evidence quality
    # More definitive/strong evidence = higher confidence
    total_weighted = (
        assessment.definitive_indicators * 4 +
        assessment.strong_indicators * 3 +
        assessment.moderate_indicators * 2 +
        assessment.weak_indicators * 1
    )
    max_possible = len(assessment.evidence_items) * 4
    
    if max_possible > 0:
        assessment.confidence = min(total_weighted / max_possible, 1.0)
    else:
        assessment.confidence = 0.0
    
    # Determine risk level
    if score >= 65:
        assessment.risk_level = "CRITICAL"
    elif score >= 40:
        assessment.risk_level = "HIGH"
    elif score >= 20:
        assessment.risk_level = "MEDIUM"
    elif score > 0:
        assessment.risk_level = "LOW"
    else:
        assessment.risk_level = "INFO"
    
    # Track threat categories
    categories_seen = set()
    for evidence in assessment.evidence_items:
        if evidence.category.value not in categories_seen:
            assessment.threat_categories_detected.append(evidence.category.value)
            categories_seen.add(evidence.category.value)


def _generate_verdict(assessment: ThreatAssessment) -> None:
    """
    Generate the final verdict and recommended actions.
    
    This creates a human-readable summary that a SOC analyst can
    include in an incident report.
    """
    
    level = assessment.risk_level
    
    if level == "CRITICAL":
        assessment.verdict = (
            "CRITICAL THREAT: This email exhibits multiple definitive indicators "
            "of a phishing or spoofing attack. The combination of failed "
            "authentication, domain mismatches, and/or suspicious routing "
            "indicates a high-confidence malicious email."
        )
        assessment.recommended_actions = [
            "IMMEDIATE: Quarantine or delete this email from all user inboxes",
            "Block the sending IP addresses and domains at the email gateway",
            "Alert the security team and initiate incident response procedures",
            "Check if any users interacted with this email (clicked links, opened attachments)",
            "Search mail logs for similar emails to other recipients",
            "Report the phishing attempt to relevant threat intelligence platforms"
        ]
        assessment.technical_summary = (
            f"Risk Score: {assessment.risk_score}/100 | "
            f"Confidence: {assessment.confidence:.0%} | "
            f"Definitive indicators: {assessment.definitive_indicators} | "
            f"Strong indicators: {assessment.strong_indicators} | "
            f"Categories: {', '.join(assessment.threat_categories_detected)}"
        )
    
    elif level == "HIGH":
        assessment.verdict = (
            "HIGH RISK: This email contains significant indicators of malicious "
            "activity. While not as definitive as a CRITICAL finding, the evidence "
            "strongly suggests this email is not legitimate."
        )
        assessment.recommended_actions = [
            "Quarantine this email pending further investigation",
            "Do not click any links or open attachments",
            "Verify the sender through an alternative communication channel",
            "Forward to the security team for manual analysis"
        ]
        assessment.technical_summary = (
            f"Risk Score: {assessment.risk_score}/100 | "
            f"Confidence: {assessment.confidence:.0%} | "
            f"Strong indicators: {assessment.strong_indicators} | "
            f"Moderate indicators: {assessment.moderate_indicators}"
        )
    
    elif level == "MEDIUM":
        assessment.verdict = (
            "MEDIUM RISK: Some suspicious indicators were detected. This email "
            "warrants manual review but may be legitimate (possible false positive)."
        )
        assessment.recommended_actions = [
            "Review the evidence items below",
            "Verify the sender through an alternative channel",
            "Check if the sending domain is known and trusted",
            "Consider quarantining if multiple indicators are present"
        ]
        assessment.technical_summary = (
            f"Risk Score: {assessment.risk_score}/100 | "
            f"Moderate indicators: {assessment.moderate_indicators} | "
            f"Weak indicators: {assessment.weak_indicators}"
        )
    
    elif level == "LOW":
        assessment.verdict = (
            "LOW RISK: Minor anomalies were detected, but nothing strongly "
            "indicative of phishing. The email is likely legitimate."
        )
        assessment.recommended_actions = [
            "Review the minor indicators below for context",
            "Exercise normal caution with unexpected emails",
            "No immediate action required"
        ]
        assessment.technical_summary = (
            f"Risk Score: {assessment.risk_score}/100 | "
            f"Weak indicators: {assessment.weak_indicators}"
        )
    
    else:  # INFO
        assessment.verdict = (
            "NO THREAT DETECTED: This email passed all security checks and "
            "shows no indicators of phishing or spoofing."
        )
        assessment.recommended_actions = [
            "No action required—this email appears legitimate",
            "Always exercise caution with unexpected attachments or links"
        ]
        assessment.technical_summary = (
            "All authentication checks passed. No suspicious indicators found."
        )


def _extract_domain(text: str) -> Optional[str]:
    """
    Extract domain from an email address or similar string.
    
    Handles formats like:
    - user@domain.com
    - <user@domain.com>
    - @domain.com
    """
    import re
    
    if not text:
        return None
    
    # Try to find domain after @ symbol
    match = re.search(r'@([\w.-]+)', text)
    if match:
        return match.group(1).lower()
    
    return None