"""
Pydantic models for request/response validation 

These models serve as the API contract - they define exactly what data the frontend
must send and what data it will recieve in return. pydantic automaticall validates all incomming data against these schemas, rejecting malformed requests with clear error messages.

SOC Analyst context :
These models ensure our api is reliable and self documenting. the auto generated swagger documentaion (at/docs) shows thes schemas, makin it easy for other 
soc tools to intergrate with our analyzer.

"""

from pydantic import BaseModel, Field
from typing import List, Optional

class HeaderAnalysisRequest(BaseModel):
    """
    The request body our API expects.
    
    Attributes:
        raw_headers: The complete email headers as a single text block,
                     exactly as copied from an email client (Gmail "Show Original",
                     Outlook "View Message Source", etc.)
    """

    raw_headers: str = Field(
        ...,
        min_length=1,
        description='Raw email headers to analyze. Paste the complete header block including from, To, Recieved, and Authentication-Results headers.'
    )


class GeoLocationInfo(BaseModel):
    """
    Geolocation data for an IP address extracted from Received headers.
    
    Each hop in the email's journey has an IP address. We resolve these
    to physical locations to build the visual journey map and detect
    anomalous routing patterns.
    """

    ip: str
    country: Optional[str]= None
    city: Optional[str]= None
    latitude: Optional[float]= None
    longitude: Optional[float]= None
    isp: Optional[str]= None
    asn: Optional[str]= None

class HopInfo(BaseModel):
    """
    Represents a single hop in the email's delivery chain.
    
    Email headers contain multiple 'Received' lines, each representing
    one server that handled the message. By reading them bottom-to-top,
    we reconstruct the email's journey from origin to destination.
    """

    hop_number: int
    from_server: Optional[str] = None
    by_server: Optional[str] = None
    protocol: Optional[str] = None
    timestamp: Optional[str] = None
    ip_address: Optional[str] = None
    geolocation: Optional[GeoLocationInfo] = None

class AuthenticationResults(BaseModel):
    """
    Results of email authentication checks (SPF, DKIM, DMARC).
    
    These are the three pillars of email authentication. A failure
    in any of these - especially DMARC - is a strong indicator of
    a spoofed or phishing email.
    """
    spf_result: Optional[str] = None
    spf_domain: Optional[str] = None
    dkim_result: Optional[str] = None
    dkim_domain: Optional[str] = None
    dmarc_result: Optional[str] = None
    dmarc_policy: Optional[str] = None


class RiskIndicators(BaseModel):
    """
    Specific red flags identified during analysis.
    
    Each boolean represents a potential security concern. The presence
    of multiple indicators strongly suggests a phishing attempt.
    """
    spf_fail: bool = False
    dkim_fail: bool = False
    dmarc_fail: bool = False
    domain_mismatch: bool = False
    suspicious_geolocation: bool = False
    suspicious_asn: bool = False
    return_path_mismatch: bool = False


class HeaderAnalysisResponse(BaseModel):
    """
    The complete response returned to the frontend.
    
    Contains everything needed to render the analysis dashboard:
    parsed header data, authentication results, email journey hops,
    and a calculated risk assessment.
    """
    from_address: Optional[str] = None
    to_address: Optional[str] = None
    subject: Optional[str] = None
    date: Optional[str] = None
    return_path: Optional[str] = None
    message_id: Optional[str] = None
    received_hops: List[HopInfo] = []
    authentication: Optional[AuthenticationResults] = None
    risk_indicators: RiskIndicators = RiskIndicators()
    risk_score: int = 0
    risk_level: str = "INFO"
    summary: str = ""

class ThreatEvidenceItem(BaseModel):
    """
    A single piece of threat evidence.
    """
    category: str
    strength: str
    indicator: str
    description: str
    recommendation: str


class ThreatAssessmentResponse(BaseModel):
    """
    Complete threat assessment data for the frontend.
    """
    risk_score: int = 0
    risk_level: str = "INFO"
    confidence: float = 0.0
    verdict: str = ""
    recommended_actions: List[str] = []
    technical_summary: str = ""
    evidence_items: List[ThreatEvidenceItem] = []
    threat_categories: List[str] = []
    definitive_count: int = 0
    strong_count: int = 0
    moderate_count: int = 0
    weak_count: int = 0
