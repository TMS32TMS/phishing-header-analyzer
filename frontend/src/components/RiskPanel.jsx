/**
 * RiskPanel Component
 * * Displays the security risk assessment with a prominent score,
 * risk level indicator, and list of identified threats.
 */

export default function RiskPanel({ riskScore, riskLevel, indicators, summary }) {
    /**
     * Determine the color scheme based on risk level.
     */
    const getRiskColors = (level) => {
        switch (level) {
            case 'CRITICAL':
                return { bg: 'bg-red-50', border: 'border-red-500', text: 'text-red-700', badge: 'bg-red-600', scoreBg: 'bg-red-100', scoreText: 'text-red-800' };
            case 'HIGH':
                return { bg: 'bg-orange-50', border: 'border-orange-500', text: 'text-orange-700', badge: 'bg-orange-600', scoreBg: 'bg-orange-100', scoreText: 'text-orange-800' };
            case 'MEDIUM':
                return { bg: 'bg-yellow-50', border: 'border-yellow-500', text: 'text-yellow-700', badge: 'bg-yellow-600', scoreBg: 'bg-yellow-100', scoreText: 'text-yellow-800' };
            case 'LOW':
                return { bg: 'bg-blue-50', border: 'border-blue-500', text: 'text-blue-700', badge: 'bg-blue-600', scoreBg: 'bg-blue-100', scoreText: 'text-blue-800' };
            default: // INFO
                return { bg: 'bg-green-50', border: 'border-green-500', text: 'text-green-700', badge: 'bg-green-600', scoreBg: 'bg-green-100', scoreText: 'text-green-800' };
        }
    };

    const colors = getRiskColors(riskLevel);

    const indicatorLabels = {
        spf_fail: 'SPF Authentication Failed',
        dkim_fail: 'DKIM Signature Invalid',
        dmarc_fail: 'DMARC Policy Failed',
        domain_mismatch: 'Domain Mismatch Detected',
        suspicious_geolocation: 'Suspicious Origin Location',
        suspicious_asn: 'Suspicious Network (ASN)',
        return_path_mismatch: 'Return Path Mismatch',
    };

    const indicatorDescriptions = {
        spf_fail: 'The sending server is not authorized to send emails for the claimed domain.',
        dkim_fail: 'The email\'s cryptographic signature is missing or invalid.',
        dmarc_fail: 'The email failed domain-based authentication policy.',
        domain_mismatch: 'The sender domain does not match expected domains.',
        suspicious_geolocation: 'The email originated from a high-risk geographic location.',
        suspicious_asn: 'The email was sent through a suspicious network provider.',
        return_path_mismatch: 'The return path domain differs from the sender domain.',
    };

    // Robust processing: supports both [key, key] or { key: true }
    const activeIndicators = [];
    if (Array.isArray(indicators)) {
        indicators.forEach((key) => {
            activeIndicators.push({
                key,
                label: indicatorLabels[key] || key,
                description: indicatorDescriptions[key] || ''
            });
        });
    } else if (indicators && typeof indicators === 'object') {
        Object.entries(indicators).forEach(([key, value]) => {
            if (value === true) {
                activeIndicators.push({
                    key,
                    label: indicatorLabels[key] || key,
                    description: indicatorDescriptions[key] || ''
                });
            }
        });
    }

    return (
        <div className={`rounded-lg shadow-md p-6 border-l-4 ${colors.border} ${colors.bg}`}>
            {/* Risk Score Display */}
            <div className="flex items-center justify-between mb-6">
                <div>
                    <h2 className="text-lg font-semibold text-gray-800">Risk Assessment</h2>
                    <p className="text-sm text-gray-600">Security analysis results</p>
                </div>
                <div className={`${colors.scoreBg} rounded-full w-20 h-20 flex items-center justify-center`}>
                    <div className="text-center">
                        <span className={`text-2xl font-bold ${colors.scoreText}`}>
                            {riskScore || 0}
                        </span>
                        <span className={`block text-xs ${colors.scoreText}`}>/100</span>
                    </div>
                </div>
            </div>

            {/* Risk Level Badge */}
            <div className="mb-6">
                <span className={`inline-block px-4 py-2 rounded-full text-white text-sm font-semibold ${colors.badge}`}>
                    {riskLevel || 'INFO'}
                </span>
            </div>

            {/* Summary */}
            {summary && (
                <div className={`mb-6 p-4 rounded-lg bg-white bg-opacity-50`}>
                    <p className={`text-sm ${colors.text} font-medium`}>{summary}</p>
                </div>
            )}

            {/* Active Indicators */}
            {activeIndicators.length > 0 && (
                <div>
                    <h3 className="text-sm font-semibold text-gray-700 mb-3">
                        Detected Indicators ({activeIndicators.length})
                    </h3>
                    <ul className="space-y-2">
                        {activeIndicators.map((indicator) => (
                            <li key={indicator.key} 
                                className="flex items-start p-2 rounded bg-white bg-opacity-60">
                                <svg className="w-5 h-5 text-red-500 mr-2 shrink-0 mt-0.5" 
                                     fill="currentColor" viewBox="0 0 20 20">
                                    <path fillRule="evenodd" 
                                          d="M8.257 3.099c.765-1.36 2.722-1.36 3.486 0l5.58 9.92c.75 1.334-.213 2.98-1.742 2.98H4.42c-1.53 0-2.493-1.646-1.743-2.98l5.58-9.92zM11 13a1 1 0 11-2 0 1 1 0 012 0zm-1-8a1 1 0 00-1 1v3a1 1 0 002 0V6a1 1 0 00-1-1z" 
                                          clipRule="evenodd"/>
                                </svg>
                                <div>
                                    <p className="text-sm font-medium text-gray-800">
                                        {indicator.label}
                                    </p>
                                    <p className="text-xs text-gray-600">
                                        {indicator.description}
                                    </p>
                                </div>
                            </li>
                        ))}
                    </ul>
                </div>
            )}

            {/* All Clear Message */}
            {activeIndicators.length === 0 && (
                <div className="flex items-center p-4 rounded-lg bg-white bg-opacity-60">
                    <svg className="w-5 h-5 text-green-500 mr-2" fill="currentColor" viewBox="0 0 20 20">
                        <path fillRule="evenodd" 
                              d="M10 18a8 8 0 100-16 8 8 0 000 16zm3.707-9.293a1 1 0 00-1.414-1.414L9 10.586 7.707 9.293a1 1 0 00-1.414 1.414l2 2a1 1 0 001.414 0l4-4z" 
                              clipRule="evenodd"/>
                    </svg>
                    <p className="text-sm text-green-700">
                        No phishing indicators detected. This email appears legitimate.
                    </p>
                </div>
            )}
        </div>
    );
}