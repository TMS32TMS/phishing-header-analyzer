/**
 * AuthResults Component
 * Displays email authentication results (SPF, DKIM, DMARC) with
 * visual pass/fail indicators and detailed explanations.
 */

/**
 * Render a single authentication result row.
 * Defined outside the main component to prevent re-mounting on every render.
 */
const AuthRow = ({ label, result, domain, description }) => {
    const isPass = result?.toLowerCase() === 'pass';
    const isFail = result?.toLowerCase() === 'fail';
    const isSoftFail = result?.toLowerCase() === 'softfail';
    const isError = result?.toLowerCase() === 'temperror' || result?.toLowerCase() === 'permerror';

    return (
        <div className="flex items-start p-3 border-b border-gray-100 last:border-b-0">
            {/* Status Icon */}
            <div className="shrink-0 mr-3">
                {isPass && (
                    <div className="w-8 h-8 rounded-full bg-green-100 flex items-center justify-center">
                        <svg className="w-5 h-5 text-green-600" fill="currentColor" viewBox="0 0 20 20">
                            <path fillRule="evenodd" d="M16.707 5.293a1 1 0 010 1.414l-8 8a1 1 0 01-1.414 0l-4-4a1 1 0 011.414-1.414L8 12.586l7.293-7.293a1 1 0 011.414 0z" clipRule="evenodd"/>
                        </svg>
                    </div>
                )}
                {(isFail || isSoftFail) && (
                    <div className="w-8 h-8 rounded-full bg-red-100 flex items-center justify-center">
                        <svg className="w-5 h-5 text-red-600" fill="currentColor" viewBox="0 0 20 20">
                            <path fillRule="evenodd" d="M4.293 4.293a1 1 0 011.414 0L10 8.586l4.293-4.293a1 1 0 111.414 1.414L11.414 10l4.293 4.293a1 1 0 01-1.414 1.414L10 11.414l-4.293 4.293a1 1 0 01-1.414-1.414L8.586 10 4.293 5.707a1 1 0 010-1.414z" clipRule="evenodd"/>
                        </svg>
                    </div>
                )}
                {isError && (
                    <div className="w-8 h-8 rounded-full bg-yellow-100 flex items-center justify-center">
                        <svg className="w-5 h-5 text-yellow-600" fill="currentColor" viewBox="0 0 20 20">
                            <path fillRule="evenodd" d="M8.257 3.099c.765-1.36 2.722-1.36 3.486 0l5.58 9.92c.75 1.334-.213 2.98-1.742 2.98H4.42c-1.53 0-2.493-1.646-1.743-2.98l5.58-9.92zM11 13a1 1 0 11-2 0 1 1 0 012 0zm-1-8a1 1 0 00-1 1v3a1 1 0 002 0V6a1 1 0 00-1-1z" clipRule="evenodd"/>
                        </svg>
                    </div>
                )}
                {!isPass && !isFail && !isSoftFail && !isError && (
                    <div className="w-8 h-8 rounded-full bg-gray-100 flex items-center justify-center">
                        <span className="text-gray-500 text-xs font-bold">-</span>
                    </div>
                )}
            </div>

            {/* Details */}
            <div className="flex-1">
                <div className="flex items-center justify-between">
                    <h4 className="font-semibold text-gray-800">{label}</h4>
                    <span className={`text-xs px-2 py-1 rounded-full font-medium
                        ${isPass ? 'bg-green-100 text-green-700' : ''}
                        ${isFail ? 'bg-red-100 text-red-700' : ''}
                        ${isSoftFail ? 'bg-orange-100 text-orange-700' : ''}
                        ${isError ? 'bg-yellow-100 text-yellow-700' : ''}
                        ${!isPass && !isFail && !isSoftFail && !isError ? 'bg-gray-100 text-gray-600' : ''}
                    `}>
                        {result?.toUpperCase() || 'NONE'}
                    </span>
                </div>
                {description && (
                    <p className="text-xs text-gray-500 mt-0.5">{description}</p>
                )}
                {domain && (
                    <p className="text-sm text-gray-600 mt-1">Domain: {domain}</p>
                )}
            </div>
        </div>
    );
};

export default function AuthResults({ authentication }) {
    if (!authentication) {
        return (
            <div className="bg-white rounded-lg shadow-md p-6">
                <p className="text-gray-500 text-center">
                    No authentication data available
                </p>
            </div>
        );
    }

    return (
        <div className="bg-white rounded-lg shadow-md p-6">
            <h2 className="text-lg font-semibold text-gray-800 mb-4">
                Email Authentication
            </h2>
            
            {/* SPF Result */}
            <AuthRow 
                label="SPF (Sender Policy Framework)"
                result={authentication.spf_result}
                domain={authentication.spf_domain}
                description="Verifies the sending server is authorized to send for the domain."
            />
            
            {/* DKIM Result */}
            <AuthRow 
                label="DKIM (DomainKeys Identified Mail)"
                result={authentication.dkim_result}
                domain={authentication.dkim_domain}
                description="Verifies the email was cryptographically signed and not tampered with."
            />
            
            {/* DMARC Result */}
            <AuthRow 
                label="DMARC (Domain-based Authentication)"
                result={authentication.dmarc_result}
                domain={null}
                description="Enforces alignment between SPF/DKIM and the visible From address."
            />
            
            {/* DMARC Policy */}
            {authentication.dmarc_policy && (
                <div className="mt-4 p-3 bg-gray-50 rounded-lg">
                    <p className="text-sm text-gray-700">
                        <strong>DMARC Policy:</strong> {authentication.dmarc_policy.toUpperCase()}
                        {authentication.dmarc_policy.toLowerCase() === 'reject' && 
                            ' - This domain requests that failing emails be rejected entirely.'}
                        {authentication.dmarc_policy.toLowerCase() === 'quarantine' && 
                            ' - This domain requests that failing emails be sent to spam.'}
                        {authentication.dmarc_policy.toLowerCase() === 'none' && 
                            ' - This domain only monitors authentication (no enforcement).'}
                    </p>
                </div>
            )}
        </div>
    );
}