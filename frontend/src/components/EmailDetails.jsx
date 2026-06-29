/**
 * EmailDetails Component
 * 
 * Displays the basic email information extracted from headers.
 * Shows From, To, Subject, Date, Return-Path, and Message-ID
 * with domain mismatch highlighting.
 */

/**
 * Extract domain from email for mismatch detection.
 * Defined outside the component to avoid recreation on every render.
 */
function extractDomain(email) {
    if (!email) return '';
    const match = email.match(/@([\w.-]+)/);
    return match ? match[1].toLowerCase() : '';
}

/**
 * DetailRow - A simple presentational component for displaying a label-value pair.
 * Defined OUTSIDE the parent component to prevent React from recreating it
 * on every render cycle.
 */
function DetailRow({ label, value, highlight = false }) {
    return (
        <div className="flex py-2 border-b border-gray-100 last:border-b-0">
            <dt className="w-28 text-sm font-medium text-gray-500 shrink-0">
                {label}:
            </dt>
            <dd className={`text-sm break-all ${highlight ? 'text-orange-700 font-medium' : 'text-gray-900'}`}>
                {value || 'N/A'}
            </dd>
        </div>
    );
}

export default function EmailDetails({ results }) {
    if (!results) return null;

    const fromDomain = extractDomain(results.from_address);
    const returnDomain = extractDomain(results.return_path);
    const domainMismatch = fromDomain && returnDomain && fromDomain !== returnDomain;

    return (
        <div className="bg-white rounded-lg shadow-md p-6">
            <h2 className="text-lg font-semibold text-gray-800 mb-4">
                Email Details
            </h2>
            <dl>
                <DetailRow label="From" value={results.from_address} />
                <DetailRow label="To" value={results.to_address} />
                <DetailRow label="Subject" value={results.subject} />
                <DetailRow label="Date" value={results.date} />
                <DetailRow 
                    label="Return Path" 
                    value={results.return_path}
                    highlight={domainMismatch}
                />
                <DetailRow label="Message ID" value={results.message_id} />
            </dl>

            {/* Domain Mismatch Warning */}
            {domainMismatch && (
                <div className="mt-4 p-3 bg-orange-50 border border-orange-200 rounded-lg">
                    <div className="flex items-start">
                        <span className="text-orange-500 mr-2">⚠️</span>
                        <div>
                            <p className="text-sm font-medium text-orange-800">
                                Domain Mismatch Detected
                            </p>
                            <p className="text-xs text-orange-700 mt-1">
                                The Return-Path domain ({returnDomain}) does not match 
                                the From domain ({fromDomain}). This is a common indicator 
                                of email spoofing.
                            </p>
                        </div>
                    </div>
                </div>
            )}
        </div>
    );
}