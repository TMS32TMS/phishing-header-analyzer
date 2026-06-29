/**
 * HeaderInput Component
 * 
 * A text area for users to paste raw email headers.
 * Includes validation, example placeholder, and clear functionality.
 * 
 * SOC Analyst Context:
 * Analysts typically copy headers from email clients:
 * - Gmail: "Show Original"
 * - Outlook: "View Message Source"
 * - Thunderbird: "View Source" (Ctrl+U)
 */

import { useState } from 'react';

export default function HeaderInput({ onSubmit, isLoading }) {
    const [headers, setHeaders] = useState('');
    const [error, setError] = useState('');

    /**
     * Validate that the input contains actual email headers.
     * A basic check: the text should contain common header fields.
     */
const validateHeaders = (text) => {
    if (!text || text.trim().length === 0) {
        return 'Please paste email headers to analyze.';
    }
    
    // Check for presence of common header fields (case-insensitive)
    // These are the most common fields that indicate valid email headers
    const hasFrom = /^From\s*:/im.test(text);
    const hasTo = /^To\s*:/im.test(text);
    const hasSubject = /^Subject\s*:/im.test(text);
    const hasReceived = /^Received\s*:/im.test(text);
    const hasReturnPath = /^Return-Path\s*:/im.test(text);
    const hasMessageId = /^Message-ID\s*:/im.test(text);
    const hasDate = /^Date\s*:/im.test(text);
    const hasDKIM = /^DKIM-Signature\s*:/im.test(text);
    const hasAuth = /^Authentication-Results\s*:/im.test(text);
    
    // Consider it valid headers if we find at least TWO common header fields
    const foundFields = [hasFrom, hasTo, hasSubject, hasReceived, 
                         hasReturnPath, hasMessageId, hasDate, 
                         hasDKIM, hasAuth].filter(Boolean).length;
    
    if (foundFields < 2) {
        return (
            'This does not appear to contain complete email headers. ' +
            'Please paste the full headers including fields like "From:", ' +
            '"To:", "Subject:", or "Received:".\n\n' +
            'Tip: In Gmail, use "Show Original". In Outlook, use "View Message Source".'
        );
    }
    
    // Additional check: warn if content looks like an email body, not headers
    // Headers typically have the format "Field-Name: value"
    const headerLines = text.split('\n').filter(line => line.trim().length > 0);
    const headerPatternCount = headerLines.filter(line => 
        /^[\w-]+\s*:/.test(line.trim())
    ).length;
    
    if (headerPatternCount < 3 && foundFields < 3) {
        return (
            'The pasted content does not have enough header fields. ' +
            'Make sure you are pasting the EMAIL HEADERS, not the email body.\n\n' +
            'Headers look like:\n' +
            '  From: sender@example.com\n' +
            '  To: recipient@example.com\n' +
            '  Received: from mail.example.com...'
        );
    }
    
    return null;
};

    /**
     * Handle form submission.
     * Validates the input and calls the parent's onSubmit callback.
     */
    function handleSubmit(e) {
        e.preventDefault();

        const validationError = validateHeaders(headers);
        if (validationError) {
            setError(validationError);
            return;
        }

        setError('');
        onSubmit(headers);
    }

    /**
     * Clear the input field.
     */
    const handleClear = () => {
        setHeaders('');
        setError('');
    };

    return (
        <div className="bg-white rounded-lg shadow-md p-6">
            <div className="flex items-center justify-between mb-4">
                <h2 className="text-xl font-semibold text-gray-800">
                    Email Header Analyzer
                </h2>
                <span className="text-sm text-gray-500">
                    Paste raw headers below
                </span>
            </div>
            
            <form onSubmit={handleSubmit}>
                {/* Text input area */}
                <div className="mb-4">
                    <textarea
                        value={headers}
                        onChange={(e) => {
                            setHeaders(e.target.value);
                            setError(''); // Clear error when user types
                        }}
                        placeholder={`Paste email headers here...\n\nExample:\nFrom: sender@example.com\nTo: recipient@example.com\nSubject: Important Message\nReceived: from mail.example.com...\nAuthentication-Results: spf=pass...`}
                        rows={12}
                        className="w-full px-4 py-3 border border-gray-300 rounded-lg 
                                 focus:ring-2 focus:ring-blue-500 focus:border-transparent
                                 font-mono text-sm resize-y
                                 disabled:bg-gray-100 disabled:cursor-not-allowed"
                        disabled={isLoading}
                    />
                    
                    {/* Character count */}
                    <div className="flex justify-between mt-1">
                        <span className="text-xs text-gray-500">
                            {headers.length} characters
                        </span>
                        {headers.length > 0 && (
                            <button
                                type="button"
                                onClick={handleClear}
                                className="text-xs text-gray-500 hover:text-gray-700"
                            >
                                Clear
                            </button>
                        )}
                    </div>
                </div>
                
                {/* Error message */}
                {error && (
                    <div className="mb-4 p-3 bg-red-50 border border-red-200 rounded-lg">
                        <p className="text-sm text-red-700">{error}</p>
                    </div>
                )}
                
                {/* Submit button */}
                <button
                    type="submit"
                    disabled={isLoading || headers.trim().length === 0}
                    className={`w-full py-3 px-4 rounded-lg font-medium text-white
                               transition-colors duration-200
                               ${isLoading || headers.trim().length === 0
                                   ? 'bg-gray-400 cursor-not-allowed'
                                   : 'bg-blue-600 hover:bg-blue-700 active:bg-blue-800'
                               }`}
                >
                    {isLoading ? (
                        <span className="flex items-center justify-center">
                            {/* Loading spinner */}
                            <svg className="animate-spin -ml-1 mr-3 h-5 w-5 text-white" 
                                 xmlns="http://www.w3.org/2000/svg" fill="none" viewBox="0 0 24 24">
                                <circle className="opacity-25" cx="12" cy="12" r="10" 
                                        stroke="currentColor" strokeWidth="4"></circle>
                                <path className="opacity-75" fill="currentColor" 
                                      d="M4 12a8 8 0 018-8V0C5.373 0 0 5.373 0 12h4zm2 5.291A7.962 7.962 0 014 12H0c0 3.042 1.135 5.824 3 7.938l3-2.647z">
                                </path>
                            </svg>
                            Analyzing Headers...
                        </span>
                    ) : (
                        'Analyze Headers'
                    )}
                </button>
            </form>
            
            {/* Help text */}
            <div className="mt-4 p-3 bg-blue-50 rounded-lg">
                <p className="text-xs text-blue-800">
                    <strong>How to get email headers:</strong><br/>
                    <strong>Gmail:</strong> Open email → three dots → "Show Original"<br/>
                    <strong>Outlook:</strong> Open email → three dots → "View" → "View Message Source"<br/>
                    <strong>Yahoo:</strong> Open email → three dots → "View Raw Message"
                </p>
            </div>
        </div>
    );
}