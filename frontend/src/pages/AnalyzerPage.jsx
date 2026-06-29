/**
 * AnalyzerPage Component
 * 
 * The main analysis page where users paste headers and view results.
 * This is the primary interface for SOC analysts to investigate emails.
 * 
 * Layout: Input at top, results displayed in a responsive grid below.
 */

import { useState } from 'react';
import HeaderInput from '../components/HeaderInput';
import RiskPanel from '../components/RiskPanel';
import ThreatPanel from '../components/ThreatPanel';
import AuthResults from '../components/AuthResults';
import EmailDetails from '../components/EmailDetails';
import RouteTimeline from '../components/RouteTimeline';
import JourneyMap from '../components/JourneyMap';
import { analyzeHeaders } from '../services/api';

export default function AnalyzerPage() {
    // State management
    const [isLoading, setIsLoading] = useState(false);
    const [results, setResults] = useState(null);
    const [error, setError] = useState(null);

    /**
     * Handle header submission.
     * Sends headers to the backend and processes the response.
     */
    const handleAnalyze = async (headers) => {
        setIsLoading(true);
        setError(null);
        setResults(null);
        
        try {
            const data = await analyzeHeaders(headers);
            setResults(data);
        } catch (err) {
            setError(err.message);
        } finally {
            setIsLoading(false);
        }
    };

    return (
        <div className="min-h-screen bg-gray-100">
            {/* Header */}
            <header className="bg-white shadow-md border-b border-gray-300">
                <div className="max-w-7xl mx-auto px-6 py-5">
                    <div className="flex items-center justify-between">
                        <div>
                            <h1 className="text-3xl font-bold text-gray-900">
                                Phishing Email Header Analyzer
                            </h1>
                            <p className="text-base text-gray-700 mt-1">
                                Analyze email headers for spoofing and phishing indicators
                            </p>
                        </div>
                        {/* API Status Indicator */}
                        <div className="flex items-center bg-green-50 px-4 py-2 rounded-full border border-green-200">
                            <span className="w-3 h-3 rounded-full bg-green-500 mr-2 animate-pulse"></span>
                            <span className="text-sm font-medium text-green-800">API Connected</span>
                        </div>
                    </div>
                </div>
            </header>

            <main className="max-w-7xl mx-auto px-6 py-8">
                {/* Input Section - Full Width at Top */}
                <div className="mb-8">
                    <HeaderInput 
                        onSubmit={handleAnalyze} 
                        isLoading={isLoading} 
                    />
                </div>
                
                {/* Error Display */}
                {error && (
                    <div className="mb-8 p-5 bg-red-50 border-2 border-red-300 rounded-xl">
                        <div className="flex items-start">
                            <svg className="w-6 h-6 text-red-500 mr-3 shrink-0 mt-0.5" 
                                 fill="currentColor" viewBox="0 0 20 20">
                                <path fillRule="evenodd" 
                                      d="M10 18a8 8 0 100-16 8 8 0 000 16zM8.707 7.293a1 1 0 00-1.414 1.414L8.586 10l-1.293 1.293a1 1 0 101.414 1.414L10 11.414l1.293 1.293a1 1 0 001.414-1.414L11.414 10l1.293-1.293a1 1 0 00-1.414-1.414L10 8.586 8.707 7.293z" 
                                      clipRule="evenodd"/>
                            </svg>
                            <div>
                                <h3 className="text-base font-bold text-red-900">
                                    Analysis Error
                                </h3>
                                <p className="text-sm text-red-800 mt-1 font-medium">{error}</p>
                                <p className="text-xs text-red-700 mt-2">
                                    Make sure the backend server is running on port 8000.
                                </p>
                            </div>
                        </div>
                    </div>
                )}
                
                {/* Loading State */}
                {isLoading && (
                    <div className="bg-white rounded-xl shadow-lg p-16 text-center">
                        <div className="animate-spin rounded-full h-16 w-16 border-4 border-blue-600 border-t-transparent mx-auto mb-6"></div>
                        <p className="text-xl font-semibold text-gray-900">Analyzing Email Headers...</p>
                        <p className="text-base text-gray-700 mt-2">
                            Performing DNS lookups, IP geolocation, and threat analysis
                        </p>
                    </div>
                )}
                
                {/* Results Grid - All Cards in Equal Grid */}
                {results && !isLoading && (
                    <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
                        {/* Risk Assessment - Full width on mobile, half on desktop */}
                        <div className="md:col-span-2">
                            <RiskPanel 
                                riskScore={results.risk_score}
                                riskLevel={results.risk_level}
                                indicators={results.risk_indicators}
                                summary={results.summary}
                            />
                        </div>
                        
                        {/* Threat Assessment Details */}
                        {results.threat_assessment && (
                            <div className="md:col-span-2">
                                <ThreatPanel threatAssessment={results.threat_assessment} />
                            </div>
                        )}
                        
                        {/* Authentication Results */}
                        <div>
                            <AuthResults 
                                authentication={results.authentication}
                            />
                        </div>
                        
                        {/* Email Details */}
                        <div>
                            <EmailDetails results={results} />
                        </div>

                        {/* Email Journey Map - Full Width */}
                        {results.received_hops && results.received_hops.length > 0 && (
                            <div className="md:col-span-2">
                                <JourneyMap hops={results.received_hops} />
                            </div>
                        )}

                        {/* Route Timeline - Full Width */}
                        {results.received_hops && results.received_hops.length > 0 && (
                            <div className="md:col-span-2">
                                <RouteTimeline hops={results.received_hops} />
                            </div>
                        )}
                    </div>
                )}
                
                {/* Empty State */}
                {!results && !isLoading && !error && (
                    <div className="bg-white rounded-xl shadow-lg p-16 text-center">
                        <div className="text-7xl mb-6">📧</div>
                        <h2 className="text-2xl font-bold text-gray-900 mb-3">
                            Ready to Analyze
                        </h2>
                        <p className="text-lg text-gray-700 max-w-lg mx-auto">
                            Paste email headers in the input area above and click "Analyze Headers" 
                            to begin the security analysis.
                        </p>
                        <div className="mt-8 grid grid-cols-2 md:grid-cols-4 gap-4 max-w-3xl mx-auto">
                            <div className="p-4 bg-blue-100 rounded-xl border border-blue-200">
                                <p className="text-2xl mb-2">🔐</p>
                                <p className="text-sm font-bold text-blue-900">Authentication</p>
                                <p className="text-xs text-blue-700 mt-1">SPF, DKIM, DMARC verification</p>
                            </div>
                            <div className="p-4 bg-green-100 rounded-xl border border-green-200">
                                <p className="text-2xl mb-2">🌍</p>
                                <p className="text-sm font-bold text-green-900">Geolocation</p>
                                <p className="text-xs text-green-700 mt-1">IP mapping and route tracking</p>
                            </div>
                            <div className="p-4 bg-purple-100 rounded-xl border border-purple-200">
                                <p className="text-2xl mb-2">⚠️</p>
                                <p className="text-sm font-bold text-purple-900">Risk Scoring</p>
                                <p className="text-xs text-purple-700 mt-1">Weighted threat assessment</p>
                            </div>
                            <div className="p-4 bg-orange-100 rounded-xl border border-orange-200">
                                <p className="text-2xl mb-2">📋</p>
                                <p className="text-sm font-bold text-orange-900">Evidence</p>
                                <p className="text-xs text-orange-700 mt-1">Detailed forensic evidence</p>
                            </div>
                        </div>
                    </div>
                )}
            </main>
        </div>
    );
}