/**
 * HomePage Component
 * 
 * Landing page with project overview, feature highlights,
 * and navigation to the analyzer tool.
 */

import { Link } from 'react-router-dom';

export default function HomePage() {
    return (
        <div className="min-h-screen bg-linear-to-br from-blue-50 to-indigo-100">
            {/* Hero Section */}
            <div className="max-w-5xl mx-auto px-4 py-16">
                <div className="text-center mb-12">
                    <div className="text-6xl mb-6">📧🔍</div>
                    <h1 className="text-4xl font-bold text-gray-800 mb-4">
                        Phishing Email Header Analyzer
                    </h1>
                    <p className="text-xl text-gray-600 max-w-2xl mx-auto text-center">
                        A professional-grade email forensics tool for SOC analysts.
                        Analyze headers, verify authentication, and visualize email journeys
                        to detect sophisticated phishing attacks.
                    </p>
                    <Link
                        to="/analyze"
                        className="inline-block mt-8 px-8 py-4 bg-blue-600 text-white font-semibold 
                                 rounded-lg hover:bg-blue-700 transition-colors shadow-lg"
                    >
                        Start Analyzing
                    </Link>
                </div>

                {/* Feature Cards */}
                <div className="grid grid-cols-1 md:grid-cols-3 gap-6 mt-12">
                    <div className="bg-white rounded-xl shadow-md p-6">
                        <div className="text-3xl mb-4">🛡️</div>
                        <h3 className="text-lg font-semibold text-gray-800 mb-2">
                            Authentication Analysis
                        </h3>
                        <p className="text-gray-600 text-sm">
                            Automatically verify SPF, DKIM, and DMARC configurations.
                            Detect domain spoofing and authentication bypass attempts.
                        </p>
                    </div>

                    <div className="bg-white rounded-xl shadow-md p-6">
                        <div className="text-3xl mb-4">🌍</div>
                        <h3 className="text-lg font-semibold text-gray-800 mb-2">
                            Route Visualization
                        </h3>
                        <p className="text-gray-600 text-sm">
                            See the email's journey on an interactive world map.
                            Instantly spot suspicious routing through high-risk countries.
                        </p>
                    </div>

                    <div className="bg-white rounded-xl shadow-md p-6">
                        <div className="text-3xl mb-4">⚠️</div>
                        <h3 className="text-lg font-semibold text-gray-800 mb-2">
                            Risk Scoring
                        </h3>
                        <p className="text-gray-600 text-sm">
                            Get an immediate security verdict with weighted risk scoring
                            based on multiple indicators and industry best practices.
                        </p>
                    </div>
                </div>
            </div>
        </div>
    );
}