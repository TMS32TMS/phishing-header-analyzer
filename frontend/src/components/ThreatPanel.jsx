/**
 * ThreatPanel Component
 * 
 * Displays comprehensive threat assessment results including
 * evidence items, confidence score, recommended actions, and
 * a detailed technical summary.
 * 
 * This component mirrors what professional SOC tools display
 * after analyzing a potential threat.
 */

import { useState } from 'react';

export default function ThreatPanel({ threatAssessment }) {
    const [expandedEvidence, setExpandedEvidence] = useState({});
    const [showAllActions, setShowAllActions] = useState(false);

    if (!threatAssessment) {
        return (
            <div className="bg-white rounded-lg shadow-md p-6">
                <p className="text-gray-500 text-center">
                    No threat assessment data available
                </p>
            </div>
        );
    }

    /**
     * Toggle expansion of an evidence item to show full details.
     */
    const toggleEvidence = (index) => {
        setExpandedEvidence(prev => ({
            ...prev,
            [index]: !prev[index]
        }));
    };

    /**
     * Get color scheme based on evidence strength.
     */
    const getStrengthColors = (strength) => {
        switch (strength) {
            case 'definitive':
                return {
                    badge: 'bg-red-600 text-white',
                    border: 'border-red-300',
                    bg: 'bg-red-50',
                    icon: '🔴'
                };
            case 'strong':
                return {
                    badge: 'bg-orange-600 text-white',
                    border: 'border-orange-300',
                    bg: 'bg-orange-50',
                    icon: '🟠'
                };
            case 'moderate':
                return {
                    badge: 'bg-yellow-600 text-white',
                    border: 'border-yellow-300',
                    bg: 'bg-yellow-50',
                    icon: '🟡'
                };
            case 'weak':
                return {
                    badge: 'bg-blue-600 text-white',
                    border: 'border-blue-300',
                    bg: 'bg-blue-50',
                    icon: '🔵'
                };
            default:
                return {
                    badge: 'bg-gray-600 text-white',
                    border: 'border-gray-300',
                    bg: 'bg-gray-50',
                    icon: '⚪'
                };
        }
    };

    /**
     * Get category display name and icon.
     */
    const getCategoryInfo = (category) => {
        const categories = {
            'Domain Spoofing': { icon: '🎭', label: 'Domain Spoofing' },
            'Authentication Failure': { icon: '🔐', label: 'Authentication Failure' },
            'Suspicious Email Routing': { icon: '🌍', label: 'Suspicious Routing' },
            'Domain Deception': { icon: '🕵️', label: 'Domain Deception' },
            'Security Configuration Weakness': { icon: '⚠️', label: 'Weak Configuration' },
        };
        return categories[category] || { icon: '📋', label: category };
    };

    const evidenceItems = threatAssessment.evidence_items || [];
    const recommendedActions = threatAssessment.recommended_actions || [];
    const displayedActions = showAllActions 
        ? recommendedActions 
        : recommendedActions.slice(0, 3);

    return (
        <div className="bg-white rounded-lg shadow-md p-6">
            {/* Header */}
            <div className="flex items-center justify-between mb-6">
                <h2 className="text-lg font-semibold text-gray-800">
                    Threat Assessment Details
                </h2>
                {threatAssessment.confidence !== undefined && (
                    <div className="flex items-center">
                        <span className="text-sm text-gray-600 mr-2">Confidence:</span>
                        <div className="w-24 h-2 bg-gray-200 rounded-full overflow-hidden">
                            <div 
                                className={`h-full rounded-full ${
                                    threatAssessment.confidence > 0.8 
                                        ? 'bg-green-500' 
                                        : threatAssessment.confidence > 0.5 
                                            ? 'bg-yellow-500' 
                                            : 'bg-red-500'
                                }`}
                                style={{ width: `${(threatAssessment.confidence * 100)}%` }}
                            ></div>
                        </div>
                        <span className="text-sm font-semibold text-gray-700 ml-2">
                            {(threatAssessment.confidence * 100).toFixed(0)}%
                        </span>
                    </div>
                )}
            </div>

            {/* Verdict */}
            <div className={`p-4 rounded-lg mb-6 ${
                threatAssessment.risk_level === 'CRITICAL' ? 'bg-red-50 border border-red-200' :
                threatAssessment.risk_level === 'HIGH' ? 'bg-orange-50 border border-orange-200' :
                threatAssessment.risk_level === 'MEDIUM' ? 'bg-yellow-50 border border-yellow-200' :
                threatAssessment.risk_level === 'LOW' ? 'bg-blue-50 border border-blue-200' :
                'bg-green-50 border border-green-200'
            }`}>
                <p className="text-sm font-medium text-gray-800">
                    {threatAssessment.verdict || 'No verdict available'}
                </p>
                {threatAssessment.technical_summary && (
                    <p className="text-xs text-gray-600 mt-2 font-mono">
                        {threatAssessment.technical_summary}
                    </p>
                )}
            </div>

            {/* Evidence Summary Stats */}
            <div className="grid grid-cols-4 gap-3 mb-6">
                <div className="bg-red-50 rounded-lg p-3 text-center">
                    <p className="text-xl font-bold text-red-700">
                        {threatAssessment.definitive_count || 0}
                    </p>
                    <p className="text-xs text-red-600">Definitive</p>
                </div>
                <div className="bg-orange-50 rounded-lg p-3 text-center">
                    <p className="text-xl font-bold text-orange-700">
                        {threatAssessment.strong_count || 0}
                    </p>
                    <p className="text-xs text-orange-600">Strong</p>
                </div>
                <div className="bg-yellow-50 rounded-lg p-3 text-center">
                    <p className="text-xl font-bold text-yellow-700">
                        {threatAssessment.moderate_count || 0}
                    </p>
                    <p className="text-xs text-yellow-600">Moderate</p>
                </div>
                <div className="bg-blue-50 rounded-lg p-3 text-center">
                    <p className="text-xl font-bold text-blue-700">
                        {threatAssessment.weak_count || 0}
                    </p>
                    <p className="text-xs text-blue-600">Weak</p>
                </div>
            </div>

            {/* Evidence Items */}
            {evidenceItems.length > 0 && (
                <div className="mb-6">
                    <h3 className="text-sm font-semibold text-gray-700 mb-3">
                        Evidence Details ({evidenceItems.length} items)
                    </h3>
                    <div className="space-y-3">
                        {evidenceItems.map((item, index) => {
                            const colors = getStrengthColors(item.strength);
                            const category = getCategoryInfo(item.category);
                            const isExpanded = expandedEvidence[index] || false;

                            return (
                                <div 
                                    key={index}
                                    className={`border rounded-lg overflow-hidden ${colors.border}`}
                                >
                                    {/* Evidence Header - Always visible */}
                                    <div 
                                        className={`flex items-start p-3 cursor-pointer hover:bg-opacity-80 ${colors.bg}`}
                                        onClick={() => toggleEvidence(index)}
                                    >
                                        <span className="text-lg mr-3 shrink-0">
                                            {category.icon}
                                        </span>
                                        <div className="flex-1 min-w-0">
                                            <div className="flex items-center justify-between mb-1">
                                                <span className="text-sm font-medium text-gray-800 truncate">
                                                    {item.indicator}
                                                </span>
                                                <span className={`text-xs px-2 py-0.5 rounded-full font-medium ml-2 shrink-0 ${colors.badge}`}>
                                                    {item.strength.toUpperCase()}
                                                </span>
                                            </div>
                                            <p className="text-xs text-gray-600">
                                                {category.label}
                                            </p>
                                        </div>
                                        <svg 
                                            className={`w-5 h-5 text-gray-400 ml-2 shrink-0 transition-transform ${isExpanded ? 'rotate-180' : ''}`} 
                                            fill="none" 
                                            viewBox="0 0 24 24" 
                                            stroke="currentColor"
                                        >
                                            <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M19 9l-7 7-7-7" />
                                        </svg>
                                    </div>

                                    {/* Evidence Details - Expandable */}
                                    {isExpanded && (
                                        <div className="p-3 bg-white border-t border-gray-100">
                                            <div className="mb-3">
                                                <h4 className="text-xs font-semibold text-gray-500 uppercase mb-1">
                                                    Description
                                                </h4>
                                                <p className="text-sm text-gray-700">
                                                    {item.description}
                                                </p>
                                            </div>
                                            {item.recommendation && (
                                                <div>
                                                    <h4 className="text-xs font-semibold text-gray-500 uppercase mb-1">
                                                        Recommendation
                                                    </h4>
                                                    <p className="text-sm text-gray-700">
                                                        {item.recommendation}
                                                    </p>
                                                </div>
                                            )}
                                        </div>
                                    )}
                                </div>
                            );
                        })}
                    </div>
                </div>
            )}

            {/* No Evidence State */}
            {evidenceItems.length === 0 && (
                <div className="mb-6 p-4 bg-gray-50 rounded-lg text-center">
                    <p className="text-sm text-gray-500">
                        No suspicious evidence detected. This email appears clean.
                    </p>
                </div>
            )}

            {/* Recommended Actions */}
            {recommendedActions.length > 0 && (
                <div className="mb-4">
                    <h3 className="text-sm font-semibold text-gray-700 mb-3">
                        Recommended Actions
                    </h3>
                    <div className="space-y-2">
                        {displayedActions.map((action, index) => (
                            <div key={index} className="flex items-start p-3 bg-gray-50 rounded-lg">
                                <span className="text-sm font-bold text-gray-400 mr-3 shrink-0">
                                    {index + 1}.
                                </span>
                                <p className="text-sm text-gray-700">{action}</p>
                            </div>
                        ))}
                    </div>
                    {recommendedActions.length > 3 && (
                        <button
                            onClick={() => setShowAllActions(!showAllActions)}
                            className="mt-2 text-sm text-blue-600 hover:text-blue-800 font-medium"
                        >
                            {showAllActions 
                                ? 'Show fewer actions' 
                                : `Show all ${recommendedActions.length} actions`
                            }
                        </button>
                    )}
                </div>
            )}

            {/* Threat Categories */}
            {threatAssessment.threat_categories && threatAssessment.threat_categories.length > 0 && (
                <div>
                    <h3 className="text-sm font-semibold text-gray-700 mb-2">
                        Threat Categories Detected
                    </h3>
                    <div className="flex flex-wrap gap-2">
                        {threatAssessment.threat_categories.map((category, index) => {
                            const info = getCategoryInfo(category);
                            return (
                                <span 
                                    key={index}
                                    className="inline-flex items-center px-3 py-1 rounded-full text-xs font-medium bg-gray-100 text-gray-700"
                                >
                                    <span className="mr-1">{info.icon}</span>
                                    {info.label}
                                </span>
                            );
                        })}
                    </div>
                </div>
            )}
        </div>
    );
}