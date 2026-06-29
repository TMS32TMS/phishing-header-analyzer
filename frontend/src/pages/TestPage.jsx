/**
 * TestPage Component
 * 
 * Quick testing page with pre-loaded email samples
 * for verifying analyzer accuracy.
 */

import { useState } from 'react';
import { analyzeHeaders } from '../services/api';

const SAMPLES = {
    legitimate: {
        label: '✅ Legitimate (Exness via Amazon SES)',
        headers: `From: "Exness.com" <no-reply@exness.com>
To: user@gmail.com
Subject: Your password has been changed
Date: Thu, 25 Jun 2026 00:06:40 +0000
Return-Path: <0107019efc19a730-000000@aws-euce1.exness.com>
Message-ID: <test@eu-central-1.amazonses.com>
Received: from amazonses.com (amazonses.com. [69.169.224.56])
 by mx.google.com with ESMTPS;
 Thu, 25 Jun 2026 00:06:40 +0000
Authentication-Results: mx.google.com;
 spf=pass smtp.mailfrom=aws-euce1.exness.com;
 dkim=pass header.i=@exness.com;
 dmarc=pass (p=QUARANTINE) header.from=exness.com`
    },
    phishing: {
        label: '🚨 Phishing (CEO Fraud)',
        headers: `From: CEO <ceo@company.com>
To: accounting@company.com
Subject: URGENT: Wire Transfer Required
Return-Path: <hacker@evil-domain.xyz>
Message-ID: <12345@evil-domain.xyz>
Received: from evil-domain.xyz (evil-domain.xyz. [198.51.100.25])
 by mail.company.com with SMTP;
 Mon, 25 Mar 2024 09:55:00 +0000
Authentication-Results: mail.company.com;
 spf=fail smtp.mailfrom=evil-domain.xyz;
 dkim=fail;
 dmarc=fail (p=REJECT) header.from=company.com`
    },
    suspicious: {
        label: '⚠️ Suspicious (Mismatched Return-Path)',
        headers: `From: PayPal <service@paypal.com>
To: user@example.com
Subject: Account Limited - Verify Now
Return-Path: <bounce@unknown-mailer.xyz>
Message-ID: <abc@unknown-mailer.xyz>
Received: from unknown-mailer.xyz (unknown-mailer.xyz. [203.0.113.5])
 by mx.example.com with SMTP;
 Mon, 25 Mar 2024 10:00:00 +0000
Authentication-Results: mx.example.com;
 spf=softfail;
 dkim=none;
 dmarc=fail header.from=paypal.com`
    }
};

export default function TestPage() {
    const [results, setResults] = useState({});
    const [loading, setLoading] = useState({});

    const runTest = async (key, headers) => {
        setLoading(prev => ({ ...prev, [key]: true }));
        try {
            const data = await analyzeHeaders(headers);
            setResults(prev => ({ ...prev, [key]: data }));
        } catch (err) {
            setResults(prev => ({ ...prev, [key]: { error: err.message } }));
        } finally {
            setLoading(prev => ({ ...prev, [key]: false }));
        }
    };

    const runAllTests = () => {
        Object.entries(SAMPLES).forEach(([key, sample]) => {
            runTest(key, sample.headers);
        });
    };

    return (
        <div className="min-h-screen bg-gray-100 p-8">
            <div className="max-w-4xl mx-auto">
                <h1 className="text-3xl font-bold text-black mb-2">
                    Analyzer Test Suite
                </h1>
                <p className="text-gray-700 mb-8">
                    Test the analyzer against known samples to verify accuracy
                </p>

                <button
                    onClick={runAllTests}
                    className="mb-8 px-6 py-3 bg-blue-600 text-white font-semibold rounded-lg 
                             hover:bg-blue-700 transition-colors"
                >
                    Run All Tests
                </button>

                <div className="space-y-6">
                    {Object.entries(SAMPLES).map(([key, sample]) => (
                        <div key={key} className="bg-white rounded-xl shadow-md p-6">
                            <div className="flex items-center justify-between mb-4">
                                <h2 className="text-lg font-bold text-black">{sample.label}</h2>
                                <button
                                    onClick={() => runTest(key, sample.headers)}
                                    disabled={loading[key]}
                                    className="px-4 py-2 bg-gray-100 text-gray-700 rounded-lg 
                                             hover:bg-gray-200 disabled:opacity-50 text-sm"
                                >
                                    {loading[key] ? 'Testing...' : 'Run Test'}
                                </button>
                            </div>
                            
                            {results[key] && (
                                <div className={`p-4 rounded-lg ${
                                    results[key].error 
                                        ? 'bg-red-50 border border-red-200' 
                                        : results[key].risk_level === 'INFO' || results[key].risk_level === 'LOW'
                                            ? 'bg-green-50 border border-green-200'
                                            : results[key].risk_level === 'CRITICAL' || results[key].risk_level === 'HIGH'
                                                ? 'bg-red-50 border border-red-200'
                                                : 'bg-yellow-50 border border-yellow-200'
                                }`}>
                                    {results[key].error ? (
                                        <p className="text-red-700 font-medium">{results[key].error}</p>
                                    ) : (
                                        <div>
                                            <div className="flex items-center gap-4 mb-2">
                                                <span className="text-2xl font-bold text-black">
                                                    {results[key].risk_score}/100
                                                </span>
                                                <span className={`px-3 py-1 rounded-full text-sm font-bold text-white
                                                    ${results[key].risk_level === 'CRITICAL' ? 'bg-red-600' : ''}
                                                    ${results[key].risk_level === 'HIGH' ? 'bg-orange-600' : ''}
                                                    ${results[key].risk_level === 'MEDIUM' ? 'bg-yellow-600' : ''}
                                                    ${results[key].risk_level === 'LOW' ? 'bg-blue-600' : ''}
                                                    ${results[key].risk_level === 'INFO' ? 'bg-green-600' : ''}
                                                `}>
                                                    {results[key].risk_level}
                                                </span>
                                            </div>
                                            <p className="text-sm text-gray-700">{results[key].summary}</p>
                                        </div>
                                    )}
                                </div>
                            )}
                        </div>
                    ))}
                </div>
            </div>
        </div>
    );
}