/**
 * API Service for Phishing Email Header Analyzer
 * 
 * This module handles all communication with the FastAPI backend.
 * Centralizing API calls here makes it easy to:
 * - Change the backend URL in one place
 * - Add authentication headers later
 * - Handle errors consistently
 * - Mock API responses for testing
 */

import axios from 'axios';

// Base URL for the backend API
// During development, the backend runs on port 8000
// In production, this would be your deployed backend URL
const API_BASE_URL = 'http://localhost:8000';

// Create an axios instance with default configuration
const apiClient = axios.create({
    baseURL: API_BASE_URL,
    timeout: 30000, // 30 second timeout for DNS lookups
    headers: {
        'Content-Type': 'application/json',
    },
});

/**
 * Analyze raw email headers for phishing indicators.
 * 
 * This is the main function that sends headers to the backend
 * and returns the complete analysis including:
 * - Parsed header fields
 * - Authentication results (SPF, DKIM, DMARC)
 * - IP geolocation data
 * - Risk assessment
 * 
 * @param {string} rawHeaders - Complete email headers as a text block
 * @returns {Promise<Object>} - The analysis response from the backend
 * @throws {Error} - If the API request fails
 */
export async function analyzeHeaders(rawHeaders) {
    try {
        const response = await apiClient.post('/api/analyze', {
            raw_headers: rawHeaders,
        });
        return response.data;
    } catch (error) {
        // We use the { cause: error } option to attach the full 
        // Axios error object to our custom Error instance.
        
        if (error.response) {
            // The server responded with an error status
            const serverMessage = error.response.data?.detail || 'Server error occurred';
            throw new Error(`Analysis failed: ${serverMessage}`, { cause: error });
            
        } else if (error.request) {
            // The request was made but no response received
            throw new Error(
                'Cannot connect to the analysis server. Please make sure the backend is running.', 
                { cause: error }
            );
            
        } else {
            // Something went wrong setting up the request
            throw new Error(`Request error: ${error.message}`, { cause: error });
        }
    }
}

/**
 * Check if the backend API is running and healthy.
 * 
 * Useful for displaying status information to the user
 * before they attempt an analysis.
 * 
* * @returns {Promise<Object>} - Health check response
 * @throws {Error} - If the API server is unreachable, with the original error as cause.
 */
export async function checkApiHealth() {
    try {
        const response = await apiClient.get('/');
        return response.data;
    } catch (error) {
        // Now 'error' is explicitly used, preserving the original context
        throw new Error('API server is not reachable', { cause: error });
    }
}

export default apiClient;