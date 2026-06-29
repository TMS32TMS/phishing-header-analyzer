"""
Phishing Email Header Analyzer - Main Application Entry Point

This is the FastAPI application factory. It configures the web server,
registers API routes, and sets up middleware (like CORS).

SOC Analyst Context:
This file is the single entry point for deployment. In production,
a WSGI/ASGI server (like Gunicorn + Uvicorn workers) would load
this 'app' object to serve requests.
"""

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from app.routers import analysis

# Create the FastAPI application instance
# These metadata fields appear in the auto-generated API documentation
app = FastAPI(
    title="Phishing Email Header Analyzer API",
    description="API for analyzing email headers to detect phishing indicators, trace email routing, and visualize email journeys.",
    version="1.0.0",
    docs_url="/docs",    # Swagger UI at /docs
    redoc_url="/redoc"   # Alternative ReDoc UI at /redoc
)

# Configure CORS (Cross-Origin Resource Sharing)
# This is essential for development where frontend (localhost:5173)
# needs to communicate with backend (localhost:8000)
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],  # Allow all origins temporarily
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Register our API routers
# The analysis router handles the /api/analyze endpoint
app.include_router(analysis.router)


@app.get("/", tags=["health"])
async def health_check():
    """
    Health check endpoint.
    
    Used to verify the API is running. In production, load balancers
    and monitoring tools hit this endpoint to check service availability.
    
    Returns:
        Status message and version information
    """
    return {
        "status": "healthy",
        "service": "Phishing Email Header Analyzer API",
        "version": "1.0.0"
    }