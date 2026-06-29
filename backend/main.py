"""
Application entry point for running with uvicorn.

This file exists at the project root so you can run:
    uvicorn main:app --reload

It simply imports the configured app from the app package.
"""

from app.main import app

# The 'app' object is what uvicorn loads
# All configuration is in app/main.py