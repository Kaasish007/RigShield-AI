
from fastapi import FastAPI

# Create FastAPI application
app = FastAPI(
    title="RigShield AI",
    description="Industrial Cybersecurity API",
    version="1.0.0"
)


# First API endpoint
@app.get("/")
def home():
    return {
        "message": "Welcome to RigShield AI",
        "status": "Backend is running"
    }


# Health check endpoint
@app.get("/api/health")
def health_check():
    return {
        "status": "healthy",
        "application": "RigShield AI"
    }


# Alerts endpoint
@app.get("/api/alerts")
def get_alerts():
    return {
        "status": "success",
        "alerts": [
            {
                "alert_id": "RS-001",
                "event": "Suspicious Modbus Write",
                "device": "PLC_01",
                "severity": "HIGH"
            }
        ]
    }
