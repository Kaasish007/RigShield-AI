
from fastapi import FastAPI
from pydantic import BaseModel

app = FastAPI(title="RigShield AI")

# Define the expected alert structure
class Alert(BaseModel):
    alert_id: str
    event: str
    device: str
    severity: str


# Create a POST endpoint
@app.post("/api/alerts")
def receive_alert(alert: Alert):

    return {
        "message": "Alert received successfully",
        "received_alert": alert
    }
