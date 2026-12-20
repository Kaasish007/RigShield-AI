
import random
import json
import time

from datetime import datetime
from pathlib import Path


# Find the main project directory
BASE_DIR = Path(__file__).resolve().parent.parent

# Security event storage directory
LOG_DIR = BASE_DIR / "data" / "simulated_logs"

# Create the directory if it does not exist
LOG_DIR.mkdir(parents=True, exist_ok=True)

# Security event file
LOG_FILE = LOG_DIR / "security_events.jsonl"


print("RigShield AI - Attack Simulator")
print("Security event file:", LOG_FILE)

def unauthorized_device():

    event = {
        "event_type": "unauthorized_device_connection",
        "device_id": "PLC_01",
        "source_ip": "192.0.2.50",
        "destination_ip": "192.0.2.10",
        "protocol": "Modbus TCP",
        "severity": "HIGH",
        "description": "Unknown device attempting to communicate with PLC"
    }

    return event

def suspicious_modbus_write():

    event = {
        "event_type": "suspicious_modbus_write",
        "device_id": "PLC_01",
        "source_ip": "192.0.2.50",
        "destination_ip": "192.0.2.10",
        "protocol": "Modbus TCP",
        "operation": "WRITE",
        "register_address": 0,
        "severity": "HIGH",
        "description": "Unexpected write operation observed on PLC"
    }

    return event

def abnormal_temperature():

    temperature = round(random.uniform(95, 110), 2)

    event = {
        "event_type": "abnormal_process_reading",
        "device_id": "SENSOR_01",
        "source_ip": "SIMULATOR",
        "destination_ip": "PLC_01",
        "protocol": "SIMULATED_SENSOR",
        "temperature": temperature,
        "severity": "MEDIUM",
        "description": "Temperature exceeded configured simulation range"
    }

    return event

def unusual_communication():

    request_count = random.randint(100, 200)

    event = {
        "event_type": "unusual_communication_frequency",
        "device_id": "PLC_01",
        "source_ip": "192.0.2.50",
        "destination_ip": "192.0.2.10",
        "protocol": "Modbus TCP",
        "request_count": request_count,
        "severity": "MEDIUM",
        "description": "Unusually high simulated request frequency"
    }

    return event

def normal_modbus_communication():

    request_count = random.randint(5, 20)

    event = {
        "event_type": "normal_modbus_read",
        "device_id": "PLC_01",
        "source_ip": "192.0.2.20",
        "destination_ip": "192.0.2.10",
        "protocol": "Modbus TCP",
        "operation": "READ",
        "request_count": request_count,
        "description": "Normal simulated SCADA polling activity"
    }

    return event


scenarios = [
    normal_modbus_communication,
    unauthorized_device,
    suspicious_modbus_write,
    abnormal_temperature,
    unusual_communication
]

def generate_attack_event():

    # Randomly select one scenario
    scenario = random.choice(scenarios)

    # Execute the selected function
    event = scenario()

    # Generate a unique event ID
    event["event_id"] = f"EVT{int(time.time() * 1000)}"

    # Add the current timestamp
    event["timestamp"] = datetime.now().isoformat()

    return event

def save_event(event):

    with open(LOG_FILE, "a", encoding="utf-8") as file:

        file.write(json.dumps(event) + "\n")

    print("\nSecurity event saved successfully!")
    print(json.dumps(event, indent=4))

def run_simulation():

    print("\nRIGSHIELD AI - ATTACK SIMULATOR STARTED")
    print("Generating simulated security events...")
    print("Press CTRL + C to stop the simulation.")

    try:
        while True:

            # Generate a random security event
            event = generate_attack_event()

            # Save the event into the JSONL file
            save_event(event)

            # Wait for five seconds
            time.sleep(10)

    except KeyboardInterrupt:
        print("\nAttack simulation stopped.")



if __name__ == "__main__":
    run_simulation()