
import asyncio
import json
from uuid import uuid4
from datetime import datetime
from pathlib import Path
import random

from pymodbus.client import AsyncModbusTcpClient
from Simulator.sensors import Sensors


# Project directory
BASE_DIR = Path(__file__).resolve().parent.parent.parent

# Telemetry storage
LOG_DIR = BASE_DIR / "data" / "simulated_logs"
LOG_DIR.mkdir(parents=True, exist_ok=True)

TELEMETRY_FILE = LOG_DIR / "process_telemetry.jsonl"


async def main(mode="NORMAL"):

    if mode not in ["NORMAL", "ATTACK"]:
        raise ValueError("Mode must be NORMAL or ATTACK")

    sensors = Sensors()

    client = AsyncModbusTcpClient(
        host="127.0.0.1",
        port=5020
    )

    await client.connect()

    if not client.connected:
        print("Could not connect to PLC")
        return

    print("Sensor system connected to PLC")
    print("Operating mode:", mode)

    try:

        while True:

            # Generate readings according to selected mode
            # Automatically select telemetry mode
            mode = random.choices(
            ["NORMAL", "ATTACK"],
            weights=[80, 20],
            k=1
            )[0]

            temperature = sensors.generate_temperature(mode)
            pressure = sensors.generate_pressure(mode)
            voltage = sensors.generate_voltage(mode)
            # Convert readings into integers
            registers = [
                int(temperature * 100),
                int(pressure * 100),
                int(voltage * 100)
            ]

            # Send readings to simulated PLC
            response = await client.write_registers(
                address=0,
                values=registers,
                device_id=1
            )

            if not response.isError():

                print("\nSensor data sent to PLC")
                print("Mode:", mode)
                print("Temperature:", temperature)
                print("Pressure:", pressure)
                print("Voltage:", voltage)

                # Save telemetry
                save_telemetry(
                    temperature,
                    pressure,
                    voltage,
                    mode
                )

            else:
                print("Failed to send sensor data")

            await asyncio.sleep(5)

    except KeyboardInterrupt:
        print("\nSensor publishing stopped.")

    finally:
        client.close()
        print("PLC connection closed.")


def save_telemetry(temperature, pressure, voltage, mode):

    telemetry = {
         "event_id": str(uuid4()),
        "event_type": "process_telemetry",
        "device_id": "PLC_01",
        "temperature": temperature,
        "pressure": pressure,
        "voltage": voltage,
        "mode": mode,
        "timestamp": datetime.now().isoformat()
    }

    with open(TELEMETRY_FILE, "a", encoding="utf-8") as file:
        file.write(json.dumps(telemetry) + "\n")

    print("Process telemetry saved.")


if __name__ == "__main__":
    asyncio.run(main())