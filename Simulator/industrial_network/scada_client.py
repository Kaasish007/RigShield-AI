
import asyncio
from pymodbus.client import AsyncModbusTcpClient


async def main():

    client = AsyncModbusTcpClient(
        host="127.0.0.1",
        port=5020
    )

    await client.connect()

    if not client.connected:
        print("Could not connect to PLC")
        return

    print("SCADA connected to PLC")

    try:
        while True:

            response = await client.read_holding_registers(
                address=0,
                count=3,
                device_id=1
            )

            if not response.isError():

                temperature = response.registers[0] / 100
                pressure = response.registers[1] / 100
                voltage = response.registers[2] / 100

                print("\n========== SCADA MONITOR ==========")
                print(f"Temperature : {temperature} C")
                print(f"Pressure    : {pressure} PSI")
                print(f"Voltage     : {voltage} V")
                print("===================================")

            else:
                print("Register read failed")

            await asyncio.sleep(5)

    finally:
        client.close()


if __name__ == "__main__":
    asyncio.run(main())
