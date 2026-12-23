import time
import csv
import os
from datetime import datetime
from sensors import Sensors
from plc import PLC
sensors=Sensors()
plc1=PLC("PLC_01")
plc2=PLC("PLC_02")
def monitor_power_plant():
    os.makedirs("../data/simulated_logs",exist_ok=True)
    file_path="../data/simulated_logs/power_plant_logs.csv"
    with open(file_path,"w",newline="") as file:
        writer=csv.writer(file)
        writer.writerow(["timetamp","temperature","pressure","voltage","plc1_status","plc2_status"])

    while True:
        temperature=sensors.generate_temperature()
        pressure=sensors.generate_pressure()
        voltage=sensors.generate_voltage()
        plc1_status=plc1.get_status()
        plc2_status=plc2.get_status()
        with open(file_path,"a",newline="") as file:
            writer=csv.writer(file)
            writer.writerow([datetime.now().isoformat(),temperature,pressure,voltage,plc1_status,plc2_status])
        print("\n======RIGSHIELD AI=========")
        print(f"Temperature:{temperature} C")
        print(f"Pressure   :{pressure} PSI")
        print(f"PLC_01     :{plc1_status}")
        print(f"PLC_02     :{plc2_status}")
        print("===============================")
if __name__=="__main__":
    monitor_power_plant()
