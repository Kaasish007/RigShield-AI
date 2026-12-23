
import os
import subprocess
import sys
from pathlib import Path
import socket
import time

BASE_DIR = Path(__file__).resolve().parents[2]

PYTHON = sys.executable

SIMULATION_PROCESSES = {
    "plc_server": [
        PYTHON,
        "-m",
        "Simulator.industrial_network.plc_server"
    ],
    "sensor_publisher": [
        PYTHON,
        "-m",
        "Simulator.industrial_network.sensor_publisher"
    ],
    "scada_client": [
        PYTHON,
        "-m",
        "Simulator.industrial_network.scada_client"
    ],
    "attack_simulator": [
        PYTHON,
        "-m",
        "Simulator.attack_simulator"
    ]
}

processes = {}


def start_process(name, command):

    if name in processes and processes[name].poll() is None:
        return {
            "process": name,
            "status": "already_running"
        }

    env = os.environ.copy()
    env["PYTHONPATH"] = str(BASE_DIR)

    process = subprocess.Popen(
        command,
        cwd=BASE_DIR,
        env=env,
        creationflags=(
            subprocess.CREATE_NEW_PROCESS_GROUP
            if sys.platform == "win32"
            else 0
        )
    )

    processes[name] = process

    return {
        "process": name,
        "status": "started",
        "pid": process.pid
    }

def start_simulation():

    results = []

    results.append(
        start_process(
            "plc_server",
            SIMULATION_PROCESSES["plc_server"]
        )
    )

    # Check whether PLC is ready
    if not wait_for_plc():
        stop_simulation()
        return {
            "status": "failed",
            "message": "PLC server is not available."
        }

    # Start remaining components
    for name in [
        "sensor_publisher",
        "scada_client",
        "attack_simulator"
    ]:
        results.append(
            start_process(
                name,
                SIMULATION_PROCESSES[name]
            )
        )

    return {
        "status": "started",
        "processes": results
    }
def stop_simulation():

    results = []

    for name, process in list(processes.items()):

        if process.poll() is None:

            process.terminate()

            try:
                process.wait(timeout=5)
                status = "stopped"

            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
                status = "force_stopped"

            results.append({
                "process": name,
                "status": status
            })

        else:
            results.append({
                "process": name,
                "status": "already_stopped"
            })

    processes.clear()

    return results

def simulation_status():

    status = {}

    for name, process in processes.items():

        status[name] = (
            "running"
            if process.poll() is None
            else "stopped"
        )

    return status

def wait_for_plc(timeout=10):

    start_time = time.time()

    while time.time() - start_time < timeout:

        try:
            with socket.create_connection(
                ("127.0.0.1", 5020),
                timeout=1
            ):
                print("PLC server is ready.")
                return True

        except OSError:
            time.sleep(0.5)

    print("PLC server failed to start.")
    return False
