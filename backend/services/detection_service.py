
import os
import subprocess
import sys
from pathlib import Path


BASE_DIR = Path(__file__).resolve().parents[2]

detection_process = None


def start_detection():

    global detection_process

    if (
        detection_process is not None
        and detection_process.poll() is None
    ):
        return {
            "status": "already_running"
        }

    env = os.environ.copy()
    env["PYTHONPATH"] = str(BASE_DIR)

    detection_process = subprocess.Popen(
        [
            sys.executable,
            "-m",
            "detection.pipeline_runner"
        ],
        cwd=BASE_DIR,
        env=env,
    )

    return {
        "status": "started",
        "pid": detection_process.pid
    }


def stop_detection():

    global detection_process

    if detection_process is None:
        return {"status": "not_started"}

    if detection_process.poll() is not None:
        detection_process = None
        return {"status": "already_stopped"}

    detection_process.terminate()

    try:
        detection_process.wait(timeout=5)
        status = "stopped"

    except subprocess.TimeoutExpired:
        detection_process.kill()
        detection_process.wait()
        status = "force_stopped"

    detection_process = None

    return {"status": status}


def detection_status():

    if detection_process is None:
        return {"status": "stopped"}

    if detection_process.poll() is None:
        return {
            "status": "running",
            "pid": detection_process.pid
        }

    return {"status": "stopped"}
