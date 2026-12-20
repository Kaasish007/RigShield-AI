
import time

from detection.run_detection import run_detection
from detection.telemetry_detector import detect_anomalies
from detection.alert_manager import process_predictions


POLL_INTERVAL = 5

def run_pipeline():

    print("\nRIGSHIELD AI - AUTOMATIC DETECTION PIPELINE")
    print("=" * 55)

    try:
        while True:

            print("\nStarting detection cycle...")

            # 1. Random Forest security detection
            run_detection()

            # 2. Autoencoder telemetry detection
            detect_anomalies()

            # 3. Generate unified alerts
            process_predictions()

            print("\nDetection cycle completed.")
            print(f"Next cycle in {POLL_INTERVAL} seconds.")

            time.sleep(POLL_INTERVAL)

    except KeyboardInterrupt:
        print("\nDetection pipeline stopped.")


if __name__ == "__main__":
    run_pipeline()
