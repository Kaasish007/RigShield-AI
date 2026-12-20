from backend.services.investigation_services import create_investigation

alert_id = input("Enter an existing alert ID: ").strip()

try:
    result = create_investigation(alert_id)
    print("\nInvestigation completed:")
    print(result)

except Exception as e:
    print("Investigation failed:", e)