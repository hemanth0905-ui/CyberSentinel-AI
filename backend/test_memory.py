
from memory import (
    initialize_memory,
    retain_incident,
    recall_incidents,
    reflect_incidents,
    client
)

try:
    initialize_memory()
    print("Hindsight memory connected!")

    print("\n--- RECALL ---")

    result = recall_incidents(
        "Previous brute force incidents and their resolutions"
    )

    print(result)

    print("\n--- REFLECT ---")

    reflection = reflect_incidents(
        "What investigation steps and remediation methods "
        "have worked for previous password guessing incidents?"
    )

    print(reflection)

except Exception as error:
    print("Memory test failed:", error)

finally:
    client.close()
