
import os
from dotenv import load_dotenv
from groq import Groq

from memory import (
    recall_incidents,
    reflect_incidents,
    deduplicate_memories,
    group_memories_by_incident
)

load_dotenv()

api_key = os.getenv("GROQ_API_KEY")
model = os.getenv("GROQ_MODEL", "openai/gpt-oss-120b")

if not api_key:
    raise RuntimeError("GROQ_API_KEY is missing from .env")

groq_client = Groq(api_key=api_key)


def investigate_with_memory(alert):

    # 1. Extract current alert evidence
    threat_type = alert.get("threat_type", "Unknown")
    source_ip = alert.get("source_ip", "Unknown")
    failed_attempts = alert.get("failed_attempts", "Unknown")
    severity = alert.get("severity", "Unknown")
    description = alert.get("description", "Not provided")

    current_evidence = {
        "threat_type": threat_type,
        "source_ip": source_ip,
        "failed_attempts": failed_attempts,
        "severity": severity,
        "description": description
    }

    # Include time-window information when supplied
    if alert.get("time_window_minutes") is not None:
        current_evidence["time_window_minutes"] = (
            alert["time_window_minutes"]
        )

    if alert.get("first_seen"):
        current_evidence["first_seen"] = alert["first_seen"]

    if alert.get("last_seen"):
        current_evidence["last_seen"] = alert["last_seen"]

    # 2. Recall historical incidents from Hindsight
    query = (
        f"{threat_type}. "
        f"Source IP: {source_ip}. "
        f"Failed attempts: {failed_attempts}"
    )

    recalled = recall_incidents(query)

    # 3. Remove exact duplicate memory records
    unique_results = deduplicate_memories(
        recalled.results or []
    )

    memories = [
        item.text for item in unique_results
    ]

    # 4. Group historical memories by incident ID
    grouped_memories = group_memories_by_incident(
        unique_results
    )

    # 5. Reflect on historical investigation experience
    reflection = reflect_incidents(
        f"Summarize previously successful investigation "
        f"and remediation steps for {threat_type}. "
        f"Keep historical incidents separate. "
        f"Do not assume historical incidents are the current incident."
    )

    historical_guidance = (
        reflection.text if reflection else "No historical guidance available."
    )

    # 6. Build strict evidence-based investigation prompt
    prompt = f"""
You are CyberSentinel AI, an evidence-based SOC investigation assistant.

Analyze the current alert using only the supplied current evidence.
Use Hindsight information strictly as historical context.

CURRENT ALERT EVIDENCE:
{current_evidence}

HISTORICAL INCIDENTS GROUPED BY INCIDENT ID:
{grouped_memories}

HISTORICAL INVESTIGATION GUIDANCE:
{historical_guidance}

STRICT INVESTIGATION RULES:

1. CURRENT EVIDENCE:
- Only report facts explicitly supplied in CURRENT ALERT EVIDENCE.
- Never invent usernames, hostnames, timestamps, authentication services,
  successful logins, account lockouts, MFA status, or device ownership.
- Missing information must be labelled:
  "Unknown - requires investigation".
- Do not claim rapid or consecutive attempts unless the evidence supports it.

2. SOURCE IP:
- Preserve the exact current source IP.
- Identify private IP addresses as private.
- Do not call the source an attacker or compromised host without evidence.
- Device ownership remains unknown until verified.

3. HINDSIGHT MEMORY:
- Historical memories are not evidence for the current alert.
- Never copy an old incident's IP, account, evidence, or resolution
  into the current incident.
- Keep every incident separate using its actual incident ID.
- Do not repeat the same incident in the report.
- Use historical remediation only as contextual guidance.
- Do not claim historical remediation was performed on the current alert.

4. ATTACK TECHNIQUES:
- Suggest relevant MITRE ATT&CK techniques only as hypotheses.
- Explain what additional evidence is required to validate them.
- Failed logins alone do not prove successful compromise.

5. RECOMMENDATIONS:
- Recommend investigation before remediation.
- Do not automatically recommend IP blocking.
- Recommend password resets or device isolation only when supported
  by verified investigation findings.
- Never claim an action has already been performed without evidence.

6. ACCURACY:
- Separate observed facts, hypotheses, historical context,
  recommendations, and unknown information.
- Do not invent missing evidence.
- Do not turn general cybersecurity knowledge into incident-specific facts.

GENERATE THE REPORT USING THESE SECTIONS:

1. Alert Summary
2. Current Evidence (Observed Facts Only)
3. Possible Attack Techniques (Hypotheses)
4. Relevant Historical Incidents
5. Recommended Investigation Steps
6. Conditional Remediation Recommendations
7. Confidence and Limitations

End with an overall assessment explaining what is confirmed
and what still requires analyst verification.
"""

    # 7. Generate investigation report using Groq
    response = groq_client.chat.completions.create(
        model=model,
        messages=[
            {
                "role": "system",
                "content": (
                    "You are a careful SOC analyst assistant. "
                    "Evidence accuracy is more important than report length. "
                    "Never fabricate security findings. "
                    "Keep current evidence separate from historical memory."
                )
            },
            {
                "role": "user",
                "content": prompt
            }
        ],
        temperature=0.1
    )

    # 8. Return investigation and memory information
    return {
        "investigation": response.choices[0].message.content,
        "recalled_memories": memories,
        "grouped_memories": grouped_memories,
        "historical_guidance": historical_guidance,
        "memory_used": len(memories) > 0
    }
