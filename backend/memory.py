
import os
import re
from dotenv import load_dotenv
from hindsight_client import Hindsight

load_dotenv()

API_KEY = os.getenv("HINDSIGHT_API_KEY")
BASE_URL = os.getenv(
    "HINDSIGHT_BASE_URL",
    "https://api.hindsight.ai"
)
BANK_ID = os.getenv(
    "HINDSIGHT_BANK_ID",
    "cybersentinel-soc"
)

if not API_KEY:
    raise RuntimeError("HINDSIGHT_API_KEY is missing")

client = Hindsight(
    base_url=BASE_URL,
    api_key=API_KEY
)


def initialize_memory():
    return client.create_bank(
        bank_id=BANK_ID,
        name="CyberSentinel SOC Memory",
        background=(
            "Stores analyst-confirmed cybersecurity incidents, "
            "investigation findings and verified resolutions. "
            "Historical incidents are context, not proof of new incidents."
        )
    )


def retain_incident(content):
    return client.retain(
        bank_id=BANK_ID,
        content=content,
        context="Analyst-confirmed SOC incident"
    )


def recall_incidents(query):
    return client.recall(
        bank_id=BANK_ID,
        query=query
    )


def reflect_incidents(query):
    return client.reflect(
        bank_id=BANK_ID,
        query=query
    )


def deduplicate_memories(results):
    """
    Remove exact duplicate memory text while preserving
    different facts belonging to the same incident.
    """

    unique_memories = []
    seen = set()

    for item in results:
        text = getattr(item, "text", "")

        if not text:
            continue

        normalized = re.sub(
            r"\s+",
            " ",
            text.strip().lower()
        )

        if normalized not in seen:
            seen.add(normalized)
            unique_memories.append(item)

    return unique_memories


def group_memories_by_incident(memories):
    """
    Group distinct memory records using their incident ID.
    Memories without an incident ID remain separate.
    """

    grouped = {}

    for item in memories:
        text = getattr(item, "text", "")

        match = re.search(
            r"\bCS-\d+\b",
            text,
            re.IGNORECASE
        )

        incident_id = (
            match.group(0).upper()
            if match
            else "GENERAL"
        )

        grouped.setdefault(incident_id, [])

        if text not in grouped[incident_id]:
            grouped[incident_id].append(text)

    return grouped
