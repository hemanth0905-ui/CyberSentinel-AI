# CyberSentinel AI — Live ModSecurity Audit Integration

This update connects the existing `cybersentinel-waf` Docker container to the FastAPI backend and React WAF Monitor.

## What is included

- `backend/waf_audit.py`: polls `docker logs` for the fixed `cybersentinel-waf` container, parses JSON ModSecurity audit records, extracts CRS rule IDs/evidence, classifies SQLi, XSS, path traversal/LFI, command injection/RCE and other CRS detections, and deduplicates transaction IDs.
- `backend/main.py`: starts/stops the collector with FastAPI lifespan, adds `GET /api/waf/events`, updates WAF status, passes evidence to the existing Groq investigation function, and includes safe incident metadata when an analyst confirms and saves an incident to Hindsight.
- `frontend/src/App.jsx`: polls `/api/waf/events` every 3 seconds while WAF Monitor is open, displays live alerts and CRS evidence, and sends selected alert context to investigation and analyst feedback.
- `backend/test_waf_audit.py`: tests SQLi, XSS, path traversal and ignoring normal audit events.

No new Python packages are required. The collector uses the Docker CLI already installed on the host. The backend process must be able to run `docker logs cybersentinel-waf`.

## Apply the files

From the project root, copy the files from this package to these exact locations, replacing `backend/main.py` and `frontend/src/App.jsx` and adding the two new backend files:

- `backend/main.py`
- `backend/waf_audit.py` (new)
- `backend/test_waf_audit.py` (new)
- `frontend/src/App.jsx`

Do not replace `.env`, `ai_agent.py`, `memory.py`, `detection/`, `App.css`, or other project files.

## Start / restart

Keep Docker Desktop running and keep the `cybersentinel-waf` container running. From the project root:

```bash
docker ps
```

In the backend terminal, stop the old Uvicorn process with Control+C, then run using the project's active virtual environment:

```bash
cd backend
python -m py_compile main.py waf_audit.py test_waf_audit.py
python -m unittest test_waf_audit.py -v
python -m uvicorn main:app --reload --host 0.0.0.0 --port 8000
```

In another terminal, start the frontend:

```bash
cd frontend
npm run dev
```

Open the app and select **WAF Monitor**. The page refreshes live events every 3 seconds while it is open.

## Test a detection

With the WAF container in DetectionOnly mode:

```bash
curl -i 'http://localhost:8080/?id=1%20UNION%20SELECT%20NULL'
```

Wait up to a few seconds, then open:

```text
http://127.0.0.1:8000/api/waf/events
```

The response should contain a SQL Injection alert with CRS rule IDs such as `942100`, `942190`, and `942360`. The test request is intentionally detected but not blocked in DetectionOnly mode.

## Investigation and Hindsight

Click **Investigate with AI** on a WAF alert. The API passes its threat type, source IP, destination IP, severity, request metadata, ModSecurity evidence and log source to the existing `investigate_with_memory` function.

To retain the incident, complete the root-cause and resolution fields and explicitly confirm analyst verification. The backend stores concise incident metadata plus the analyst-confirmed root cause and verified resolution through the existing `retain_incident` function. It does not store the raw request body or treat AI hypotheses as verified memory.

## Important limitations

- This implementation reads audit JSON from Docker's log stream. It requires the Docker CLI to be available to the backend user and the container name to remain `cybersentinel-waf`.
- Alerts are held in memory and are lost when the backend restarts. This is suitable for the current local demo; persistent event storage can be added later.
- Dashboard polling is every 3 seconds, not a websocket stream.
- ModSecurity is still in DetectionOnly mode. It logs detections but does not block requests. Do not describe this setup as blocking protection.
