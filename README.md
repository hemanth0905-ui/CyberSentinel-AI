# CyberSentinel AI

### Memory-Powered AI SOC Incident Response Assistant

CyberSentinel AI is a cybersecurity project designed to help Security
Operations Center (SOC) analysts analyze security logs, identify
suspicious activity, investigate alerts with AI assistance, and reuse
lessons from previous incidents.

The project is being developed for **Hack With Hyderabad 4.0**. Its core
concept combines log ingestion and normalization, rule-based threat
detection, AI-assisted investigation using Groq, and incident knowledge
retention using Hindsight.

> **Current status:** The log-ingestion and detection pipeline has been
> tested with sample data, including macOS logs and simulated Windows
> failed-login events. Check the latest team branch before describing
> Groq investigation and Hindsight memory as fully operational.

## 1. The problem

SOC analysts process large volumes of logs from different systems.
Investigations can be time-consuming because analysts must understand
events from different sources, identify suspicious patterns, collect
evidence, and document the investigation and resolution. Useful
knowledge from previous incidents can also be difficult to find and
reuse.

## 2. Our solution

CyberSentinel AI provides a unified workflow for uploading and analyzing
security logs. It normalizes supported log formats, applies detection
rules, and provides an AI-assisted investigation workflow.

The planned memory-powered workflow uses **Hindsight** to retain useful,
analyst-confirmed incident knowledge. When a new incident is
investigated, relevant historical incidents can be retrieved to provide
context and suggest investigation steps.

Historical memory is supporting context---not proof that a current alert
is malicious. Analysts must validate recommendations against current
evidence.

## 3. Main capabilities

### Log ingestion and normalization

-   Upload supported log files through the backend API.
-   Parse and normalize events into a common structure.
-   Identify supported sources such as macOS, Windows, Linux, web
    servers, and firewalls.
-   Return upload statistics, parsed logs, and generated alerts.

Current parser extensions: `.csv`, `.json`, `.jsonl`, `.ndjson`, `.xml`,
`.log`, `.txt`.

Windows `.evtx` files are not directly supported by the current parser.
Export Windows Event Viewer logs to XML or JSON before uploading.

### Threat detection

-   Analyze normalized events using detection rules.
-   Identify supported suspicious patterns, such as repeated failed
    logins.
-   Generate alerts with severity, evidence, descriptions, and
    recommendations.
-   Avoid treating ordinary system activity as an attack without
    sufficient indicators.

### AI-assisted investigation

-   Provide an investigation workflow through the backend API.
-   Use Groq as the AI model provider for investigation assistance.
-   Help explain alert context and organize investigation findings.

### Incident memory with Hindsight

The project is designed to use Hindsight as its long-term memory layer.

Intended workflow: 1. An analyst investigates an alert. 2. The analyst
reviews and confirms the findings. 3. Useful investigation steps, root
causes, and resolutions are retained as incident knowledge. 4. During a
future investigation, relevant past incidents can be retrieved. 5. The
analyst compares historical context with current evidence before
deciding what to do.

Only appropriate, verified incident knowledge should be stored. Never
store passwords, API keys, credentials, personal data, or unverified AI
conclusions as confirmed facts.

## 4. Technology stack

  Component                   Technology
  --------------------------- ------------------------------
  Frontend                    React.js, Vite
  Backend API                 Python, FastAPI
  Threat detection            Python-based detection rules
  AI investigation            Groq
  Long-term incident memory   Hindsight
  API testing                 FastAPI Swagger UI

## 5. High-level architecture

``` text
                 Security log files
                         |
                         v
                  React frontend
                         |
                         v
                   FastAPI backend
                         |
                         v
                Log parser / normalizer
                         |
                         v
                  Threat detector
                         |
               +---------+---------+
               |                   |
               v                   v
          Security alerts    Investigation API
                                   |
                                Groq AI
                                   |
                                   v
                            Hindsight memory
                                   |
                                   v
                         Relevant past incidents
                                   |
                                   v
                         Analyst reviews findings
```

The exact investigation and memory flow depends on the integration
implemented in the current codebase.

## 6. Project structure

The project is organized into separate frontend and backend
applications. The backend includes:

``` text
CyberSentinel-AI/
├── backend/
│   ├── detection/
│   │   ├── detector.py
│   │   └── log_parser.py
│   ├── main.py
│   ├── venv/
│   └── .env
│
└── frontend/
    ├── src/
    ├── package.json
    └── ...
```

Other files and folders may exist in the repository. Do not commit
virtual environments, local secrets, or sensitive generated log files.

## 7. Run locally

### Requirements

-   Python
-   Node.js and npm
-   Git
-   API credentials for external services used by the current
    implementation

### Step 1 --- Clone the repository

``` bash
git clone <YOUR_GITHUB_REPOSITORY_URL>
cd CyberSentinel-AI
```

Replace the placeholder with the team's actual repository URL.

### Step 2 --- Set up the backend

``` bash
cd backend
python3 -m venv venv
source venv/bin/activate
```

On Windows PowerShell:

``` powershell
.\venv\Scripts\Activate.ps1
```

Install dependencies using the dependency file in the repository. If it
contains `requirements.txt`:

``` bash
pip install -r requirements.txt
```

Create the backend `.env` file using the variable names expected by the
current code. Add Groq and Hindsight credentials if those integrations
are enabled.

**Never share or commit `.env` files or API keys.**

### Step 3 --- Start the backend

From the `backend` directory:

``` bash
python -m uvicorn main:app --reload
```

-   API base URL: `http://127.0.0.1:8000`
-   Swagger documentation: `http://127.0.0.1:8000/docs`
-   Health endpoint: `http://127.0.0.1:8000/health`

Keep this terminal running.

### Step 4 --- Set up the frontend

Open a second terminal:

``` bash
cd frontend
npm install
npm run dev
```

Open the local URL printed by Vite. The usual development URL is
`http://localhost:5173`.

Keep the frontend and backend running in separate terminals.

## 8. API endpoints

The current backend exposes these main endpoints:

  Method   Endpoint                    Purpose
  -------- --------------------------- ------------------------------------
  `GET`    `/`                         Root/API information
  `GET`    `/health`                   Check backend health
  `POST`   `/api/logs/upload`          Upload and analyze log files
  `POST`   `/api/ai/investigate`       Start an AI-assisted investigation
  `POST`   `/api/incidents/feedback`   Submit incident feedback

Use `http://127.0.0.1:8000/docs` to inspect the exact request fields and
response schemas in the current version.

### Example: upload logs

1.  Start the backend.
2.  Open Swagger documentation.
3.  Expand `POST /api/logs/upload`.
4.  Select **Try it out**.
5.  Choose a supported log file.
6.  Select **Execute**.
7.  Review parsed log counts, source breakdown, and generated alerts.

A successful test using `mac_logs.json` returned 2,067 parsed macOS
events and zero alerts. This was expected for that test dataset; it does
not mean every real-world threat will be detected.

A separate synthetic test with six failed Windows login events from one
IP address generated a high-severity brute-force alert. This validates
that the tested detection rule can identify that pattern.

## 9. How teammates can contribute

1.  Pull the latest changes from the shared repository.
2.  Create a separate branch for your task.
3.  Test your changes locally.
4.  Do not commit `.env`, API keys, virtual environments, or private log
    data.
5.  Share your branch or open a pull request for review.

Suggested work areas:

  -----------------------------------------------------------------------
  Work area                           Responsibilities
  ----------------------------------- -----------------------------------
  Frontend                            Dashboard, log upload, alerts,
                                      investigation and memory views

  Backend                             FastAPI endpoints and API
                                      integration

  Log analysis                        Parser support, normalization and
                                      test datasets

  Detection                           Detection rules, alert quality and
                                      false-positive testing

  AI and memory                       Groq investigation flow and
                                      Hindsight memory
                                      retrieval/retention

  Testing and demo                    End-to-end tests, sample logs and
                                      presentation preparation
  -----------------------------------------------------------------------

Coordinate changes to shared files such as `main.py`, `log_parser.py`,
and `detector.py` to avoid merge conflicts.

## 10. Suggested demo flow

1.  Open the CyberSentinel AI dashboard.
2.  Upload a sample security log file.
3.  Show the number of parsed events and detected alerts.
4.  Open an alert and review its evidence and severity.
5.  Run the AI investigation workflow.
6.  Show how relevant historical incident knowledge can support the
    investigation, where Hindsight integration is enabled.
7.  Explain how an analyst validates findings and records a confirmed
    resolution.

Use safe, synthetic, or sanitized logs for the demo. Do not expose real
credentials, personal information, or sensitive system details.

## 11. Security and responsible use

-   Analyze only systems and logs you are authorized to access.
-   Keep API credentials in environment variables or a local `.env`
    file.
-   Never commit secrets to GitHub.
-   Sanitize logs before sharing them.
-   Treat AI output as assistance, not as a final security verdict.
-   Verify evidence before classifying an incident or taking action.
-   Do not store credentials, secrets, or unnecessary personal data in
    incident memory.

## 12. Useful links

-   [Hindsight documentation](https://hindsight.vectorize.io/)
-   [Hindsight GitHub
    repository](https://github.com/vectorize-io/hindsight)
-   [Hindsight Cloud](https://ui.hindsight.vectorize.io/)
-   [Groq](https://groq.com/)

## 13. Team details

-   **Project:** CyberSentinel AI
-   **Event:** Hack With Hyderabad 4.0
-   **Team name:** Add your team name
-   **Team members:** Add member names
-   **GitHub repository:** Add the repository URL
-   **Demo video:** Add the video link, if available

------------------------------------------------------------------------

**CyberSentinel AI --- Turning security logs into actionable
investigations, while learning from verified incident history.**
