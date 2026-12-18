
import { useEffect, useState } from "react";
import ReactMarkdown from "react-markdown";
import remarkGfm from "remark-gfm";

import {
  Shield,
  LayoutDashboard,
  Activity,
  AlertTriangle,
  Brain,
  FileText,
  Settings,
  Search,
  Bell,
  Server,
  ShieldCheck,
  Clock,
  Upload,
  Sparkles,
  RefreshCw,
  Save,
  Database,
  History,
  ChevronRight,
} from "lucide-react";

import "./App.css";

const API_URL = "http://127.0.0.1:8000";

function App() {
  const [active, setActive] = useState("Dashboard");

  // CSV upload states
  const [file, setFile] = useState(null);
  const [uploading, setUploading] = useState(false);
  const [results, setResults] = useState(null);
  const [error, setError] = useState("");

  // AI investigation states
  const [investigation, setInvestigation] = useState(null);
  const [investigating, setInvestigating] = useState(false);
  const [selectedAlert, setSelectedAlert] = useState(null);

  // Analyst verification states
  const [rootCause, setRootCause] = useState("");
  const [resolution, setResolution] = useState("");
  const [analystConfirmed, setAnalystConfirmed] = useState(false);
  const [feedbackSaving, setFeedbackSaving] = useState(false);
  const [feedbackStatus, setFeedbackStatus] = useState("");
  const [savedIncident, setSavedIncident] = useState(false);

  // Incident Memory search
  const [memorySearch, setMemorySearch] = useState("");

  // Live ModSecurity / OWASP CRS events
  const [liveWafAlerts, setLiveWafAlerts] = useState([]);
  const [wafCollectorStatus, setWafCollectorStatus] = useState("checking");
  const [wafLastPoll, setWafLastPoll] = useState(null);
  const [wafRefreshError, setWafRefreshError] = useState("");

  // Sidebar menu
  const menu = [
    { name: "Dashboard", icon: LayoutDashboard },
    { name: "Threat Alerts", icon: AlertTriangle },
    { name: "AI Investigation", icon: Brain },
    { name: "Incident Memory", icon: Activity },
    { name: "Log Analysis", icon: FileText },
    { name: "WAF Monitor", icon: ShieldCheck },
    { name: "Settings", icon: Settings },
  ];

  // Poll the backend collector while the WAF Monitor is open.
  useEffect(() => {
    if (active !== "WAF Monitor") return undefined;

    let cancelled = false;
    const loadWafEvents = async () => {
      try {
        const response = await fetch(`${API_URL}/api/waf/events`);
        const data = await response.json();
        if (!response.ok) throw new Error(data.detail || "Unable to load WAF events");
        if (!cancelled) {
          setLiveWafAlerts(Array.isArray(data.alerts) ? data.alerts : []);
          setWafCollectorStatus(data.collector || "unknown");
          setWafLastPoll(data.last_poll || null);
          setWafRefreshError(data.collector_error || "");
        }
      } catch (err) {
        if (!cancelled) setWafRefreshError(err.message);
      }
    };

    loadWafEvents();
    const timer = window.setInterval(loadWafEvents, 3000);
    return () => { cancelled = true; window.clearInterval(timer); };
  }, [active]);

  // =====================================
  // CSV LOG UPLOAD
  // =====================================

  const handleUpload = async () => {
    if (!file) {
      setError("Please select a supported security log file first.");
      return;
    }

    setUploading(true);
    setError("");
    setResults(null);
    setInvestigation(null);
    setSelectedAlert(null);
    setFeedbackStatus("");

    const formData = new FormData();
    formData.append("file", file);

    try {
      const response = await fetch(
        `${API_URL}/api/logs/upload`,
        {
          method: "POST",
          body: formData,
        }
      );

      const data = await response.json();

      if (!response.ok) {
        throw new Error(data.detail || "Log upload failed");
      }

      setResults(data);
    } catch (err) {
      setError(err.message);
    } finally {
      setUploading(false);
    }
  };

  // =====================================
  // GROQ + HINDSIGHT INVESTIGATION
  // =====================================

  const handleInvestigate = async (alert) => {
    setInvestigating(true);
    setInvestigation(null);
    setError("");
    setFeedbackStatus("");
    setSelectedAlert(alert);

    setRootCause("");
    setResolution("");
    setAnalystConfirmed(false);
    setSavedIncident(false);

    setActive("AI Investigation");

    try {
      const response = await fetch(
        `${API_URL}/api/ai/investigate`,
        {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
          },
          body: JSON.stringify({
            threat_type: alert.threat_type,
            source_ip: alert.source_ip,
            failed_attempts: alert.failed_attempts,
            severity: alert.severity,
            description: alert.description,
            time_window_minutes: alert.time_window_minutes,
            first_seen: alert.first_seen,
            last_seen: alert.last_seen,
            destination_ip: alert.destination_ip,
            log_source: alert.log_source,
            evidence: alert.evidence,
          }),
        }
      );

      const data = await response.json();

      if (!response.ok) {
        throw new Error(data.detail || "AI investigation failed");
      }

      setInvestigation(data);
    } catch (err) {
      setError(err.message);
    } finally {
      setInvestigating(false);
    }
  };

  // =====================================
  // ANALYST FEEDBACK - HINDSIGHT RETAIN
  // =====================================

  const handleSaveFeedback = async () => {
    if (!selectedAlert) {
      setFeedbackStatus("No incident selected.");
      return;
    }

    if (!rootCause.trim() || !resolution.trim()) {
      setFeedbackStatus(
        "Please enter both the confirmed root cause and verified resolution."
      );
      return;
    }

    if (!analystConfirmed) {
      setFeedbackStatus(
        "Please confirm that an analyst has verified this incident."
      );
      return;
    }

    setFeedbackSaving(true);
    setFeedbackStatus("");

    try {
      const response = await fetch(
        `${API_URL}/api/incidents/feedback`,
        {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
          },
          body: JSON.stringify({
            incident_id: selectedAlert.incident_id || `CS-${Date.now()}`,
            root_cause: rootCause.trim(),
            resolution: resolution.trim(),
            analyst_confirmed: true,
            incident_context: selectedAlert,
          }),
        }
      );

      const data = await response.json();

      if (!response.ok) {
        throw new Error(data.detail || "Unable to save incident");
      }

      setFeedbackStatus(
        "Incident successfully saved to Hindsight!"
      );

      setSavedIncident(true);
      setRootCause("");
      setResolution("");
      setAnalystConfirmed(false);

    } catch (err) {
      setFeedbackStatus(`Error: ${err.message}`);
    } finally {
      setFeedbackSaving(false);
    }
  };

  // =====================================
  // SIDEBAR NAVIGATION
  // =====================================

  const handleNavigation = (page) => {
    setActive(page);
    setError("");
  };

  // =====================================
  // MEMORY DATA
  // =====================================

  const groupedMemories =
    investigation?.grouped_memories || {};

  const memoryEntries = Object.entries(groupedMemories);

  const filteredMemories = memoryEntries.filter(
    ([incidentId, records]) => {
      const searchableText = [
        incidentId,
        ...records,
      ].join(" ").toLowerCase();

      return searchableText.includes(
        memorySearch.toLowerCase()
      );
    }
  );

  const historicalIncidentCount = memoryEntries.filter(
    ([incidentId]) => incidentId !== "GENERAL"
  ).length;

  // =====================================
  // REUSABLE ALERT LIST
  // =====================================

  const renderAlerts = () => {
    if (!results?.alerts?.length) {
      return (
        <div className="empty-note">
          <Clock size={16} />
          Upload security logs to view detected alerts.
        </div>
      );
    }

    return results.alerts.map((alert, index) => (
      <div className="alert-row" key={index}>

        <div className="alert-icon">
          <AlertTriangle />
        </div>

        <div className="alert-info">
          <h4>{alert.threat_type}</h4>

          <p>Source IP: {alert.source_ip}</p>

          <p>
            Failed attempts: {alert.failed_attempts}
          </p>

          <p>{alert.description}</p>

          <p>
            Recommendation: {alert.recommendation}
          </p>
        </div>

        <span
          className={`severity ${
            alert.severity === "HIGH" ? "high" : "medium"
          }`}
        >
          {alert.severity}
        </span>

        <button
          className="primary-button investigate-button"
          disabled={investigating}
          onClick={() => handleInvestigate(alert)}
        >
          <Brain size={15} />

          {investigating && selectedAlert === alert
            ? "Investigating..."
            : "Investigate"}
        </button>

      </div>
    ));
  };

  // =====================================
  // REUSABLE GROUPED MEMORY DISPLAY
  // =====================================

  const renderMemoryCards = (entries) => {
    if (!entries.length) {
      return (
        <div className="empty-note">
          <Database size={17} />
          No matching historical memories found.
        </div>
      );
    }

    return entries.map(([incidentId, records]) => (
      <div
        className="memory-incident-card"
        key={incidentId}
      >

        <div className="memory-incident-header">

          <div>
            <span className="memory-label">
              {incidentId === "GENERAL"
                ? "GENERAL GUIDANCE"
                : "HISTORICAL INCIDENT"}
            </span>

            <h4>
              {incidentId === "GENERAL"
                ? "Investigation Knowledge"
                : incidentId}
            </h4>
          </div>

          <Brain size={20} />

        </div>

        {records.map((record, index) => (
          <div
            className="memory-record"
            key={`${incidentId}-${index}`}
          >
            {record}
          </div>
        ))}

      </div>
    ));
  };

  // =====================================
  // MAIN UI
  // =====================================

  return (
    <div className="app">

      {/* SIDEBAR */}

      <aside className="sidebar">

        <div className="brand">

          <div className="brand-icon">
            <Shield size={25} />
          </div>

          <div>
            <h2>CyberSentinel</h2>
            <span>AI SECURITY PLATFORM</span>
          </div>

        </div>

        <p className="menu-title">MAIN MENU</p>

        {menu.map((item) => {
          const Icon = item.icon;

          return (
            <button
              key={item.name}
              className={`nav-item ${
                active === item.name ? "selected" : ""
              }`}
              onClick={() => handleNavigation(item.name)}
            >
              <Icon size={19} />
              {item.name}
            </button>
          );
        })}

        <div className="sidebar-bottom">
          <div className="online-dot"></div>
          <span>AI Engine Online</span>
        </div>

      </aside>

      {/* MAIN CONTENT */}

      <main className="main">

        {/* HEADER */}

        <header className="topbar">

          <div>
            <h2>{active}</h2>

            <p>
              Security Operations Center / {active}
            </p>
          </div>

          <div className="top-actions">

            <button className="icon-button">
              <Search />
            </button>

            <button className="icon-button">
              <Bell />
            </button>

            <div className="profile">CS</div>

          </div>

        </header>

        {/* DASHBOARD INTRO */}

        {active === "Dashboard" && (
          <>

            <section className="welcome">

              <div>
                <p className="eyebrow">
                  AI-POWERED SECURITY OPERATIONS
                </p>

                <h1>Security Overview</h1>

                <p>
                  Monitor threats, investigate incidents and
                  learn from historical security intelligence.
                </p>
              </div>

              <div className="status-pill">
                <span></span>
                SYSTEM OPERATIONAL
              </div>

            </section>

            {/* CSV LOG UPLOAD */}

            <section className="panel upload-panel">

              <div className="panel-heading">

                <div>
                  <h3>Security Log Analysis</h3>
                  <p>
                    Upload CSV, JSON, XML or text security logs for SOC and WAF threat detection.
                  </p>
                </div>

                <Upload size={25} />

              </div>

              <input
                type="file"
                accept=".csv,.json,.jsonl,.ndjson,.xml,.log,.txt"
                onChange={(e) => {
                  setFile(e.target.files?.[0] || null);
                  setError("");
                  setResults(null);
                  setInvestigation(null);
                  setSelectedAlert(null);
                  setFeedbackStatus("");
                }}
              />

              {file && (
                <p className="selected-file">
                  Selected file: {file.name}
                </p>
              )}

              <button
                className="primary-button upload-button"
                onClick={handleUpload}
                disabled={uploading}
              >
                {uploading ? (
                  <>
                    <RefreshCw size={16} />
                    Analyzing Logs...
                  </>
                ) : (
                  <>
                    <Upload size={16} />
                    Upload & Analyze Logs
                  </>
                )}
              </button>

              {error && (
                <p className="error-message">{error}</p>
              )}

              {/* CSV RESULTS */}

              {results && (
                <div className="upload-results">

                  <h3>Analysis Results</h3>

                  <div className="result-summary">

                    <div>
                      <span>Total Logs</span>
                      <strong>{results.total_logs}</strong>
                    </div>

                    <div>
                      <span>Total Alerts</span>
                      <strong>{results.total_alerts}</strong>
                    </div>

                  </div>

                  {results.alerts.length === 0 ? (
                    <p>No threats detected in uploaded logs.</p>
                  ) : (
                    renderAlerts()
                  )}

                </div>
              )}

            </section>

            {/* DASHBOARD STATISTICS */}

            <section className="stats">

              <Stat
                icon={AlertTriangle}
                label="Total Alerts"
                value={
                  results ? results.total_alerts : "—"
                }
                color="orange"
              />

              <Stat
                icon={ShieldCheck}
                label="Critical Threats"
                value={
                  results
                    ? results.alerts.filter(
                        (a) => a.severity === "HIGH"
                      ).length
                    : "—"
                }
                color="red"
              />

              <Stat
                icon={Brain}
                label="Memory Incidents"
                value={
                  investigation
                    ? historicalIncidentCount
                    : "—"
                }
                color="purple"
              />

              <Stat
                icon={Server}
                label="System Status"
                value="Online"
                color="green"
              />

            </section>

            {/* RECENT ALERTS AND MEMORY STATUS */}

            <section className="content-grid">

              <div className="panel">

                <div className="panel-heading">

                  <div>
                    <h3>Recent Security Alerts</h3>
                    <p>Detected security events</p>
                  </div>

                  <span className="live-label">LIVE</span>

                </div>

                {results?.alerts?.length > 0 ? (
                  results.alerts.map((alert, index) => (
                    <div className="alert-row" key={index}>

                      <div className="alert-icon">
                        <AlertTriangle />
                      </div>

                      <div className="alert-info">
                        <h4>{alert.threat_type}</h4>

                        <p>
                          {alert.source_ip} ·{" "}
                          {alert.failed_attempts} failed attempts
                        </p>
                      </div>

                      <span
                        className={`severity ${
                          alert.severity === "HIGH"
                            ? "high"
                            : "medium"
                        }`}
                      >
                        {alert.severity}
                      </span>

                    </div>
                  ))
                ) : (
                  <div className="empty-note">
                    <Clock size={16} />
                    No alerts available yet.
                  </div>
                )}

              </div>

              <div className="panel memory-panel">

                <div className="memory-symbol">
                  <Brain size={28} />
                </div>

                <h3>Hindsight AI Memory</h3>

                <p>
                  CyberSentinel remembers analyst-confirmed
                  incidents and recalls previous investigation
                  knowledge.
                </p>

                <div className="memory-metric">

                  <span>Retrieved incidents</span>

                  <strong>
                    {investigation
                      ? historicalIncidentCount
                      : "—"}
                  </strong>

                </div>

                <div className="memory-status">
                  <span></span>
                  Memory engine connected
                </div>

                <button
                  className="primary-button"
                  onClick={() => setActive("Incident Memory")}
                >
                  View Incident Memory
                  <ChevronRight size={16} />
                </button>

              </div>

            </section>

          </>
        )}

        {/* THREAT ALERTS PAGE */}

        {active === "Threat Alerts" && (
          <section className="panel">

            <div className="panel-heading">
              <div>
                <h3>Threat Alerts</h3>
                <p>Review and investigate detected security events.</p>
              </div>

              <AlertTriangle size={25} />
            </div>

            {renderAlerts()}

          </section>
        )}

        {/* AI INVESTIGATION PAGE */}

        {active === "AI Investigation" && (

          <section className="panel investigation-panel">

            <div className="panel-heading">

              <div>
                <h3>AI Investigation Assistant</h3>
                <p>
                  Groq AI + Hindsight historical memory
                </p>
              </div>

              <Brain size={27} />

            </div>

            {error && (
              <p className="error-message">{error}</p>
            )}

            {investigating && (
              <div className="loading-message">

                <RefreshCw size={20} />

                <p>
                  Investigating alert and retrieving historical memories...
                </p>

              </div>
            )}

            {!investigating && !investigation && (
              <p>
                Select an alert from Threat Alerts or Dashboard
                and click Investigate to generate a report.
              </p>
            )}

            {investigation && (
              <>

                {/* MEMORY STATUS */}

                <div className="memory-status">

                  <span></span>

                  {investigation.memory_used
                    ? "Historical memory successfully recalled"
                    : "No historical memory recalled"}

                </div>

                {/* AI REPORT */}

                <div className="investigation-report">

                  <h4 className="report-title">
                    <Sparkles size={17} />
                    AI Investigation Findings
                  </h4>

                  <div className="markdown-report">
                    <ReactMarkdown remarkPlugins={[remarkGfm]}>
                      {(investigation.investigation || "")
                        .replace(/\\\|/g, "|")
                        .replace(/\\<br\s*\/?>/gi, "\n")}
                    </ReactMarkdown>
                  </div>

                </div>

                {/* GROUPED HINDSIGHT MEMORIES */}

                <div className="historical-memory">

                  <h4 className="section-heading">
                    <Brain size={17} />
                    Recalled Historical Incidents
                  </h4>

                  {renderMemoryCards(memoryEntries)}

                </div>

                <div className="memory-status">
                  <ShieldCheck size={17} />
                  Historical information is guidance, not proof
                  of the current incident.
                </div>

                {/* ANALYST VERIFICATION */}

                <div className="analyst-panel">

                  <div className="panel-heading">

                    <div>
                      <h3>Analyst Verification</h3>
                      <p>
                        Verify the findings before saving them to Hindsight.
                      </p>
                    </div>

                    <ShieldCheck size={25} />

                  </div>

                  {savedIncident ? (

                    <div className="feedback-success">
                      <ShieldCheck size={22} />

                      <div>
                        <strong>Incident saved successfully!</strong>
                        <p>
                          Analyst-confirmed knowledge was submitted to Hindsight.
                        </p>
                      </div>
                    </div>

                  ) : (

                    <>

                      <label htmlFor="rootCause">
                        Confirmed Root Cause
                      </label>

                      <textarea
                        id="rootCause"
                        value={rootCause}
                        onChange={(e) =>
                          setRootCause(e.target.value)
                        }
                        placeholder="Enter the root cause verified by the analyst..."
                        rows={4}
                      />

                      <label htmlFor="resolution">
                        Verified Resolution
                      </label>

                      <textarea
                        id="resolution"
                        value={resolution}
                        onChange={(e) =>
                          setResolution(e.target.value)
                        }
                        placeholder="Describe the resolution actually performed and verified..."
                        rows={4}
                      />

                      <label className="confirmation-label">

                        <input
                          type="checkbox"
                          checked={analystConfirmed}
                          onChange={(e) =>
                            setAnalystConfirmed(e.target.checked)
                          }
                        />

                        <span>
                          I confirm that these findings and resolution
                          have been verified by a human analyst.
                        </span>

                      </label>

                      <button
                        className="primary-button save-feedback-button"
                        onClick={handleSaveFeedback}
                        disabled={
                          feedbackSaving ||
                          !analystConfirmed ||
                          !rootCause.trim() ||
                          !resolution.trim()
                        }
                      >

                        {feedbackSaving ? (
                          <>
                            <RefreshCw size={16} />
                            Saving to Hindsight...
                          </>
                        ) : (
                          <>
                            <Save size={16} />
                            Confirm & Save to Hindsight
                          </>
                        )}

                      </button>

                    </>

                  )}

                  {feedbackStatus && !savedIncident && (
                    <p className="feedback-status">
                      {feedbackStatus}
                    </p>
                  )}

                </div>

              </>
            )}

          </section>
        )}

        {/* INCIDENT MEMORY PAGE */}

        {active === "Incident Memory" && (

          <section className="panel historical-memory-page">

            <div className="panel-heading">

              <div>
                <h3>Incident Memory</h3>
                <p>
                  Historical incident knowledge retrieved from Hindsight.
                </p>
              </div>

              <Database size={26} />

            </div>

            <div className="memory-overview">

              <div className="memory-overview-card">
                <Brain size={23} />
                <div>
                  <span>Retrieved incidents</span>
                  <strong>{historicalIncidentCount}</strong>
                </div>
              </div>

              <div className="memory-overview-card">
                <History size={23} />
                <div>
                  <span>Memory records</span>
                  <strong>
                    {investigation?.recalled_memories?.length ?? 0}
                  </strong>
                </div>
              </div>

            </div>

            <div className="memory-search">

              <Search size={18} />

              <input
                type="text"
                value={memorySearch}
                onChange={(e) => setMemorySearch(e.target.value)}
                placeholder="Search incident ID, IP address or memory..."
              />

            </div>

            {!investigation ? (

              <div className="empty-note">
                <Brain size={18} />
                No memory results available yet. Investigate an alert
                to retrieve historical Hindsight memories.
              </div>

            ) : (

              <>
                <div className="section-heading">
                  <Brain size={17} />
                  Historical Knowledge
                </div>

                {renderMemoryCards(filteredMemories)}

                <p className="memory-disclaimer">
                  These are retrieved historical memories from Hindsight.
                  They provide context for analysts and are not proof
                  of a current security incident.
                </p>
              </>

            )}

          </section>
        )}

        {/* WAF MONITOR PAGE */}
        {active === "WAF Monitor" && (
          <section className="panel">
            <div className="panel-heading">
              <div>
                <h3>Web Application Firewall Monitor</h3>
                <p>Live ModSecurity + OWASP CRS detections collected from Docker audit logs.</p>
              </div>
              <ShieldCheck size={25} />
            </div>

            <div className="settings-item">
              <span>Detection engine</span>
              <strong>ModSecurity + OWASP CRS</strong>
            </div>
            <div className="settings-item">
              <span>Audit collector</span>
              <strong>{wafCollectorStatus}</strong>
            </div>
            <div className="settings-item">
              <span>Detection mode</span>
              <strong>DetectionOnly — requests are monitored, not blocked</strong>
            </div>
            <div className="settings-item">
              <span>Last refresh</span>
              <strong>{wafLastPoll ? new Date(wafLastPoll).toLocaleTimeString() : "Waiting for collector"}</strong>
            </div>

            {wafRefreshError && (
              <div className="empty-note">
                WAF collector notice: {wafRefreshError}. Check that Docker is running and the container is named cybersentinel-waf.
              </div>
            )}

            <div className="panel-heading">
              <div>
                <h3>Live WAF alerts ({liveWafAlerts.length})</h3>
                <p>Automatically refreshes every 3 seconds while this page is open.</p>
              </div>
              <button className="primary-button" onClick={async () => {
                try {
                  const response = await fetch(`${API_URL}/api/waf/events`);
                  const data = await response.json();
                  if (!response.ok) throw new Error(data.detail || "Refresh failed");
                  setLiveWafAlerts(data.alerts || []);
                  setWafCollectorStatus(data.collector || "unknown");
                  setWafLastPoll(data.last_poll || null);
                  setWafRefreshError(data.collector_error || "");
                } catch (err) { setWafRefreshError(err.message); }
              }}>
                <RefreshCw size={15} /> Refresh
              </button>
            </div>

            {/* INCIDENT RESPONSE TIMELINE */}
            <div style={{
              display: "grid",
              gridTemplateColumns: "repeat(auto-fit, minmax(145px, 1fr))",
              gap: 10,
              margin: "14px 0 20px",
              padding: 14,
              border: "1px solid rgba(148, 163, 184, 0.18)",
              borderRadius: 12,
              background: "rgba(15, 23, 42, 0.35)"
            }}>
              {[
                { label: "Detection", done: liveWafAlerts.length > 0, detail: "WAF event collected" },
                { label: "AI investigation", done: Boolean(investigation && selectedAlert), detail: "Groq findings generated" },
                { label: "Analyst verification", done: savedIncident, detail: "Analyst confirmation saved" },
                { label: "Hindsight memory", done: savedIncident, detail: "Memory submitted" }
              ].map((step, index) => (
                <div key={step.label} style={{
                  minWidth: 0,
                  padding: 11,
                  borderRadius: 9,
                  border: `1px solid ${step.done ? "rgba(52, 211, 153, 0.38)" : "rgba(148, 163, 184, 0.16)"}`,
                  background: step.done ? "rgba(16, 185, 129, 0.08)" : "rgba(148, 163, 184, 0.04)"
                }}>
                  <div style={{ display: "flex", alignItems: "center", gap: 7, marginBottom: 6 }}>
                    <span style={{
                      width: 21, height: 21, borderRadius: "50%",
                      display: "inline-flex", alignItems: "center", justifyContent: "center",
                      fontSize: 11, fontWeight: 700,
                      color: step.done ? "#34d399" : "#94a3b8",
                      background: step.done ? "rgba(16, 185, 129, 0.16)" : "rgba(148, 163, 184, 0.12)"
                    }}>{step.done ? "✓" : index + 1}</span>
                    <strong style={{ fontSize: 12, lineHeight: 1.3 }}>{step.label}</strong>
                  </div>
                  <span style={{ display: "block", fontSize: 10, color: step.done ? "#6ee7b7" : "#94a3b8", lineHeight: 1.4 }}>
                    {step.done ? step.detail : "Pending"}
                  </span>
                </div>
              ))}
            </div>

            {liveWafAlerts.length ? liveWafAlerts.map((alert) => (
              <div className="alert-row" key={alert.id} style={{
                alignItems: "flex-start",
                gap: 14,
                minWidth: 0,
                width: "100%",
                boxSizing: "border-box",
                overflow: "hidden",
                flexWrap: "wrap"
              }}>
                <div className="alert-icon" style={{ flex: "0 0 auto" }}><ShieldCheck /></div>
                <div className="alert-info" style={{ flex: "1 1 360px", minWidth: 0, maxWidth: "100%", overflow: "hidden" }}>
                  <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 10, flexWrap: "wrap" }}>
                    <h4 style={{ margin: 0 }}>{alert.threat_type}</h4>
                    <span className={`severity ${alert.severity === "CRITICAL" || alert.severity === "HIGH" ? "high" : "medium"}`}>
                      {alert.severity}
                    </span>
                  </div>

                  <p style={{ overflowWrap: "anywhere" }}>
                    Source IP: {alert.source_ip} · {alert.request_method} {alert.request_uri}
                  </p>
                  <p style={{ overflowWrap: "anywhere" }}>{alert.description}</p>

                  <div style={{ display: "flex", flexWrap: "wrap", gap: 7, margin: "10px 0" }}>
                    {(alert.rule_ids || []).map((ruleId) => (
                      <span key={ruleId} style={{
                        display: "inline-flex", padding: "4px 8px", borderRadius: 6,
                        fontSize: 11, fontWeight: 600, color: "#c4b5fd",
                        background: "rgba(139, 92, 246, 0.13)",
                        border: "1px solid rgba(139, 92, 246, 0.25)"
                      }}>CRS {ruleId}</span>
                    ))}
                    <span style={{
                      display: "inline-flex", padding: "4px 8px", borderRadius: 6,
                      fontSize: 11, color: "#fbbf24",
                      background: "rgba(245, 158, 11, 0.10)",
                      border: "1px solid rgba(245, 158, 11, 0.22)"
                    }}>Anomaly score: {alert.anomaly_score ?? "N/A"}</span>
                  </div>

                  {alert.evidence && (
                    <details style={{ width: "100%", minWidth: 0, margin: "10px 0" }}>
                      <summary style={{ cursor: "pointer", fontWeight: 600, fontSize: 12 }}>
                        View detection evidence
                      </summary>
                      <pre className="code-evidence" style={{
                        display: "block",
                        width: "100%",
                        maxWidth: "100%",
                        maxHeight: 260,
                        boxSizing: "border-box",
                        marginTop: 8,
                        padding: 12,
                        overflowX: "auto",
                        overflowY: "auto",
                        whiteSpace: "pre-wrap",
                        overflowWrap: "anywhere",
                        wordBreak: "break-word",
                        fontSize: 11,
                        lineHeight: 1.55
                      }}>{alert.evidence}</pre>
                    </details>
                  )}

                  {alert.recommendation && (
                    <p style={{ overflowWrap: "anywhere" }}>
                      <strong>Recommendation:</strong> {alert.recommendation}
                    </p>
                  )}

                  <button className="primary-button investigate-button" disabled={investigating} onClick={() => handleInvestigate(alert)}>
                    <Brain size={15} /> {investigating && selectedAlert?.id === alert.id ? "Investigating..." : "Investigate with AI"}
                  </button>
                </div>
              </div>
            )) : (
              <div className="empty-note">
                <Clock size={16} /> No live ModSecurity detections collected yet. Send a test request through http://localhost:8080 and refresh.
              </div>
            )}

            <p className="memory-disclaimer">
              Events are collected from the ModSecurity container's JSON audit output. DetectionOnly mode does not block requests. Review detections before treating them as confirmed incidents.
            </p>
          </section>
        )}

        {/* LOG ANALYSIS PAGE */}

        {active === "Log Analysis" && (

          <section className="panel">

            <div className="panel-heading">
              <div>
                <h3>Log Analysis</h3>
                <p>
                  Upload and analyze CSV, JSON, JSONL, NDJSON, XML, LOG and TXT security logs.
                </p>
              </div>

              <FileText size={25} />
            </div>

            <p>
              Use the Dashboard to upload a supported log file and
              view the detection results.
            </p>

            <button
              className="primary-button"
              onClick={() => setActive("Dashboard")}
            >
              Go to Dashboard
              <ChevronRight size={16} />
            </button>

          </section>
        )}

        {/* SETTINGS PAGE */}

        {active === "Settings" && (

          <section className="panel">

            <div className="panel-heading">
              <div>
                <h3>System Settings</h3>
                <p>CyberSentinel AI configuration overview.</p>
              </div>

              <Settings size={25} />
            </div>

            <div className="settings-item">
              <span>AI Investigation Engine</span>
              <strong>Groq</strong>
            </div>

            <div className="settings-item">
              <span>Historical Memory Engine</span>
              <strong>Hindsight</strong>
            </div>

            <div className="settings-item">
              <span>Detection Engine</span>
              <strong>Python</strong>
            </div>

            <div className="settings-item">
              <span>Backend API</span>
              <strong>FastAPI</strong>
            </div>

            <div className="settings-item">
              <span>Frontend</span>
              <strong>React + Vite</strong>
            </div>

            <div className="memory-status">
              <span></span>
              Application configuration overview
            </div>

          </section>
        )}

        {/* FOOTER */}

        <footer>
          CyberSentinel AI · Memory-Powered SOC Incident Response Agent
        </footer>

      </main>

    </div>
  );
}

// =====================================
// REUSABLE STAT CARD
// =====================================

function Stat({ icon: Icon, label, value, color }) {
  return (
    <div className="stat-card">

      <div className={`stat-icon ${color}`}>
        <Icon size={22} />
      </div>

      <div>
        <p>{label}</p>
        <h2>{value}</h2>
      </div>

    </div>
  );
}

export default App;
