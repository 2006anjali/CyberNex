
import { useEffect, useState } from "react";
import "./App.css";

type VulnerabilityFinding = {
  port: number;
  title: string;
  severity: string;
  description: string;
  recommendation: string;
  status: string;
};

type VulnerabilityResponse = {
  scan_id?: number;
  target?: string;
  total_findings: number;
  severity_counts: {
    Critical: number;
    High: number;
    Medium: number;
    Low: number;
    Informational: number;
  };
  findings: VulnerabilityFinding[];
};

type ScanResult = {
  port: number;
  status: string;
  message?: string;
};

type ScanHistoryItem = {
  id: number;
  target: string;
  total_ports: number;
  open_ports: number;
  scan_date: string;
  results: ScanResult[];
};

type ScanHistoryResponse = {
  total_scans: number;
  history: ScanHistoryItem[];
};

type DashboardStats = {
  total_scans: number;
  total_ports: number;
  open_ports: number;
  latest_scan: ScanHistoryItem | null;
};

type ServiceDetectionResult = {
  port: number;
  protocol: string;
  service: string;
  banner: string | null;
  version: string | null;
  status: string;
};

type ServiceDetectionResponse = {
  target: string;
  total_ports_checked: number;
  detected_services: number;
  results: ServiceDetectionResult[];
};

function App() {
  const [page, setPage] = useState("Dashboard");
  const [backendOnline, setBackendOnline] = useState(false);
  const [vulnerabilityData, setVulnerabilityData] =
  useState<VulnerabilityResponse | null>(null);

const [vulnerabilityLoading, setVulnerabilityLoading] =
  useState(false);

const [vulnerabilityError, setVulnerabilityError] =
  useState("");
  const [checking, setChecking] = useState(true);

  const [ports, setPorts] = useState("22, 80, 443, 8000, 8080");
  const [scanning, setScanning] = useState(false);
  const [results, setResults] = useState<ScanResult[]>([]);
  const [scanError, setScanError] = useState("");
  const [scanCompleted, setScanCompleted] = useState(false);

  // Scan History states
  const [scanHistory, setScanHistory] = useState<ScanHistoryItem[]>([]);
  const [historyLoading, setHistoryLoading] = useState(false);
  const [historyError, setHistoryError] = useState("");
  const [dashboardStats, setDashboardStats] = useState<DashboardStats | null>(null);
const [dashboardLoading, setDashboardLoading] = useState(false);
const [dashboardError, setDashboardError] = useState("");
// Service Detection states
const [servicePorts, setServicePorts] = useState(
  "22, 80, 443, 8000, 8080"
);

const [serviceData, setServiceData] =
  useState<ServiceDetectionResponse | null>(null);

const [serviceLoading, setServiceLoading] = useState(false);
const [serviceError, setServiceError] = useState("");

  // Check backend health
  useEffect(() => {
  if (page !== "Vulnerabilities") return;

  const fetchVulnerabilities = async () => {
    setVulnerabilityLoading(true);
    setVulnerabilityError("");

    try {
      const response = await fetch(
        "http://127.0.0.1:8000/vulnerabilities"
      );

      if (!response.ok) {
        throw new Error("Failed to fetch vulnerability data");
      }

      const data: VulnerabilityResponse = await response.json();

      setVulnerabilityData(data);
    } catch (error) {
      setVulnerabilityError(
        error instanceof Error
          ? error.message
          : "Something went wrong"
      );
    } finally {
      setVulnerabilityLoading(false);
    }
  };

  fetchVulnerabilities();
}, [page]);
  useEffect(() => {
    const checkBackend = async () => {
      try {
        const response = await fetch("http://127.0.0.1:8000/health");
        if (!response.ok) throw new Error("Backend unavailable");

        const data = await response.json();
        setBackendOnline(data.status === "healthy");
      } catch {
        setBackendOnline(false);
      } finally {
        setChecking(false);
      }
    };

    checkBackend();
    const interval = setInterval(checkBackend, 10000);

    return () => clearInterval(interval);
  }, []);

  // Fetch scan history from SQLite through backend API
  useEffect(() => {
    if (page !== "Scan History") return;

    const fetchHistory = async () => {
      setHistoryLoading(true);
      setHistoryError("");

      try {
        const response = await fetch("http://127.0.0.1:8000/history");

        if (!response.ok) {
          throw new Error("Unable to load scan history.");
        }

        const data: ScanHistoryResponse = await response.json();

        setScanHistory(data.history);
      } catch (error) {
        setHistoryError(
          error instanceof Error
            ? error.message
            : "Something went wrong while loading history."
        );
      } finally {
        setHistoryLoading(false);
      }
    };

    fetchHistory();
  }, [page]);

  useEffect(() => {
  if (page !== "Dashboard") return;

  const fetchDashboardStats = async () => {
    setDashboardLoading(true);
    setDashboardError("");

    try {
      const response = await fetch(
        "http://127.0.0.1:8000/dashboard-stats"
      );

      if (!response.ok) {
        throw new Error("Unable to load dashboard statistics.");
      }

      const data: DashboardStats = await response.json();
      setDashboardStats(data);
    } catch (error) {
      setDashboardError(
        error instanceof Error
          ? error.message
          : "Dashboard data unavailable."
      );
    } finally {
      setDashboardLoading(false);
    }
  };

  fetchDashboardStats();
}, [page]);

  // Fetch data for Reports module
  useEffect(() => {
    if (page !== "Reports") return;

    const fetchReportData = async () => {
      setHistoryLoading(true);
      setVulnerabilityLoading(true);
      setHistoryError("");
      setVulnerabilityError("");

      try {
        const [historyResponse, vulnerabilityResponse] =
          await Promise.all([
            fetch("http://127.0.0.1:8000/history"),
            fetch("http://127.0.0.1:8000/vulnerabilities"),
          ]);

        if (!historyResponse.ok || !vulnerabilityResponse.ok) {
          throw new Error("Unable to load report data.");
        }

        const historyData: ScanHistoryResponse =
          await historyResponse.json();

        const vulnerabilityData: VulnerabilityResponse =
          await vulnerabilityResponse.json();

        setScanHistory(historyData.history);
        setVulnerabilityData(vulnerabilityData);
      } catch (error) {
        const message =
          error instanceof Error
            ? error.message
            : "Report data unavailable.";

        setHistoryError(message);
        setVulnerabilityError(message);
      } finally {
        setHistoryLoading(false);
        setVulnerabilityLoading(false);
      }
    };

    fetchReportData();
  }, [page]);
  // Start network scan
  const startScan = async () => {
    setScanError("");
    setResults([]);
    setScanCompleted(false);

    const selectedPorts = ports
      .split(",")
      .map((port) => Number(port.trim()));

    if (
      selectedPorts.length === 0 ||
      selectedPorts.some(
        (port) => !Number.isInteger(port) || port < 1 || port > 65535
      ) ||
      selectedPorts.length > 100
    ) {
      setScanError("Enter between 1 and 100 valid ports (1â€“65535).");
      return;
    }

    setScanning(true);

    try {
      const response = await fetch("http://127.0.0.1:8000/scan", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          target: "127.0.0.1",
          ports: selectedPorts,
        }),
      });

      const data = await response.json();

      if (!response.ok) {
        throw new Error(data.detail || "Scan request failed.");
      }

      setResults(data.results);
      setScanCompleted(true);
    } catch (error) {
      setScanError(
        error instanceof Error ? error.message : "Unable to complete scan."
      );
    } finally {
      setScanning(false);
    }
  };

  const startServiceDetection = async () => {
  setServiceError("");
  setServiceData(null);

  const selectedPorts = servicePorts
    .split(",")
    .map((port) => Number(port.trim()));

  if (
    selectedPorts.length === 0 ||
    selectedPorts.length > 100 ||
    selectedPorts.some(
      (port) =>
        !Number.isInteger(port) ||
        port < 1 ||
        port > 65535
    )
  ) {
    setServiceError("Enter between 1 and 100 valid ports.");
    return;
  }

  setServiceLoading(true);

  try {
    const response = await fetch(
      "http://127.0.0.1:8000/service-detection",
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          target: "127.0.0.1",
          ports: selectedPorts,
        }),
      }
    );

    const data = await response.json();

    if (!response.ok) {
      throw new Error(
        data.detail || "Service detection failed."
      );
    }

    setServiceData(data);
  } catch (error) {
    setServiceError(
      error instanceof Error
        ? error.message
        : "Unable to detect services."
    );
  } finally {
    setServiceLoading(false);
  }
};

  const openPorts = results.filter(
    (item) => item.status === "open"
  ).length;

  const closedPorts = results.filter(
    (item) => item.status === "closed"
  ).length;

  return (
    <div className="app">
      <aside className="sidebar">
        <div className="brand">
          <div className="brand-icon">C</div>
          <div>
            <h2>CyberNex</h2>
            <span>SECURITY PLATFORM</span>
          </div>
        </div>

        <p className="menu-label">MAIN MENU</p>

        <nav>
          {[
            "Dashboard",
            "Network Scanner",
            "Service Detection",
            "Vulnerabilities",
            "Scan History",
            "Reports",
          ].map((item) => (
            <a
              key={item}
              className={`nav-item ${page === item ? "active" : ""}`}
              href="#"
              onClick={(event) => {
                event.preventDefault();
                setPage(item);
              }}
            >
              {item === "Dashboard"
                ? "â–¦"
                : item === "Network Scanner"
                ? "âŒ•"
                : item === "Vulnerabilities"
                ? "â—ˆ"
                : item === "Scan History"
                ? "â–¤"
                : "â–§"}{" "}
              {item}
            </a>
          ))}
        </nav>

        <div className="sidebar-bottom">
          <div className="system-status">
            <span className="status-dot"></span>
            <div>
              <strong>
                {checking
                  ? "Checking..."
                  : backendOnline
                  ? "System Online"
                  : "System Offline"}
              </strong>
              <small>
                {backendOnline
                  ? "Backend operational"
                  : "Backend unavailable"}
              </small>
            </div>
          </div>

          <a className="nav-item" href="#">
            âš™ Settings
          </a>
        </div>
      </aside>

      <main className="main-content">
        <header className="topbar">
          <div>
            <span className="breadcrumb">Workspace / {page}</span>
            <h1>{page === "Dashboard" ? "Security Dashboard" : page}</h1>
          </div>

          <div className="profile">
            <div className="avatar">A</div>
            <div>
              <strong>Security Analyst</strong>
              <small>Administrator</small>
            </div>
          </div>
        </header>

        {/* DASHBOARD */}
        {page === "Dashboard" ? (
          <>
            <section className="welcome">
              <div>
                <span className="eyebrow">
                  SECURITY OPERATIONS CENTER
                </span>
                <h2>Welcome to CyberNex</h2>
                <p>
                  Monitor your network security from one central workspace.
                </p>
              </div>

              <div className="live-indicator">
                <span className="status-dot"></span>
                LIVE MONITORING
              </div>
            </section>

            
<section className="stats-grid">
  <div className="stat-card">
    <span>Total Scans</span>
    <h2>
      {dashboardLoading
        ? "..."
        : String(dashboardStats?.total_scans ?? 0).padStart(2, "0")}
    </h2>
    <small>Saved database records</small>
  </div>

  <div className="stat-card">
    <span>Open Ports</span>
    <h2>
      {dashboardLoading
        ? "..."
        : String(dashboardStats?.open_ports ?? 0).padStart(2, "0")}
    </h2>
    <small>Across saved scans</small>
  </div>

  <div className="stat-card">
    <span>Total Ports Checked</span>
    <h2>
      {dashboardLoading
        ? "..."
        : String(dashboardStats?.total_ports ?? 0).padStart(2, "0")}
    </h2>
    <small>Across saved scans</small>
  </div>

  <div className="stat-card">
    <span>System Status</span>
    <h2 className="online-text">
      {checking
        ? "Checking"
        : backendOnline
        ? "Online"
        : "Offline"}
    </h2>
    <small>Live backend health status</small>
  </div>
</section>

{dashboardError && <p>{dashboardError}</p>}


            <section className="content-grid">
              <div className="panel">
                <span className="eyebrow">NETWORK INTELLIGENCE</span>
                <h3>Quick Network Scan</h3>
                <p>Assess your authorized local computer.</p>

                <button
                  className="scan-button"
                  onClick={() => setPage("Network Scanner")}
                >
                  Open Network Scanner
                </button>
              </div>

              <div className="panel">
                <span className="eyebrow">SYSTEM OVERVIEW</span>
                <h3>Recent Activity</h3>
               
<p>
  {dashboardLoading
    ? "Loading recent activity..."
    : dashboardStats?.latest_scan
    ? `Latest scan: ${dashboardStats.latest_scan.target} | ${dashboardStats.latest_scan.open_ports} open ports | ${dashboardStats.latest_scan.scan_date}`
    : "No scan activity yet."}
</p>

              </div>
            </section>
          </>
        ) : page === "Network Scanner" ? (
          /* NETWORK SCANNER */
          <>
            <section className="welcome">
              <div>
                <span className="eyebrow">NETWORK INTELLIGENCE</span>
                <h2>TCP Port Scanner</h2>
                <p>
                  Check TCP port availability on your local computer.
                </p>
              </div>

              <div className="live-indicator">
                <span className="status-dot"></span>
                LOCAL SCAN
              </div>
            </section>

            <section className="panel scanner-panel">
              <h3>Scan Configuration</h3>

              <label htmlFor="target">Target IP Address</label>
              <input id="target" value="127.0.0.1" readOnly />

              <label htmlFor="ports">
                TCP Ports (comma separated)
              </label>

              <input
                id="ports"
                value={ports}
                onChange={(event) => setPorts(event.target.value)}
                placeholder="22, 80, 443, 8000, 8080"
              />

              <button
                className="scan-button"
                onClick={startScan}
                disabled={scanning || !backendOnline}
              >
                {scanning ? "Scanning..." : "Start Network Scan"}
              </button>

              {!backendOnline && (
                <p>Backend is offline. Start the backend before scanning.</p>
              )}

              {scanError && <p>{scanError}</p>}
            </section>

            {scanCompleted && (
              <section className="panel">
                <span className="eyebrow">SCAN RESULTS</span>
                <h3>Assessment Summary</h3>

                <div className="stats-grid">
                  <div className="stat-card">
                    <span>Total Ports</span>
                    <h2>{results.length}</h2>
                  </div>

                  <div className="stat-card">
                    <span>Open Ports</span>
                    <h2>{openPorts}</h2>
                  </div>

                  <div className="stat-card">
                    <span>Closed Ports</span>
                    <h2>{closedPorts}</h2>
                  </div>
                </div>

                <h3>Port Details</h3>

                <table>
                  <thead>
                    <tr>
                      <th>Port</th>
                      <th>Protocol</th>
                      <th>Status</th>
                    </tr>
                  </thead>

                  <tbody>
                    {results.map((result) => (
                      <tr key={result.port}>
                        <td>{result.port}</td>
                        <td>TCP</td>
                        <td>{result.status.replaceAll("_", " ")}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>

                <small>
                  A no-response result does not confirm that a firewall is
                  present.
                </small>
              </section>
            )}
          </>
          
        ) : page === "Service Detection" ? (
          <>
            <section className="welcome">
              <div>
                <span className="eyebrow">NETWORK INTELLIGENCE</span>
                <h2>Service Detection & Banner Grabbing</h2>
                <p>
                  Identify running services and collect available service banners.
                </p>
              </div>

              <div className="live-indicator">
                <span className="status-dot"></span>
                SERVICE ANALYSIS
              </div>
            </section>

            <section className="panel scanner-panel">
              <h3>Detection Configuration</h3>

              <label htmlFor="serviceTarget">Target IP Address</label>
              <input
                id="serviceTarget"
                type="text"
                value="127.0.0.1"
                readOnly
                aria-label="Authorized localhost target"
              />

              <label htmlFor="servicePorts">
                TCP Ports (comma separated)
              </label>

              <input
                id="servicePorts"
                type="text"
                value={servicePorts}
                onChange={(event) => setServicePorts(event.target.value)}
                placeholder="22, 80, 443, 8000, 8080"
                autoComplete="off"
                spellCheck={false}
              />

              <button
                className="scan-button"
                onClick={startServiceDetection}
                disabled={serviceLoading || !backendOnline}
              >
                {serviceLoading
                  ? "Detecting Services..."
                  : "Start Service Detection"}
              </button>

              {serviceError && <p>{serviceError}</p>}

              {!backendOnline && (
                <p>Backend is offline. Start the backend first.</p>
              )}
            </section>

            {serviceData && (
              <>
                <section className="stats-grid">
                  <div className="stat-card">
                    <span>Total Ports Checked</span>
                    <h2>{serviceData.total_ports_checked}</h2>
                  </div>

                  <div className="stat-card">
                    <span>Services Detected</span>
                    <h2>{serviceData.detected_services}</h2>
                  </div>

                  <div className="stat-card">
                    <span>Target</span>
                    <h2 style={{ fontSize: "20px" }}>
                      {serviceData.target}
                    </h2>
                  </div>
                </section>

                <section className="panel">
                  <span className="eyebrow">DETECTION RESULTS</span>
                  <h3>Service Details</h3>

                  <div style={{ overflowX: "auto" }}>
                    <table>
                      <thead>
                        <tr>
                          <th>Port</th>
                          <th>Protocol</th>
                          <th>Service</th>
                          <th>Version</th>
                          <th>Status</th>
                        </tr>
                      </thead>

                      <tbody>
                        {serviceData.results.map((item) => (
                          <tr key={item.port}>
                            <td>{item.port}</td>
                            <td>{item.protocol}</td>
                            <td>{item.service}</td>
                            <td>{item.version || "Not identified"}</td>
                            <td>{item.status}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>

                  <h3 style={{ marginTop: "24px" }}>
                    Service Banners
                  </h3>

                  {serviceData.results.map((item) => (
                    <div
                      key={`banner-${item.port}`}
                      style={{
                        border: "1px solid #e2e8f0",
                        borderRadius: "10px",
                        padding: "14px",
                        marginTop: "12px",
                      }}
                    >
                      <strong>
                        Port {item.port} – {item.service}
                      </strong>

                      <p style={{ wordBreak: "break-word" }}>
                        {item.banner || "No banner available"}
                      </p>
                    </div>
                  ))}

                  <p style={{ marginTop: "18px", fontSize: "13px" }}>
                    Note: Service identification is based on available
                    connection responses. Version information is shown
                    only when identified.
                  </p>
                </section>
              </>
            )}
          </>
        ) : page === "Scan History" ? (
          /* SCAN HISTORY */
          <>
            <section className="welcome">
              <div>
                <span className="eyebrow">DATABASE RECORDS</span>
                <h2>Scan History</h2>
                <p>
                  Review previously completed network security scans.
                </p>
              </div>

              <div className="live-indicator">
                <span className="status-dot"></span>
                STORED RECORDS
              </div>
            </section>

            <section className="stats-grid">
              <div className="stat-card">
                <span>Total Saved Scans</span>
                <h2>{scanHistory.length}</h2>
                <small>Records in database</small>
              </div>

              <div className="stat-card">
                <span>Total Open Ports</span>
                <h2>
                  {scanHistory.reduce(
                    (total, scan) => total + scan.open_ports,
                    0
                  )}
                </h2>
                <small>Across saved scans</small>
              </div>

              <div className="stat-card">
                <span>Latest Target</span>
                <h2 style={{ fontSize: "20px" }}>
                  {scanHistory.length > 0
                    ? scanHistory[0].target
                    : "N/A"}
                </h2>
                <small>Most recent scan target</small>
              </div>
            </section>

            <section className="panel">
              <span className="eyebrow">SCAN DATABASE</span>
              <h3>Recorded Assessments</h3>

              {historyLoading && (
                <p>Loading scan history...</p>
              )}

              {historyError && (
                <p>{historyError}</p>
              )}

              {!historyLoading &&
                !historyError &&
                scanHistory.length === 0 && (
                  <p>No saved scans found in the database.</p>
                )}

              {!historyLoading &&
                !historyError &&
                scanHistory.length > 0 && (
                  <div style={{ overflowX: "auto" }}>
                    <table>
                      <thead>
                        <tr>
                          <th>Scan ID</th>
                          <th>Target</th>
                          <th>Total Ports</th>
                          <th>Open Ports</th>
                          <th>Scan Date</th>
                        </tr>
                      </thead>

                      <tbody>
                        {scanHistory.map((scan) => (
                          <tr key={scan.id}>
                            <td>#{scan.id}</td>
                            <td>{scan.target}</td>
                            <td>{scan.total_ports}</td>
                            <td>{scan.open_ports}</td>
                            <td>{scan.scan_date}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
            </section>

            {!historyLoading &&
              !historyError &&
              scanHistory.map((scan) => (
                <section className="panel" key={`details-${scan.id}`}>
                  <span className="eyebrow">
                    SCAN #{scan.id} Â· PORT DETAILS
                  </span>

                  <h3>
                    Target: {scan.target}
                  </h3>

                  <p>
                    Open ports: {scan.open_ports} / {scan.total_ports}
                  </p>

                  <div style={{ overflowX: "auto" }}>
                    <table>
                      <thead>
                        <tr>
                          <th>Port</th>
                          <th>Protocol</th>
                          <th>Status</th>
                        </tr>
                      </thead>

                      <tbody>
                        {scan.results.map((result) => (
                          <tr key={`${scan.id}-${result.port}`}>
                            <td>{result.port}</td>
                            <td>TCP</td>
                            <td>
                              {result.status.replaceAll("_", " ")}
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </section>
              ))}
          </>
       
        ) : page === "Vulnerabilities" ? (
  <>
    <section className="welcome">
      <div>
        <span className="eyebrow">SECURITY ANALYSIS</span>
        <h2>Vulnerability Assessment</h2>
        <p>Review potential security exposures identified during network scans.</p>
      </div>
      <div className="live-indicator">
        <span className="status-dot"></span>
        SECURITY REVIEW
      </div>
    </section>

    {vulnerabilityLoading && (
      <section className="panel">
        <p>Loading vulnerability assessment...</p>
      </section>
    )}

    {vulnerabilityError && (
      <section className="panel">
        <p>{vulnerabilityError}</p>
      </section>
    )}

    {vulnerabilityData && (
      <>
        <section className="stats-grid">
          <div className="stat-card">
            <span>Total Findings</span>
            <h2>{vulnerabilityData.total_findings}</h2>
          </div>
          <div className="stat-card">
            <span>High Severity</span>
            <h2>{vulnerabilityData.severity_counts.High}</h2>
          </div>
          <div className="stat-card">
            <span>Medium Severity</span>
            <h2>{vulnerabilityData.severity_counts.Medium}</h2>
          </div>
        </section>

        <section className="panel">
          <span className="eyebrow">ASSESSMENT RESULTS</span>
          <h3>Severity Overview</h3>

          <p>Critical: {vulnerabilityData.severity_counts.Critical}</p>
          <p>High: {vulnerabilityData.severity_counts.High}</p>
          <p>Medium: {vulnerabilityData.severity_counts.Medium}</p>
          <p>Low: {vulnerabilityData.severity_counts.Low}</p>
          <p>Informational: {vulnerabilityData.severity_counts.Informational}</p>

          <h3 style={{ marginTop: "24px" }}>Security Findings</h3>

          {vulnerabilityData.findings.length === 0 ? (
            <p>No potential exposures were identified.</p>
          ) : (
            <div style={{ overflowX: "auto" }}>
              <table>
                <thead>
                  <tr>
                    <th>Port</th>
                    <th>Finding</th>
                    <th>Severity</th>
                    <th>Status</th>
                    <th>Description</th>
                    <th>Recommendation</th>
                  </tr>
                </thead>
                <tbody>
                  {vulnerabilityData.findings.map((finding, index) => (
                    <tr key={`${finding.port}-${index}`}>
                      <td>{finding.port}</td>
                      <td>{finding.title}</td>
                      <td>{finding.severity}</td>
                      <td>{finding.status}</td>
                      <td>{finding.description}</td>
                      <td>{finding.recommendation}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}

          <p style={{ marginTop: "18px", fontSize: "13px" }}>
            Note: These findings represent potential exposures and do not
            independently confirm exploitable vulnerabilities.
          </p>
        </section>
      </>
    )}
  </>
) : page === "Reports" ? (
  <>
    <section className="welcome">
      <div>
        <span className="eyebrow">SECURITY DOCUMENTATION</span>
        <h2>Security Assessment Reports</h2>
        <p>Review scan results and generate a printable security assessment report.</p>
      </div>
      <button className="scan-button" onClick={() => window.print()}>
        Download / Save PDF
      </button>
    </section>

    {(historyLoading || vulnerabilityLoading) && (
      <section className="panel">
        <p>Preparing security report...</p>
      </section>
    )}

    {(historyError || vulnerabilityError) && (
      <section className="panel">
        <p>{historyError || vulnerabilityError}</p>
      </section>
    )}

    {!historyLoading && !historyError && scanHistory.length === 0 && (
      <section className="panel">
        <h3>No saved scans available</h3>
        <p>Complete a network scan before generating a report.</p>
      </section>
    )}

    {!historyLoading && !historyError && scanHistory.length > 0 && (
      <>
        <section className="stats-grid">
          <div className="stat-card">
            <span>Report Scan ID</span>
            <h2>#{scanHistory[0].id}</h2>
          </div>
          <div className="stat-card">
            <span>Total Ports</span>
            <h2>{scanHistory[0].total_ports}</h2>
          </div>
          <div className="stat-card">
            <span>Open Ports</span>
            <h2>{scanHistory[0].open_ports}</h2>
          </div>
          <div className="stat-card">
            <span>Potential Findings</span>
            <h2>{vulnerabilityData?.total_findings ?? "N/A"}</h2>
          </div>
        </section>

        <section className="panel report-section">
          <span className="eyebrow">ASSESSMENT INFORMATION</span>
          <h3>Latest Network Scan</h3>

          <p><strong>Target Address:</strong> {scanHistory[0].target}</p>
          <p><strong>Scan ID:</strong> #{scanHistory[0].id}</p>
          <p><strong>Scan Date:</strong> {scanHistory[0].scan_date}</p>
          <p><strong>Total Ports Checked:</strong> {scanHistory[0].total_ports}</p>
          <p><strong>Open Ports:</strong> {scanHistory[0].open_ports}</p>
        </section>

        <section className="panel report-section">
          <span className="eyebrow">PORT ASSESSMENT</span>
          <h3>Scan Results</h3>

          <div style={{ overflowX: "auto" }}>
            <table>
              <thead>
                <tr>
                  <th>Port</th>
                  <th>Protocol</th>
                  <th>Status</th>
                </tr>
              </thead>
              <tbody>
                {scanHistory[0].results.map((result, index) => (
                  <tr key={`${result.port}-${index}`}>
                    <td>{result.port}</td>
                    <td>TCP</td>
                    <td>{result.status.replaceAll("_", " ")}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>

        <section className="panel report-section">
          <span className="eyebrow">SECURITY ANALYSIS</span>
          <h3>Vulnerability Assessment Findings</h3>

          {vulnerabilityData ? (
            <>
              <p>Total Findings: {vulnerabilityData.total_findings}</p>
              <p>Critical: {vulnerabilityData.severity_counts.Critical}</p>
              <p>High: {vulnerabilityData.severity_counts.High}</p>
              <p>Medium: {vulnerabilityData.severity_counts.Medium}</p>
              <p>Low: {vulnerabilityData.severity_counts.Low}</p>
              <p>Informational: {vulnerabilityData.severity_counts.Informational}</p>

              {vulnerabilityData.findings.length > 0 && (
                <div style={{ overflowX: "auto", marginTop: "18px" }}>
                  <table>
                    <thead>
                      <tr>
                        <th>Port</th>
                        <th>Finding</th>
                        <th>Severity</th>
                        <th>Status</th>
                        <th>Recommendation</th>
                      </tr>
                    </thead>
                    <tbody>
                      {vulnerabilityData.findings.map((finding, index) => (
                        <tr key={`${finding.port}-${index}`}>
                          <td>{finding.port}</td>
                          <td>{finding.title}</td>
                          <td>{finding.severity}</td>
                          <td>{finding.status}</td>
                          <td>{finding.recommendation}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </>
          ) : (
            <p>Vulnerability assessment data is unavailable.</p>
          )}

          <p style={{ marginTop: "18px", fontSize: "13px" }}>
            Note: Findings indicate potential exposures and do not independently
            confirm exploitable vulnerabilities. A no-response port status does
            not confirm that a firewall is present.
          </p>
        </section>
      </>
    )}
  </>
) : (
  <section className="panel">
    <span className="eyebrow">CYBERNEX MODULE</span>
    <h2>{page}</h2>
    <p>This module will be developed in a later project stage.</p>
  </section>
)}

        <footer>
          <span>CyberNex Security Platform</span>
          <span>Development Preview Â· Version 1.0.0</span>
        </footer>
      </main>
    </div>
  );
}

export default App;





