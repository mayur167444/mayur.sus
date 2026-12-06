
import { useEffect, useRef, useState } from "react";

import {
  Activity,
  Shield,
  Network,
  Server,
  Search,
  Bell,
  LayoutDashboard,
  FileText,
  Settings,
  ShieldAlert,
  Terminal,
  RefreshCw,
  AlertTriangle,
  CheckCircle2,
  Upload,
  Trash2,
  Plus,
  XCircle,
  Bug,
  Lock,
  Globe,
  Clock,
  User,
  Command,
  Wifi,
} from "lucide-react";

const API_BASE = "/api/v1";
const YARA_API = `${API_BASE}/scan/yara`;

const severityStyles = {
  critical: "bg-red-500/15 text-red-400 border-red-500/30",
  high: "bg-orange-500/15 text-orange-400 border-orange-500/30",
  medium: "bg-amber-500/15 text-amber-400 border-amber-500/30",
  low: "bg-blue-500/15 text-blue-400 border-blue-500/30",
  info: "bg-slate-700/60 text-slate-300 border-slate-600",
};

const tools = [
  { name: "Wazuh", description: "SIEM & event monitoring" },
  { name: "Suricata", description: "Network intrusion detection" },
  { name: "YARA", description: "File pattern detection" },
  { name: "ClamAV", description: "Antivirus scanning" },
  { name: "osquery", description: "Endpoint monitoring" },
  { name: "Cowrie", description: "SSH honeypot" },
];

function StatCard({ title, value, detail, icon: Icon }) {
  return (
    <div className="rounded-xl border border-slate-800 bg-slate-900 p-5">
      <div className="flex items-center justify-between">
        <p className="text-sm text-slate-400">{title}</p>
        <Icon size={20} className="text-cyan-400" />
      </div>
      <h2 className="mt-4 text-3xl font-bold text-white">{value}</h2>
      <p className="mt-2 text-xs text-slate-500">{detail}</p>
    </div>
  );
}

function App() {
  const [metrics, setMetrics] = useState(null);
  const [integrationHealth, setIntegrationHealth] = useState([]);
  const [integrationHealthError, setIntegrationHealthError] = useState("");
  const [events, setEvents] = useState([]);
  const [connection, setConnection] = useState("checking");
  const [loading, setLoading] = useState(true);
  const [lastSuccessfulRefresh, setLastSuccessfulRefresh] = useState(null);
  const [error, setError] = useState("");
  const [sourceFilter, setSourceFilter] = useState("all");
  const [activePage, setActivePage] = useState("Dashboard");
  const [incidents, setIncidents] = useState([]);
  const [selectedIncident, setSelectedIncident] = useState(null);
  const [incidentFilter, setIncidentFilter] = useState("all");
  const [incidentLoading, setIncidentLoading] = useState(false);
  const [incidentDetailLoading, setIncidentDetailLoading] = useState(false);
  const [incidentActionLoading, setIncidentActionLoading] = useState(false);
  const [incidentError, setIncidentError] = useState("");
  const [incidentMessage, setIncidentMessage] = useState("");

  const [globalSearch, setGlobalSearch] = useState("");
  const [notificationsOpen, setNotificationsOpen] = useState(false);
  const [localLabOpen, setLocalLabOpen] = useState(false);
  const [autoRefresh, setAutoRefresh] = useState(true);
  const [refreshInterval, setRefreshInterval] = useState(10);
  const [notifyCritical, setNotifyCritical] = useState(true);
  const [notifyHigh, setNotifyHigh] = useState(true);
  const [notificationSound, setNotificationSound] = useState(false);
  const audioContextRef = useRef(null);
  const previousAlertIdsRef = useRef(null);
  

  const [yaraRules, setYaraRules] = useState([]);
  const [yaraFilename, setYaraFilename] = useState("");
  const [yaraContent, setYaraContent] = useState("");
  const [yaraFile, setYaraFile] = useState(null);
  const [yaraResult, setYaraResult] = useState(null);
  const [yaraMessage, setYaraMessage] = useState("");
  const [yaraApiStatus, setYaraApiStatus] = useState("checking");
  const [yaraLoading, setYaraLoading] = useState(false);

  const [clamavFile, setClamavFile] = useState(null);
  const [clamavResult, setClamavResult] = useState(null);
  const [clamavMessage, setClamavMessage] = useState("");
  const [clamavLoading, setClamavLoading] = useState(false);
  const [osqueryName, setOsqueryName] = useState("os_version");
  const [osqueryResult, setOsqueryResult] = useState(null);
  const [osqueryMessage, setOsqueryMessage] = useState("");
  const [osqueryLoading, setOsqueryLoading] = useState(false);
  const [inventoryQuery, setInventoryQuery] = useState("installed_apps");
  const [inventoryData, setInventoryData] = useState([]);
  const [inventoryTotal, setInventoryTotal] = useState(0);
  const [inventoryOffset, setInventoryOffset] = useState(0);
  const [inventoryLoading, setInventoryLoading] = useState(false);
  const [inventorySearch, setInventorySearch] = useState("");
  const [inventoryDateFrom, setInventoryDateFrom] = useState("");
  const [inventoryDateTo, setInventoryDateTo] = useState("");
const filteredInventory = inventoryData.filter((item) => {
    const matchesSearch = JSON.stringify(item).toLowerCase().includes(inventorySearch.toLowerCase());
    const timestamp = new Date(item.timestamp);
    const validTimestamp = !Number.isNaN(timestamp.getTime());
    const matchesFrom = !inventoryDateFrom || (validTimestamp && timestamp >= new Date(inventoryDateFrom + "T00:00:00"));
    const matchesTo = !inventoryDateTo || (validTimestamp && timestamp < new Date(inventoryDateTo + "T23:59:59.999"));
    return matchesSearch && matchesFrom && matchesTo;
  });

const duplicateApplications = new Set(
    filteredInventory
      .filter((item) => item.query === "installed_apps" && item.result?.bundle_identifier)
      .map((item) => item.result.bundle_identifier)
      .filter((bundleId, index, all) => all.indexOf(bundleId) !== index)
  ).size;
  async function loadOsqueryInventory(nextOffset = 0) {
    setInventoryLoading(true);
    try {
      const response = await fetch(`${API_BASE}/osquery/inventory?query=${encodeURIComponent(inventoryQuery)}&limit=50&offset=${nextOffset}`);
      const data = await response.json();
      if (!response.ok) throw new Error(data.detail || "Inventory request failed");
      setInventoryData(data.items || []);
      setInventoryTotal(data.total_records || 0);
      setInventoryOffset(data.offset || 0);
    } catch (error) {
      setOsqueryMessage(error.message || "Unable to load host inventory.");
    } finally {
      setInventoryLoading(false);
    }
  }

  function exportInventoryCsv() {
    const filtered = filteredInventory;
    if (!filtered.length) {
      setOsqueryMessage("No inventory records to export.");
      return;
    }
    const headers = inventoryQuery === "installed_apps"
      ? ["Hostname", "Query", "Timestamp", "Application", "Version", "Bundle ID", "Path"]
      : ["Hostname", "Query", "Timestamp", "Result"];
    const escapeCsv = (value) => String.fromCharCode(34) + String(value ?? "").replace(/"/g, String.fromCharCode(34) + String.fromCharCode(34)) + String.fromCharCode(34);
    const csvRows = filtered.map((item) => {
      const values = inventoryQuery === "installed_apps"
        ? [item.hostname, item.query, item.timestamp, item.result?.name, item.result?.bundle_short_version, item.result?.bundle_identifier, item.result?.path]
        : [item.hostname, item.query, item.timestamp, JSON.stringify(item.result ?? {})];
      return values.map(escapeCsv).join(",");
    });
    const csv = [headers.map(escapeCsv).join(","), ...csvRows].join("\n");
    const blob = new Blob([String.fromCharCode(0xFEFF), csv], { type: "text/csv;charset=utf-8;" });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = "osquery-" + inventoryQuery + "-inventory.csv";
    document.body.appendChild(link);
    link.click();
    link.remove();
    URL.revokeObjectURL(url);
  }

  async function runOsquery() {
    setOsqueryLoading(true);
    setOsqueryMessage("");
    setOsqueryResult(null);
    try {
      const response = await fetch(`${API_BASE}/osquery/collect/${osqueryName}`, {
        method: "POST",
      });
      const data = await response.json();
      if (!response.ok) throw new Error(data.detail || "osquery request failed");
      setOsqueryResult(data);
      setOsqueryMessage("Query completed successfully.");
      await fetchDashboardData();
    } catch (error) {
      setOsqueryMessage(error.message || "Unable to run osquery.");
    } finally {
      setOsqueryLoading(false);
    }
  }

  async function fetchDashboardData(showLoading = false) {
    if (showLoading) setLoading(true);

    try {
      const [metricsResponse, eventsResponse, cowrieResponse, suricataResponse, snortResponse, yaraResponse] = await Promise.all([
        fetch(`${API_BASE}/metrics`),
        fetch(`${API_BASE}/events?limit=500`),
        fetch(`${API_BASE}/events?source=cowrie&limit=100`),
        fetch(`${API_BASE}/events?source=suricata&limit=500`),
        fetch(`${API_BASE}/events?source=snort&limit=500`),
        fetch(`${API_BASE}/events?source=yara&limit=500`),
      ]);

      if (!metricsResponse.ok || !eventsResponse.ok || !cowrieResponse.ok || !suricataResponse.ok || !snortResponse.ok || !yaraResponse.ok) {
        throw new Error("Backend returned an unsuccessful response.");
      }

      const [metricsData, eventsData, cowrieData, suricataData, snortData, yaraData] = await Promise.all([
        metricsResponse.json(),
        eventsResponse.json(),
        cowrieResponse.json(),
        suricataResponse.json(),
        snortResponse.json(),
        yaraResponse.json(),
      ]);

      const mergedEvents = [...new Map(
        [...eventsData, ...cowrieData, ...suricataData, ...snortData, ...yaraData].map(event => [event.id, event])
      ).values()];

      setMetrics(metricsData);
      setEvents(mergedEvents);
      setConnection("connected");
      setError("");
      setLastSuccessfulRefresh(new Date().toISOString());
    } catch (err) {
      setConnection("disconnected");
      setError(err.message || "Unable to connect to the backend API.");
    } finally {
      setLoading(false);
    }
  }

  async function fetchIntegrationHealth() {
    try {
      const response = await fetch(`${API_BASE}/integrations/health`);
      if (!response.ok) throw new Error("Integration health request failed.");
      const data = await response.json();
      setIntegrationHealth(data.integrations || []);
      setIntegrationHealthError("");
    } catch (err) {
      setIntegrationHealthError(err.message || "Unable to load integration health.");
    }
  }

  async function fetchIncidents(status = incidentFilter) {
    setIncidentLoading(true);
    setIncidentError("");
    try {
      const query = status === "all" ? "" : `?status=${encodeURIComponent(status)}`;
      const response = await fetch(`${API_BASE}/incidents${query}`);
      const data = await response.json();
      if (!response.ok) {
        throw new Error(data.detail || "Unable to load incidents.");
      }
      setIncidents(Array.isArray(data) ? data : []);
    } catch (err) {
      setIncidentError(err.message || "Unable to load incidents.");
    } finally {
      setIncidentLoading(false);
    }
  }

  async function fetchIncidentDetails(incidentId) {
    setIncidentDetailLoading(true);
    setIncidentError("");
    try {
      const response = await fetch(`${API_BASE}/incidents/${incidentId}`);
      const data = await response.json();
      if (!response.ok) {
        throw new Error(data.detail || "Unable to load incident details.");
      }
      setSelectedIncident(data);
    } catch (err) {
      setIncidentError(err.message || "Unable to load incident details.");
    } finally {
      setIncidentDetailLoading(false);
    }
  }

  async function correlateIncidents() {
    setIncidentActionLoading(true);
    setIncidentError("");
    setIncidentMessage("");
    try {
      const response = await fetch(`${API_BASE}/incidents/correlate`, {
        method: "POST",
      });
      const data = await response.json();
      if (!response.ok) {
        throw new Error(data.detail || "Incident correlation failed.");
      }
      setIncidentMessage(
        `Correlation complete: ${data.created_count} new incident(s) created.`
      );
      await fetchIncidents();
      if (data.incident_ids?.length) {
        await fetchIncidentDetails(data.incident_ids[0]);
      }
    } catch (err) {
      setIncidentError(err.message || "Incident correlation failed.");
    } finally {
      setIncidentActionLoading(false);
    }
  }

  async function changeIncidentStatus(status) {
    if (!selectedIncident) return;
    setIncidentActionLoading(true);
    setIncidentError("");
    setIncidentMessage("");
    try {
      const response = await fetch(
        `${API_BASE}/incidents/${selectedIncident.id}`,
        {
          method: "PATCH",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ status }),
        }
      );
      const data = await response.json();
      if (!response.ok) {
        throw new Error(data.detail || "Unable to update incident status.");
      }
      setSelectedIncident(data);
      setIncidentMessage(`Incident status updated to ${status}.`);
      await fetchIncidents();
    } catch (err) {
      setIncidentError(err.message || "Unable to update incident status.");
    } finally {
      setIncidentActionLoading(false);
    }
  }

  async function fetchYaraRules() {
    try {
      const response = await fetch(`${YARA_API}/rules`);
      if (!response.ok) throw new Error("Unable to fetch YARA rules.");

      const data = await response.json();
      setYaraRules(data.rules || []);
      setYaraMessage("");
      setYaraApiStatus("available");
    } catch (err) {
      setYaraMessage(err.message || "Unable to load YARA rules.");
      setYaraApiStatus("unavailable");
    }
  }

  async function saveYaraRule(event) {
    event.preventDefault();

    if (!yaraFilename.trim() || !yaraContent.trim()) {
      setYaraMessage("Filename and rule content are required.");
      return;
    }

    setYaraLoading(true);
    setYaraMessage("");

    try {
      const response = await fetch(`${YARA_API}/rules`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          filename: yaraFilename.trim(),
          rule_content: yaraContent,
        }),
      });

      const data = await response.json();
      if (!response.ok) throw new Error(data.detail || "Unable to save YARA rule.");

      setYaraMessage(`Rule ${data.filename} saved successfully.`);
      setYaraFilename("");
      setYaraContent("");
      await fetchYaraRules();
    } catch (err) {
      setYaraMessage(err.message);
    } finally {
      setYaraLoading(false);
    }
  }

  async function deleteYaraRule(filename) {
    if (!window.confirm(`Are you sure you want to delete ${filename}?`)) return;

    setYaraLoading(true);
    setYaraMessage("");

    try {
      const response = await fetch(
        `${YARA_API}/rules/${encodeURIComponent(filename)}`,
        { method: "DELETE" }
      );

      const data = await response.json();
      if (!response.ok) throw new Error(data.detail || "Unable to delete YARA rule.");

      setYaraMessage(`Rule ${filename} deleted successfully.`);
      await fetchYaraRules();
    } catch (err) {
      setYaraMessage(err.message);
    } finally {
      setYaraLoading(false);
    }
  }

  async function scanClamavFile(event) {
    event.preventDefault();
    if (!clamavFile) {
      setClamavMessage("Please select a file to scan.");
      return;
    }
    setClamavLoading(true);
    setClamavMessage("");
    setClamavResult(null);
    try {
      const formData = new FormData();
      formData.append("file", clamavFile);
      const response = await fetch(`${API_BASE}/scan/clamav`, {
        method: "POST",
        body: formData,
      });
      const data = await response.json();
      if (!response.ok) throw new Error(data.detail || "ClamAV scanning failed.");
      setClamavResult(data);
      setClamavMessage("ClamAV scan completed successfully.");
      await fetchDashboardData();
    } catch (err) {
      setClamavMessage(err.message);
    } finally {
      setClamavLoading(false);
    }
  }

  async function scanYaraFile(event) {
    event.preventDefault();

    if (!yaraFile) {
      setYaraMessage("Please select a file to scan.");
      return;
    }

    setYaraLoading(true);
    setYaraMessage("");
    setYaraResult(null);

    try {
      const formData = new FormData();
      formData.append("file", yaraFile);

      const response = await fetch(YARA_API, {
        method: "POST",
        body: formData,
      });

      const data = await response.json();
      if (!response.ok) throw new Error(data.detail || "YARA scanning failed.");

      setYaraResult(data);
      setYaraMessage("File scanning completed successfully.");
      await fetchDashboardData();
    } catch (err) {
      setYaraMessage(err.message);
    } finally {
      setYaraLoading(false);
    }
  }

  useEffect(() => {
    fetchDashboardData();
    fetchYaraRules();
    fetchIntegrationHealth();

    if (!autoRefresh) return;

    const interval = setInterval(() => {
      fetchDashboardData();
      fetchIntegrationHealth();
    }, refreshInterval * 1000);

    return () => clearInterval(interval);
  }, [autoRefresh, refreshInterval]);

  useEffect(() => {
    if (activePage === "Incidents") {
      fetchIncidents();
    }
  }, [activePage, incidentFilter]);

  const severityCounts = metrics?.severity_counts || {};
  const reportEvents = [...events].sort((a, b) => {
  const timeA = Date.parse(a.timestamp) || 0;
  const timeB = Date.parse(b.timestamp) || 0;

  return timeB - timeA;
});
    const reportTotalEvents = metrics?.total_events || 0;

  const reportSources = Object.entries(metrics?.source_counts || {})
    .sort((a, b) => b[1] - a[1]);

  const reportSeverities = [
    { name: "Critical", value: severityCounts.critical || 0, color: "bg-red-500" },
    { name: "High", value: severityCounts.high || 0, color: "bg-orange-500" },
    { name: "Medium", value: severityCounts.medium || 0, color: "bg-yellow-500" },
    { name: "Low", value: severityCounts.low || 0, color: "bg-blue-500" },
    { name: "Info", value: severityCounts.info || 0, color: "bg-slate-500" },
  ];

  const reportTopIPs = Object.entries(
    reportEvents.reduce((counts, event) => {
      if (event.source_ip) {
        counts[event.source_ip] = (counts[event.source_ip] || 0) + 1;
      }
      return counts;
    }, {})
  )
    .sort((a, b) => b[1] - a[1])
    .slice(0, 5);

  function downloadReportsCsv() {
    const escapeCsv = (value) =>
      `"${String(value ?? "").replace(/"/g, '""')}"`;

    const rows = [
      ["MAYUR.SUS Security Report"],
      ["Generated At", new Date().toLocaleString()],
      ["Total Events", reportTotalEvents],
      [],
      ["Severity", "Count"],
      ...reportSeverities.map((item) => [item.name, item.value]),
      [],
      ["Source", "Events"],
      ...reportSources,
      [],
      ["Top Attacker IP", "Events in Latest 100"],
      ...reportTopIPs,
      [],
      ["Latest Events (maximum 100 records)"],
      ["ID", "Timestamp", "Source", "Event Type", "Severity", "Source IP", "Destination IP", "Message"],
      ...reportEvents.map((event) => [
        event.id,
        event.timestamp,
        event.source,
        event.event_type,
        event.severity,
        event.source_ip,
        event.destination_ip,
        event.message,
      ]),
    ];

    const csv = rows
      .map((row) => row.map(escapeCsv).join(","))
      .join("\n");

    const blob = new Blob(["\uFEFF" + csv], {
      type: "text/csv;charset=utf-8;",
    });

    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");

    link.href = url;
    link.download = `mayur-sus-security-report-${new Date()
      .toISOString()
      .slice(0, 10)}.csv`;

    document.body.appendChild(link);
    link.click();
    link.remove();
    URL.revokeObjectURL(url);
  }

  const notificationEvents = events.filter((event) =>
    (event.severity === "critical" && notifyCritical) ||
    (event.severity === "high" && notifyHigh)
  );

  useEffect(() => {
    const currentIds = new Set(notificationEvents.map((event) => event.id));
    const previousIds = previousAlertIdsRef.current;
    previousAlertIdsRef.current = currentIds;

    if (!previousIds || !notificationSound || !audioContextRef.current) return;

    const hasNewAlert = notificationEvents.some(
      (event) => !previousIds.has(event.id)
    );
    if (!hasNewAlert) return;

    const context = audioContextRef.current;
    if (context.state === "suspended") context.resume();

    const oscillator = context.createOscillator();
    const gain = context.createGain();
    oscillator.connect(gain);
    gain.connect(context.destination);
    oscillator.frequency.value = 880;
    gain.gain.setValueAtTime(0.08, context.currentTime);
    gain.gain.exponentialRampToValueAtTime(0.001, context.currentTime + 0.25);
    oscillator.start();
    oscillator.stop(context.currentTime + 0.25);
  }, [events, notifyCritical, notifyHigh, notificationSound]);

  const filteredEvents = events
    .filter((event) => sourceFilter === "all" || event.source === sourceFilter)
    .filter((event) => {
      const query = globalSearch.trim().toLowerCase();
      if (!query) return true;
      const searchable = [
        event.id, event.source, event.event_type, event.severity,
        event.message, event.source_ip, event.destination_ip, event.hostname
      ].join(" ").toLowerCase();
      return searchable.includes(query);
    })
    .filter((event) => {
  if (activePage !== "Alerts") return true;
  return (
    event.severity === "critical" ||
    event.severity === "high" ||
    event.event_type?.includes("ALERT") ||
    event.event_type?.includes("YARA") ||
    event.source === "snort"
  );
})
    .sort((a, b) => {
      const priority = { critical: 5, high: 4, medium: 3, low: 2, info: 1 };
      return (priority[b.severity] || 0) - (priority[a.severity] || 0);
    });

  const stats = [
    {
      title: "Total Events",
      value: metrics?.total_events ?? "--",
      detail: "Stored security events",
      icon: ShieldAlert,
    },
    {
      title: "Critical Alerts",
      value: severityCounts.critical ?? "--",
      detail: "Critical severity",
      icon: AlertTriangle,
    },
    {
      title: "High Alerts",
      value: severityCounts.high ?? "--",
      detail: "High severity",
      icon: Activity,
    },
    {
      title: "Suricata Events",
      value: metrics?.source_counts?.suricata ?? "--",
      detail: "Events detected by Suricata",
      icon: Network,
    },
    {
      title: "Snort Events",
      value: metrics?.source_counts?.snort ?? "--",
      detail: "Events detected by Snort",
      icon: Shield,
    },
  ];

  const connectionLabel = {
    checking: "Checking API...",
    connected: "Backend connected",
    disconnected: "Backend disconnected",
  }[connection];

  const connectionColor = {
    checking: "text-amber-300 border-amber-500/30 bg-amber-500/10",
    connected: "text-emerald-300 border-emerald-500/30 bg-emerald-500/10",
    disconnected: "text-red-300 border-red-500/30 bg-red-500/10",
  }[connection];

  function formatTimestamp(value) {
    if (!value) return "Unknown";
    const date = new Date(value);
    return Number.isNaN(date.getTime()) ? value : date.toLocaleString();
  }

  function navigateTo(page) {
    setActivePage(page);
    setSourceFilter("all");
  }

  function SidebarButton({ page, icon: Icon, children }) {
    const active = activePage === page;

    return (
      <button
        onClick={() => navigateTo(page)}
        className={`flex w-full items-center gap-3 rounded-lg px-4 py-3 transition ${
          active
            ? "bg-cyan-400/10 text-cyan-300"
            : "text-slate-400 hover:bg-slate-800 hover:text-cyan-400"
        }`}
      >
        <Icon size={18} />
        {children}
      </button>
    );
  }

return (
    <div className="min-h-screen bg-slate-950 text-slate-100">
      <aside className="fixed hidden h-screen w-64 border-r border-slate-800 bg-slate-950 p-6 lg:block">
        <div className="mb-10 flex items-center gap-3">
          <div className="rounded-lg bg-cyan-400/10 p-2">
            <Shield className="text-cyan-400" />
          </div>
          <div>
            <h1 className="font-bold tracking-wide">MAYUR.SUS</h1>
            <p className="text-xs text-slate-500">Security Operations</p>
          </div>
        </div>

        <p className="mb-3 text-xs uppercase tracking-widest text-slate-500">
          Workspace
        </p>

        <nav className="space-y-2">
          <SidebarButton page="Dashboard" icon={LayoutDashboard}>Dashboard</SidebarButton>
          <SidebarButton page="Alerts" icon={Activity}>Alerts</SidebarButton>
          <SidebarButton page="Incidents" icon={ShieldAlert}>Incidents</SidebarButton>
          <SidebarButton page="Network" icon={Network}>Network</SidebarButton>
          <SidebarButton page="Endpoints" icon={Server}>Endpoints</SidebarButton>
          <SidebarButton page="Honeypot" icon={Terminal}>Honeypot</SidebarButton>
          <SidebarButton page="YARA Manager" icon={Bug}>YARA Manager</SidebarButton>
          <SidebarButton page="Reports" icon={FileText}>Reports</SidebarButton>
        </nav>

        <div className="absolute bottom-6 left-6 right-6">
          <SidebarButton page="Lab Settings" icon={Settings}>
            Lab Settings
          </SidebarButton>
        </div>
      </aside>

      <main className="lg:ml-64 lg:w-[calc(100%-16rem)] min-h-screen min-w-0 overflow-x-hidden">
        <header className="relative flex items-center justify-end border-b border-slate-800 px-6 py-4 lg:px-10">
          <div className="flex items-center gap-3">
            <div className="flex items-center gap-2 rounded-lg border border-slate-700 bg-slate-950 px-3 py-2">
              <Search className="text-slate-400" size={18} />
              <input
                type="text"
                value={globalSearch}
                onChange={(e) => setGlobalSearch(e.target.value)}
                placeholder="Search events, IPs, rules..."
                className="w-48 bg-transparent text-sm text-white outline-none placeholder:text-slate-500"
              />
              {globalSearch && (
                <button
                  type="button"
                  onClick={() => setGlobalSearch("")}
                  aria-label="Clear search"
                >
                  <XCircle size={16} className="text-slate-400" />
                </button>
              )}
            </div>
            <button
              type="button"
              onClick={() => setNotificationsOpen((open) => !open)}
              className="relative rounded-lg p-2 hover:bg-slate-800"
              aria-label="Notifications"
            >
              <Bell className="text-slate-300" size={19} />
              {notificationEvents.length > 0 && (
                <span className="absolute -right-1 -top-1 flex h-4 min-w-4 items-center justify-center rounded-full bg-red-500 px-1 text-[10px] font-bold text-white">
                  {notificationEvents.length}
                </span>
              )}
            </button>
            {notificationsOpen && (
              <div className="absolute right-6 top-20 z-50 w-80 rounded-xl border border-slate-700 bg-slate-900 p-4 shadow-2xl lg:right-10">
                <div className="mb-3 flex items-center justify-between">
                  <h3 className="font-semibold text-white">Notifications</h3>
                  <span className="text-xs text-slate-400">{notificationEvents.length} alerts</span>
                </div>
                <div className="max-h-80 space-y-3 overflow-y-auto">
                  {notificationEvents.slice(0, 8).map((event) => (
                    <button
                      key={event.id}
                      type="button"
                      onClick={() => {
                        setActivePage("Alerts");
                        setNotificationsOpen(false);
                      }}
                      className="w-full rounded-lg border border-slate-800 p-3 text-left hover:bg-slate-800"
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span className="text-sm font-medium text-white">{event.event_type}</span>
                        <span className={event.severity === "critical" ? "text-xs text-red-400" : "text-xs text-orange-400"}>
                          {event.severity}
                        </span>
                      </div>
                      <p className="mt-1 text-xs text-slate-400">{event.message}</p>
                    </button>
                  ))}
                  {notificationEvents.length === 0 && (
                    <p className="py-4 text-center text-sm text-slate-400">
                      No notifications match your preferences.
                    </p>
                  )}
                </div>
              </div>
            )}
            <button
              type="button"
              onClick={() => {
                setNotificationsOpen(false);
                setLocalLabOpen((open) => !open);
              }}
              title={`Backend: ${connection}`}
              className="rounded-lg border border-slate-700 px-3 py-2 text-xs text-cyan-300 hover:bg-slate-800"
            >
              <span className={`mr-2 inline-block h-2 w-2 rounded-full ${
                connection === "connected" ? "bg-green-400" :
                connection === "disconnected" ? "bg-red-400" : "bg-yellow-400"
              }`} />
              LOCAL LAB
            </button>
            {localLabOpen && (
              <div className="absolute right-0 top-14 z-50 w-72 rounded-xl border border-slate-700 bg-slate-900 p-4 shadow-2xl">
                <div className="mb-4 flex items-center justify-between">
                  <h3 className="font-semibold text-white">Local Lab Status</h3>
                  <button
                    type="button"
                    onClick={() => setLocalLabOpen(false)}
                    className="text-slate-400 hover:text-white"
                    aria-label="Close lab status"
                  >
                    <XCircle size={17} />
                  </button>
                </div>
                <div className="space-y-3 text-sm">
                  <div className="flex justify-between gap-3">
                    <span className="text-slate-400">Backend</span>
                    <span className={connection === "connected" ? "text-green-400" : connection === "disconnected" ? "text-red-400" : "text-yellow-400"}>
                      {connection}
                    </span>
                  </div>
                  <div className="flex justify-between gap-3">
                    <span className="text-slate-400">Total events</span>
                    <span className="text-white">{events.length}</span>
                  </div>
                  <div className="flex justify-between gap-3">
                    <span className="text-slate-400">Critical alerts</span>
                    <span className="text-red-400">
                      {events.filter((event) => event.severity === "critical").length}
                    </span>
                  </div>
                  <div className="flex justify-between gap-3">
                    <span className="text-slate-400">High alerts</span>
                    <span className="text-orange-400">
                      {events.filter((event) => event.severity === "high").length}
                    </span>
                  </div>
                </div>
              </div>
            )}
          </div>
        </header>

        <div className="space-y-8 p-6 lg:p-10">
          {/* DASHBOARD */}
          {activePage === "Dashboard" && (
            <>
              <section className="rounded-2xl border border-cyan-900/60 bg-gradient-to-r from-cyan-950/50 to-slate-900 p-7">
                <p className="text-sm font-medium text-cyan-300">
                  SECURITY OPERATIONS CENTER
                </p>
                <h1 className="mt-3 text-3xl font-bold">
                  Stay Sus. Detect Threats.
                </h1>
                <p className="mt-3 max-w-2xl text-sm leading-6 text-slate-400">
                  Monitor network activity, investigate security events and
                  manage your local cybersecurity lab from one place.
                </p>

                <div className={`mt-5 inline-flex items-center gap-2 rounded-full border px-3 py-2 text-xs ${connectionColor}`}>
                  {connection === "connected" ? (
                    <CheckCircle2 size={14} />
                  ) : connection === "disconnected" ? (
                    <XCircle size={14} />
                  ) : (
                    <RefreshCw size={14} className="animate-spin" />
                  )}
                  {connectionLabel}
                </div>

                {error && <p className="mt-3 text-sm text-red-300">{error}</p>}
              </section>

              <section>
                <div className="mb-4 flex items-center justify-between gap-3">
                  <h2 className="text-lg font-semibold">Security Overview</h2>
                  <button
                    onClick={() => fetchDashboardData(true)}
                    className="flex items-center gap-2 rounded-lg border border-slate-700 px-3 py-2 text-xs text-slate-300 hover:bg-slate-800"
                  >
                    <RefreshCw size={14} /> Refresh
                  </button>
                </div>

                <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-5">
                  {stats.map((item) => <StatCard key={item.title} {...item} />)}
                </div>

                {loading && (
                  <p className="mt-3 text-xs text-slate-500">Loading dashboard data...</p>
                )}
              </section>

              <section className="grid gap-6 xl:grid-cols-2">
                <div className="rounded-xl border border-slate-800 bg-slate-900 p-5">
                  <h2 className="font-semibold">Recent Security Events</h2>

                  {filteredEvents.slice(0, 5).length === 0 ? (
                    <p className="mt-6 text-sm text-slate-500">No security events available.</p>
                  ) : (
                    <div className="mt-5 space-y-4">
                      {filteredEvents.slice(0, 5).map((event) => (
                        <div key={event.id} className="border-b border-slate-800 pb-4 last:border-0">
                          <div className="flex flex-wrap items-center justify-between gap-2">
                            <p className="text-sm font-medium text-white">{event.event_type}</p>
                            <span className={`rounded-full border px-2 py-1 text-xs ${severityStyles[event.severity] || severityStyles.info}`}>
                              {event.severity}
                            </span>
                          </div>
                          <p className="mt-2 text-sm text-slate-400">{event.message}</p>
                          <p className="mt-2 text-xs text-slate-500">Source: {event.source}</p>
                        </div>
                      ))}
                    </div>
                  )}

                  <button
                    onClick={() => navigateTo("Alerts")}
                    className="mt-5 rounded-lg border border-cyan-500/30 px-4 py-2 text-xs text-cyan-300 hover:bg-cyan-500/10"
                  >
                    View All Alerts
                  </button>
                </div>

                <div className="rounded-xl border border-slate-800 bg-slate-900 p-5">
                  <h2 className="font-semibold">Severity Distribution</h2>
                  <div className="mt-6 space-y-5">
                    {["critical", "high", "medium", "low", "info"].map((severity) => {
                      const count = severityCounts[severity] || 0;
                      const total = metrics?.total_events || 0;
                      const percentage = total > 0 ? (count / total) * 100 : 0;

                      return (
                        <div key={severity}>
                          <div className="mb-2 flex justify-between text-sm">
                            <span className="capitalize text-slate-300">{severity}</span>
                            <span className="text-slate-400">{count}</span>
                          </div>
                          <div className="h-2 overflow-hidden rounded-full bg-slate-800">
                            <div className="h-full rounded-full bg-cyan-400" style={{ width: `${percentage}%` }} />
                          </div>
                        </div>
                      );
                    })}
                  </div>

                  <div className="mt-8 border-t border-slate-800 pt-5">
                    <h3 className="text-sm font-semibold">Event Sources</h3>
                    <div className="mt-3 space-y-3">
                      {Object.entries(metrics?.source_counts || {}).map(([source, count]) => (
                        <div key={source} className="flex justify-between text-sm">
                          <span className="capitalize text-slate-300">{source}</span>
                          <span className="text-cyan-300">{count}</span>
                        </div>
                      ))}
                      {Object.keys(metrics?.source_counts || {}).length === 0 && (
                        <p className="text-xs text-slate-500">No source activity recorded.</p>
                      )}
                    </div>
                  </div>
                </div>
              </section>

              <section className="rounded-xl border border-slate-800 bg-slate-900 p-5">
                <div className="mb-5 flex items-center justify-between">
                  <h2 className="font-semibold">Detection Tool Integrations</h2>
                  <span className="text-xs text-slate-500">Integration status</span>
                </div>
                <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-3">
                  {tools.map((tool) => {
                    const health = integrationHealth.find((item) => item.name === tool.name);
                    const status = health?.status || "checking";
                    const statusLabels = {
                      connected: "Log source ready",
                      available: "Available",
                      not_configured: "Not configured",
                      unavailable: "Unavailable",
                      checking: "Checking",
                    };
                    const isReady = status === "connected" || status === "available";
                    return (
                      <div key={tool.name} className="rounded-lg border border-slate-800 bg-slate-950 p-4">
                        <div className="flex items-center justify-between gap-2">
                          <p className="text-sm font-medium">{tool.name}</p>
                          <span className={`rounded-full px-2 py-1 text-xs ${
                            isReady ? "bg-emerald-500/10 text-emerald-400" : "bg-slate-800 text-slate-400"
                          }`}>
                            {statusLabels[status] || status}
                          </span>
                        </div>
                        <p className="mt-2 text-xs text-slate-500">{tool.description}</p>
                        {health?.message && <p className="mt-1 text-xs text-slate-600">{health.message}</p>}
                      </div>
                    );
                  })}
                </div>
              </section>
            </>
          )}

          {/* ALERTS */}
          {activePage === "Alerts" && (
            <section className="rounded-xl border border-slate-800 bg-slate-900 p-5">
              <div className="mb-5 flex flex-wrap items-center justify-between gap-3">
                <div>
                  <h2 className="text-lg font-semibold">Security Alerts</h2>
                  <p className="mt-1 text-xs text-slate-500">Investigate alerts detected by your security tools</p>
                </div>
              
                <button onClick={() => fetchDashboardData(true)} disabled={loading} className="flex items-center gap-2 rounded-lg border border-slate-700 px-3 py-2 text-xs text-slate-300 hover:bg-slate-800 disabled:opacity-50">
                <RefreshCw size={14} className={loading ? "animate-spin" : ""} />
                    {loading ? "Refreshing..." : "Refresh"}
                </button>
              </div>
              <div className="mb-5 flex flex-wrap gap-2">
                {[
                  { label: "All Sources", value: "all" },
                  { label: "Suricata", value: "suricata" },
                  { label: "Snort", value: "snort" },
                  { label: "YARA", value: "yara" },
                  { label: "Cowrie", value: "cowrie" },
                ].map((filter) => (
                  <button
                    key={filter.value}
                    onClick={() => setSourceFilter(filter.value)}
                    className={`rounded-lg border px-3 py-2 text-xs ${
                      sourceFilter === filter.value
                        ? "border-cyan-500/50 bg-cyan-400/10 text-cyan-300"
                        : "border-slate-700 text-slate-400 hover:bg-slate-800"
                    }`}
                  >
                    {filter.label}
                  </button>
                ))}
              </div>

              <div className="mb-5 grid gap-3 sm:grid-cols-3">
                {[
                  { label: "Total Alerts", value: filteredEvents.length, style: "text-white" },
                  { label: "Critical Alerts", value: filteredEvents.filter((e) => e.severity === "critical").length, style: "text-red-400" },
                  { label: "High Alerts", value: filteredEvents.filter((e) => e.severity === "high").length, style: "text-orange-400" },
                ].map((item) => (
                  <div key={item.label} className="rounded-lg border border-slate-800 bg-slate-950 p-4">
                    <p className="text-xs text-slate-500">{item.label}</p>
                    <p className={`mt-2 text-2xl font-bold ${item.style}`}>{item.value}</p>
                  </div>
                ))}
              </div>

              {error && <p className="mb-4 text-sm text-red-300">{error}</p>}

              {filteredEvents.length === 0 ? (
                <div className="flex min-h-48 flex-col items-center justify-center text-center">
                  <ShieldAlert size={34} className="text-slate-600" />
                  <p className="mt-3 text-sm text-slate-400">No security alerts found</p>
                  <p className="mt-1 text-xs text-slate-600">Alerts from your configured detection sources will appear here.</p>
                </div>
              ) : (
                <div className="space-y-4">
                  {filteredEvents.map((event) => (
                    <div key={event.id} className="rounded-lg border border-slate-800 bg-slate-950 p-4">
                      <div className="flex flex-wrap items-center justify-between gap-3">
                        <div>
                          <p className="text-sm font-semibold text-white">{event.event_type}</p>
                          <p className="mt-1 text-xs text-slate-500">Event ID: {event.id}</p>
                        </div>
                        <span className={`rounded-full border px-3 py-1 text-xs ${severityStyles[event.severity] || severityStyles.info}`}>
                          {event.severity}
                        </span>
                      </div>
                      <p className="mt-3 text-sm text-slate-300">{event.message}</p>
                      <div className="mt-3 flex flex-wrap gap-x-5 gap-y-2 text-xs text-slate-500">
                        <span>Source: {event.source}</span>
                        {event.source_ip && <span>Source IP: {event.source_ip}</span>}
                        {event.destination_ip && <span>Destination IP: {event.destination_ip}</span>}
                        {event.hostname && <span>Host: {event.hostname}</span>}
                      </div>
                      <p className="mt-3 text-xs text-slate-600">{formatTimestamp(event.timestamp)}</p>
                    </div>
                  ))}
                </div>
              )}
            </section>
          )}

          {/* INCIDENT MANAGEMENT */}
          {activePage === "Incidents" && (
            <section className="space-y-6">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div>
                  <h2 className="text-2xl font-bold text-white">Incident Management</h2>
                  <p className="mt-1 text-sm text-slate-400">
                    Correlate related security alerts and investigate incidents
                  </p>
                </div>
                <div className="flex flex-wrap gap-2">
                  <button
                    onClick={() => fetchIncidents()}
                    disabled={incidentLoading}
                    className="flex items-center gap-2 rounded-lg border border-slate-700 px-4 py-2 text-sm text-slate-300 hover:bg-slate-800 disabled:opacity-50"
                  >
                    <RefreshCw size={15} className={incidentLoading ? "animate-spin" : ""} />
                    Refresh
                  </button>
                  <button
                    onClick={correlateIncidents}
                    disabled={incidentActionLoading}
                    className="flex items-center gap-2 rounded-lg bg-cyan-500 px-4 py-2 text-sm font-semibold text-slate-950 hover:bg-cyan-400 disabled:opacity-50"
                  >
                    <Activity size={15} />
                    {incidentActionLoading ? "Working..." : "Correlate Now"}
                  </button>
                </div>
              </div>

              {incidentError && (
                <div className="rounded-lg border border-red-500/30 bg-red-500/10 p-3 text-sm text-red-300">
                  {incidentError}
                </div>
              )}
              {incidentMessage && (
                <div className="rounded-lg border border-cyan-500/30 bg-cyan-500/10 p-3 text-sm text-cyan-200">
                  {incidentMessage}
                </div>
              )}

              <div className="grid gap-3 sm:grid-cols-3">
                {[
                  { label: "Open", value: incidents.filter((item) => item.status === "open").length, color: "text-cyan-300" },
                  { label: "Investigating", value: incidents.filter((item) => item.status === "investigating").length, color: "text-amber-300" },
                  { label: "Resolved", value: incidents.filter((item) => item.status === "resolved").length, color: "text-emerald-300" },
                ].map((item) => (
                  <div key={item.label} className="rounded-xl border border-slate-800 bg-slate-900 p-4">
                    <p className="text-xs text-slate-400">{item.label} Incidents</p>
                    <p className={`mt-2 text-2xl font-bold ${item.color}`}>{item.value}</p>
                  </div>
                ))}
              </div>

              <div className="grid gap-5 xl:grid-cols-2">
                <div className="rounded-xl border border-slate-800 bg-slate-900 p-5">
                  <div className="mb-4 flex flex-wrap items-center justify-between gap-3">
                    <h3 className="font-semibold text-white">Incident Queue</h3>
                    <select
                      value={incidentFilter}
                      onChange={(event) => {
                        setIncidentFilter(event.target.value);
                        fetchIncidents(event.target.value);
                      }}
                      className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-slate-300"
                    >
                      <option value="all">All statuses</option>
                      <option value="open">Open</option>
                      <option value="investigating">Investigating</option>
                      <option value="resolved">Resolved</option>
                    </select>
                  </div>

                  {incidentLoading ? (
                    <p className="py-10 text-center text-sm text-slate-400">Loading incidents...</p>
                  ) : incidents.length === 0 ? (
                    <div className="py-10 text-center">
                      <ShieldAlert size={30} className="mx-auto text-slate-600" />
                      <p className="mt-3 text-sm text-slate-300">No incidents found</p>
                      <p className="mt-1 text-xs text-slate-500">
                        Run correlation to group related high and critical alerts.
                      </p>
                    </div>
                  ) : (
                    <div className="space-y-3">
                      {incidents.map((incident) => (
                        <button
                          key={incident.id}
                          onClick={() => fetchIncidentDetails(incident.id)}
                          className={`w-full rounded-lg border p-4 text-left transition ${
                            selectedIncident?.id === incident.id
                              ? "border-cyan-500/60 bg-cyan-500/5"
                              : "border-slate-800 bg-slate-950 hover:border-slate-600"
                          }`}
                        >
                          <div className="flex flex-wrap items-center justify-between gap-2">
                            <span className="text-sm font-semibold text-white">
                              {incident.title}
                            </span>
                            <span className={`rounded-full border px-2 py-1 text-xs ${
                              severityStyles[incident.severity] || severityStyles.info
                            }`}>
                              {incident.severity}
                            </span>
                          </div>
                          <p className="mt-2 text-xs text-slate-400">{incident.description}</p>
                          <div className="mt-3 flex flex-wrap gap-x-4 gap-y-2 text-xs text-slate-500">
                            <span>IP: {incident.source_ip}</span>
                            <span>Events: {incident.event_count}</span>
                            <span>Status: {incident.status}</span>
                          </div>
                          <p className="mt-2 text-xs text-slate-600">
                            First seen: {formatTimestamp(incident.first_seen)}
                          </p>
                        </button>
                      ))}
                    </div>
                  )}
                </div>

                <div className="rounded-xl border border-slate-800 bg-slate-900 p-5">
                  <h3 className="mb-4 font-semibold text-white">Incident Details</h3>
                  {incidentDetailLoading ? (
                    <p className="py-10 text-center text-sm text-slate-400">Loading incident details...</p>
                  ) : !selectedIncident ? (
                    <p className="py-10 text-center text-sm text-slate-500">
                      Select an incident from the queue to investigate.
                    </p>
                  ) : (
                    <div className="space-y-4">
                      <div>
                        <p className="text-lg font-semibold text-white">{selectedIncident.title}</p>
                        <p className="mt-2 text-sm text-slate-400">{selectedIncident.description}</p>
                      </div>
                      <div className="grid grid-cols-2 gap-3 text-xs">
                        <div className="rounded-lg bg-slate-950 p-3">
                          <p className="text-slate-500">Source IP</p>
                          <p className="mt-1 text-slate-200">{selectedIncident.source_ip}</p>
                        </div>
                        <div className="rounded-lg bg-slate-950 p-3">
                          <p className="text-slate-500">Linked Events</p>
                          <p className="mt-1 text-slate-200">{selectedIncident.event_count}</p>
                        </div>
                        <div className="rounded-lg bg-slate-950 p-3">
                          <p className="text-slate-500">First Seen</p>
                          <p className="mt-1 text-slate-200">{formatTimestamp(selectedIncident.first_seen)}</p>
                        </div>
                        <div className="rounded-lg bg-slate-950 p-3">
                          <p className="text-slate-500">Last Seen</p>
                          <p className="mt-1 text-slate-200">{formatTimestamp(selectedIncident.last_seen)}</p>
                        </div>
                      </div>

                      <div>
                        <label className="mb-2 block text-xs text-slate-400">Update Incident Status</label>
                        <select
                          value={selectedIncident.status}
                          disabled={incidentActionLoading}
                          onChange={(event) => changeIncidentStatus(event.target.value)}
                          className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-200 disabled:opacity-50"
                        >
                          <option value="open">Open</option>
                          <option value="investigating">Investigating</option>
                          <option value="resolved">Resolved</option>
                        </select>
                      </div>

                      <div>
                        <h4 className="mb-3 text-sm font-semibold text-white">
                          Linked Security Events
                        </h4>
                        {!selectedIncident.events?.length ? (
                          <p className="text-xs text-slate-500">No linked events.</p>
                        ) : (
                          <div className="max-h-80 space-y-3 overflow-y-auto">
                            {selectedIncident.events.map((event) => (
                              <div key={event.id} className="rounded-lg border border-slate-800 bg-slate-950 p-3">
                                <div className="flex flex-wrap items-center justify-between gap-2">
                                  <span className="text-sm font-medium text-slate-200">{event.event_type}</span>
                                  <span className={`rounded-full border px-2 py-1 text-xs ${
                                    severityStyles[event.severity] || severityStyles.info
                                  }`}>
                                    {event.severity}
                                  </span>
                                </div>
                                <p className="mt-2 text-xs text-slate-400">{event.message}</p>
                                <div className="mt-2 flex flex-wrap gap-3 text-xs text-slate-500">
                                  <span>Event #{event.id}</span>
                                  <span>Source: {event.source}</span>
                                  <span>{formatTimestamp(event.timestamp)}</span>
                                </div>
                              </div>
                            ))}
                          </div>
                        )}
                      </div>
                    </div>
                  )}
                </div>
              </div>
            </section>
          )}

          {/* YARA MANAGER */}
          {activePage === "YARA Manager" && (
            <section className="space-y-6 rounded-xl border border-cyan-900/50 bg-slate-900 p-5">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div className="flex items-center gap-3">
                  <div className="rounded-lg bg-cyan-400/10 p-3">
                    <Bug className="text-cyan-400" size={22} />
                  </div>
                  <div>
                    <h2 className="text-lg font-semibold">YARA Rule Manager</h2>
                    <p className="text-xs text-slate-500">Manage detection rules and scan suspicious files</p>
                  </div>
                </div>
                <button onClick={fetchYaraRules} disabled={yaraLoading} className="flex items-center gap-2 rounded-lg border border-slate-700 px-3 py-2 text-xs text-slate-300 hover:bg-slate-800 disabled:opacity-50">
                  <RefreshCw size={14} /> Refresh Rules
                </button>
              </div>

              {yaraMessage && (
                <div className="rounded-lg border border-cyan-900/50 bg-cyan-950/30 p-3 text-sm text-cyan-200">{yaraMessage}</div>
              )}

              <div className="rounded-lg border border-slate-800 bg-slate-950 p-4">
                <div className="mb-4 flex items-center justify-between">
                  <h3 className="font-semibold">Custom YARA Rules</h3>
                  <span className="rounded-full bg-cyan-400/10 px-3 py-1 text-xs text-cyan-300">{yaraRules.length} Rules</span>
                </div>
                {yaraRules.length === 0 ? (
                  <p className="py-6 text-center text-sm text-slate-500">No custom YARA rules found.</p>
                ) : (
                  <div className="space-y-3">
                    {yaraRules.map((rule) => (
                      <div key={rule.filename} className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-slate-800 bg-slate-900 p-3">
                        <div className="flex items-center gap-3">
                          <FileText size={18} className="text-cyan-400" />
                          <div>
                            <p className="text-sm font-medium text-white">{rule.rule_name}</p>
                            <p className="text-xs text-slate-500">{rule.filename} · {rule.size_bytes} bytes</p>
                          </div>
                        </div>
                        <button onClick={() => deleteYaraRule(rule.filename)} disabled={yaraLoading} className="flex items-center gap-2 rounded-lg border border-red-500/30 px-3 py-2 text-xs text-red-400 hover:bg-red-500/10 disabled:opacity-50">
                          <Trash2 size={14} /> Delete
                        </button>
                      </div>
                    ))}
                  </div>
                )}
              </div>

              <div className="rounded-lg border border-slate-800 bg-slate-950 p-4">
                <div className="mb-4 flex items-center gap-2">
                  <Plus size={18} className="text-cyan-400" />
                  <h3 className="font-semibold">Add Custom Rule</h3>
                </div>
                <form onSubmit={saveYaraRule} className="space-y-4">
                  <div>
                    <label className="mb-2 block text-xs font-medium text-slate-400">Rule Filename</label>
                    <input type="text" value={yaraFilename} onChange={(e) => setYaraFilename(e.target.value)} placeholder="suspicious_powershell.yar" className="w-full rounded-lg border border-slate-700 bg-slate-900 px-3 py-3 text-sm text-white outline-none focus:border-cyan-500" required />
                  </div>
                  <div>
                    <label className="mb-2 block text-xs font-medium text-slate-400">YARA Rule Content</label>
                    <textarea value={yaraContent} onChange={(e) => setYaraContent(e.target.value)} placeholder={`rule Suspicious_File {\n    strings:\n        $a = "suspicious content"\n    condition:\n        $a\n}`} rows={9} className="w-full rounded-lg border border-slate-700 bg-slate-900 p-3 font-mono text-sm text-cyan-100 outline-none focus:border-cyan-500" required />
                  </div>
                  <button type="submit" disabled={yaraLoading} className="flex items-center gap-2 rounded-lg bg-cyan-500 px-4 py-2.5 text-sm font-semibold text-slate-950 hover:bg-cyan-400 disabled:opacity-50">
                    <Plus size={16} /> {yaraLoading ? "Saving..." : "Save YARA Rule"}
                  </button>
                </form>
              </div>

              <div className="rounded-lg border border-slate-800 bg-slate-950 p-4">
                <div className="mb-4 flex items-center gap-2">
                  <Upload size={18} className="text-cyan-400" />
                  <h3 className="font-semibold">YARA File Scanner</h3>
                </div>
                <form onSubmit={scanYaraFile} className="space-y-4">
                  <div>
                    <label className="mb-2 block text-xs font-medium text-slate-400">Select file to scan</label>
                    <input type="file" onChange={(e) => { setYaraFile(e.target.files?.[0] || null); setYaraResult(null); }} className="block w-full rounded-lg border border-slate-700 bg-slate-900 p-3 text-sm text-slate-300 file:mr-4 file:rounded-md file:border-0 file:bg-cyan-400/10 file:px-3 file:py-2 file:text-xs file:font-semibold file:text-cyan-300" />
                    <p className="mt-2 text-xs text-slate-500">Maximum upload size: 900 KB</p>
                  </div>
                  <button type="submit" disabled={yaraLoading || !yaraFile} className="flex items-center gap-2 rounded-lg bg-emerald-500 px-4 py-2.5 text-sm font-semibold text-slate-950 hover:bg-emerald-400 disabled:cursor-not-allowed disabled:opacity-50">
                    <Search size={16} /> {yaraLoading ? "Scanning..." : "Scan File"}
                  </button>
                </form>

                {yaraResult && (
                  <div className="mt-5 rounded-lg border border-slate-700 bg-slate-900 p-4">
                    <div className="flex items-center justify-between gap-2">
                      <h4 className="font-semibold">Scan Results</h4>
                      <span className={`rounded-full px-3 py-1 text-xs ${yaraResult.matches > 0 ? "bg-red-500/15 text-red-400" : "bg-emerald-500/15 text-emerald-400"}`}>
                        {yaraResult.matches > 0 ? "Match Found" : "No Match"}
                      </span>
                    </div>
                    <div className="mt-4 grid gap-3 sm:grid-cols-3">
                      <div><p className="text-xs text-slate-500">Filename</p><p className="mt-1 break-all text-sm text-white">{yaraResult.filename || yaraResult.file}</p></div>
                      <div><p className="text-xs text-slate-500">Matches</p><p className="mt-1 text-lg font-bold text-cyan-300">{yaraResult.matches}</p></div>
                      <div><p className="text-xs text-slate-500">Stored Events</p><p className="mt-1 text-lg font-bold text-cyan-300">{yaraResult.stored}</p></div>
                    </div>
                    <div className="mt-4">
                      <p className="mb-2 text-xs font-medium text-slate-400">Detection Details</p>
                      {yaraResult.results?.length > 0 ? (
                        <div className="space-y-2">
                          {yaraResult.results.map((result, index) => (
                            <div key={`${result.rule}-${index}`} className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-red-500/20 bg-red-500/5 p-3">
                              <span className="text-sm text-red-300">{result.rule}</span>
                              <span className="text-xs text-slate-400">{result.stored ? "Event stored" : "Already recorded"}</span>
                            </div>
                          ))}
                        </div>
                      ) : <p className="text-sm text-emerald-400">No YARA rules matched this file.</p>}
                    </div>
                    <div className="mt-4 break-all text-xs text-slate-500">SHA256: {yaraResult.sha256}</div>
                  </div>
                )}
              </div>
              <div className="rounded-lg border border-orange-900/50 bg-slate-950 p-4">
                <div className="mb-4 flex items-center gap-2">
                  <ShieldAlert size={18} className="text-orange-400" />
                  <h3 className="font-semibold">ClamAV Antivirus Scanner</h3>
                </div>
                <form onSubmit={scanClamavFile} className="space-y-4">
                  <input type="file" onChange={(e) => { setClamavFile(e.target.files?.[0] || null); setClamavResult(null); setClamavMessage(""); }} className="block w-full rounded-lg border border-slate-700 bg-slate-900 p-3 text-sm text-slate-300" />
                  <p className="text-xs text-slate-500">Maximum upload size: 900 KB</p>
                  <button type="submit" disabled={clamavLoading || !clamavFile} className="rounded-lg bg-orange-500 px-4 py-2.5 text-sm font-semibold text-slate-950 disabled:opacity-50">
                    {clamavLoading ? "Scanning..." : "Scan with ClamAV"}
                  </button>
                </form>
                {clamavMessage && <p className="mt-3 text-sm text-slate-300">{clamavMessage}</p>}
                {clamavResult && (
                  <div className="mt-4 rounded-lg border border-slate-700 bg-slate-900 p-4">
                    <h4 className="font-semibold">ClamAV Scan Results</h4>
                    <p className="mt-2 text-sm">File: {clamavResult.filename}</p>
                    <p className="mt-2 text-sm">Result: {clamavResult.scan_status === "infected" ? "Threat Detected" : "Clean"}</p>
                    <p className="mt-2 break-all text-sm">Signature: {clamavResult.signature || "None"}</p>
                    <p className="mt-2 text-sm">Event stored: {clamavResult.stored ? "Yes" : "No"}</p>
                    <p className="mt-3 break-all text-xs text-slate-500">SHA256: {clamavResult.sha256}</p>
                  </div>
                )}
              </div>
            </section>
          )}

          {/* NETWORK */}
          {activePage === "Network" && (() => {
            const networkEvents = events.filter((event) =>
              event.source === "suricata" &&
              (event.source_ip || event.destination_ip || event.raw_event?.proto || event.raw_event?.app_proto)
            );

            const uniqueIPs = new Set(networkEvents.flatMap((event) => [
              event.source_ip,
              event.destination_ip,
            ]).filter(Boolean));

            const protocols = networkEvents.reduce((acc, event) => {
              const protocol = event.raw_event?.proto || "Unknown";
              acc[protocol] = (acc[protocol] || 0) + 1;
              return acc;
            }, {});

            const httpEvents = networkEvents.filter((event) => event.raw_event?.app_proto === "http");

            const totalBytes = networkEvents.reduce((sum, event) => {
              const flow = event.raw_event?.flow;
              return sum + (flow?.bytes_toserver || 0) + (flow?.bytes_toclient || 0);
            }, 0);

            const formatBytes = (bytes) => {
              if (bytes < 1024) return `${bytes} B`;
              if (bytes < 1048576) return `${(bytes / 1024).toFixed(2)} KB`;
              return `${(bytes / 1048576).toFixed(2)} MB`;
            };

            return (
              <div className="space-y-6">
                <div>
                  <p className="text-xs font-semibold tracking-widest text-cyan-400">NETWORK MONITORING</p>
                  <h2 className="mt-2 text-2xl font-bold text-white">Network Overview</h2>
                  <p className="mt-1 text-sm text-slate-400">Live view of recorded Suricata network activity.</p>
                </div>

                <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
                  <StatCard title="Network Events" value={networkEvents.length} detail="Recorded Suricata events" icon={Network} />
                  <StatCard title="Unique IP Addresses" value={uniqueIPs.size} detail="Observed addresses" icon={Activity} />
                  <StatCard title="HTTP Events" value={httpEvents.length} detail="Recorded HTTP events" icon={Server} />
                  <StatCard title="Recorded Flow Bytes" value={formatBytes(totalBytes)} detail="Bytes in recorded flows" icon={Shield} />
                </div>

                <div className="grid grid-cols-1 gap-6 lg:grid-cols-3">
                  <div className="rounded-xl border border-slate-800 bg-slate-900 p-5">
                    <h3 className="font-semibold text-white">Protocol Distribution</h3>
                    <div className="mt-4 space-y-4">
                      {Object.entries(protocols).length === 0 ? (
                        <p className="text-sm text-slate-500">No protocol data available.</p>
                      ) : Object.entries(protocols).map(([protocol, count]) => (
                        <div key={protocol}>
                          <div className="mb-2 flex justify-between text-sm">
                            <span className="text-slate-300">{protocol}</span>
                            <span className="text-cyan-400">{count}</span>
                          </div>
                          <div className="h-2 overflow-hidden rounded-full bg-slate-800">
                            <div className="h-full rounded-full bg-cyan-400" style={{ width: `${(count / networkEvents.length) * 100}%` }} />
                          </div>
                        </div>
                      ))}
                    </div>
                  </div>

                  <div className="rounded-xl border border-slate-800 bg-slate-900 p-5 lg:col-span-2">
                    <h3 className="font-semibold text-white">Recent Network Activity</h3>
                    <div className="mt-4 space-y-3">
                      {networkEvents.slice(0, 6).map((event) => (
                        <div key={event.id} className="rounded-lg border border-slate-800 bg-slate-950 p-3">
                          <div className="flex flex-wrap items-center justify-between gap-2">
                            <span className="text-sm font-semibold text-cyan-400">{event.event_type}</span>
                            <span className="text-xs text-slate-500">#{event.id}</span>
                          </div>
                          <p className="mt-2 break-all text-sm text-slate-300">
                            {event.source_ip || "Unknown"} <span className="text-cyan-500">→</span> {event.destination_ip || "Unknown"}
                          </p>
                          <div className="mt-2 flex flex-wrap gap-3 text-xs text-slate-500">
                            <span>Protocol: {event.raw_event?.proto || "N/A"}</span>
                            <span>Application: {event.raw_event?.app_proto || "N/A"}</span>
                            <span>Port: {event.raw_event?.dest_port || "N/A"}</span>
                          </div>
                          <p className="mt-2 text-xs text-slate-600">{formatTimestamp(event.timestamp)}</p>
                        </div>
                      ))}
                      {networkEvents.length === 0 && <p className="py-8 text-center text-sm text-slate-500">No network events found. Generate or ingest Suricata traffic to see activity.</p>}
                    </div>
                  </div>
                </div>

                <div className="rounded-xl border border-slate-800 bg-slate-900 p-5">
                  <h3 className="font-semibold text-white">Network IP Addresses</h3>
                  <div className="mt-4 flex flex-wrap gap-2">
                    {[...uniqueIPs].map((ip) => (
                      <span key={ip} className="rounded-lg border border-cyan-500/20 bg-cyan-500/10 px-3 py-2 font-mono text-sm text-cyan-300">{ip}</span>
                    ))}
                    {uniqueIPs.size === 0 && <p className="text-sm text-slate-500">No IP addresses available.</p>}
                  </div>
                </div>
                <p className="text-xs text-slate-600">Showing recorded data from the latest 100 backend events. Dashboard refreshes automatically every 10 seconds.</p>
              </div>
            );
          })()}

          {/* ENDPOINTS */}
          {activePage === "Endpoints" && (() => {
            const endpointMap = new Map();

            events.forEach((event) => {
              [event.source_ip, event.destination_ip].filter(Boolean).forEach((ip) => {
                if (!endpointMap.has(ip)) {
                  endpointMap.set(ip, {
                    ip,
                    hostname: event.hostname || "Unknown",
                    totalEvents: 0,
                    alerts: 0,
                    critical: 0,
                    high: 0,
                    lastActivity: event.timestamp,
                    sources: new Set(),
                  });
                }

                const endpoint = endpointMap.get(ip);
                endpoint.totalEvents += 1;
                if (event.hostname) endpoint.hostname = event.hostname;

                if (event.event_type?.includes("ALERT") || event.event_type?.includes("YARA")) endpoint.alerts += 1;
                if (event.severity === "critical") endpoint.critical += 1;
                if (event.severity === "high") endpoint.high += 1;

                if (event.timestamp && (!endpoint.lastActivity || new Date(event.timestamp) > new Date(endpoint.lastActivity))) {
                  endpoint.lastActivity = event.timestamp;
                }
                if (event.source) endpoint.sources.add(event.source);
              });
            });

            const endpoints = [...endpointMap.values()].sort(
              (a, b) => (b.critical * 5 + b.high * 3 + b.alerts) - (a.critical * 5 + a.high * 3 + a.alerts) || b.totalEvents - a.totalEvents
            );

            const criticalEndpoints = endpoints.filter((endpoint) => endpoint.critical > 0).length;
            const activeSources = new Set(endpoints.flatMap((endpoint) => [...endpoint.sources]));

            return (
              <div className="space-y-6">
                <div>
                  <p className="text-xs font-semibold tracking-widest text-cyan-400">ENDPOINT SECURITY MONITORING</p>
                  <h2 className="mt-2 text-2xl font-bold text-white">Endpoint Overview</h2>
                  <p className="mt-1 text-sm text-slate-400">Discover IP-based endpoints and monitor their recorded security activity.</p>
                </div>

                <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
                  <StatCard title="Discovered Endpoints" value={endpoints.length} detail="Observed IP addresses" icon={Server} />
                  <StatCard title="Recorded Events" value={endpoints.reduce((sum, e) => sum + e.totalEvents, 0)} detail="Endpoint-associated events" icon={Activity} />
                  <StatCard title="Critical Endpoints" value={criticalEndpoints} detail="Endpoints with critical events" icon={ShieldAlert} />
                  <StatCard title="Connected Event Sources" value={activeSources.size} detail="Observed data sources" icon={Network} />
                </div>

                <div className="rounded-xl border border-slate-800 bg-slate-900 p-5">
                  <div className="flex flex-wrap items-center justify-between gap-3">
                    <div>
                      <h3 className="font-semibold text-white">osquery Query Console</h3>
                      <p className="mt-1 text-xs text-slate-500">Run read-only endpoint queries and collect system snapshots</p>
                      <div className="mt-4 flex flex-wrap gap-3">
                        <select value={osqueryName} onChange={(event) => setOsqueryName(event.target.value)} className="min-w-[200px] rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white">
                          <option value="os_version">OS Version</option>
                          <option value="system_info">System Information</option>
                          <option value="users">User Accounts</option>
                          <option value="processes">Running Processes</option>
                          <option value="listening_ports">Listening Ports</option>
                          <option value="launchd">LaunchDaemons & Agents</option>
                          <option value="installed_apps">Installed Applications</option>
                        </select>
                        <button onClick={runOsquery} disabled={osqueryLoading} className="rounded-lg bg-cyan-500 px-4 py-2 text-sm font-semibold text-slate-950 hover:bg-cyan-400 disabled:opacity-50">
                          {osqueryLoading ? "Running..." : "Run Query"}
                        </button>
                      </div>
                      {osqueryMessage && <p className="mt-4 text-sm text-cyan-300">{osqueryMessage}</p>}
                      {osqueryResult && <div className="mt-4 rounded-lg border border-slate-800 bg-slate-950 p-4 text-sm text-slate-300">
                        <p>Query: <span className="font-mono text-cyan-300">{osqueryResult.query}</span></p>
                        <p className="mt-2">Result rows: {osqueryResult.results_count}</p>
                        <p className="mt-1">New events stored: {osqueryResult.events_stored}</p>
                        <p className="mt-3 text-xs text-slate-500">Collected event details are available in the Alerts page.</p>
                      </div>}
                      <div className="my-5 border-t border-slate-800" />
                      <div className="mb-4 flex flex-wrap items-center justify-between gap-3">
                        <div>
                          <h3 className="font-semibold text-white">osquery Host Inventory</h3>
                          <p className="mt-1 text-xs text-slate-500">Saved endpoint snapshots from osquery</p>
                        </div>
                        <div className="flex flex-wrap gap-2">
                          <select value={inventoryQuery} onChange={(event) => setInventoryQuery(event.target.value)} className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white">
                            <option value="installed_apps">Installed Applications</option>
                            <option value="os_version">OS Version</option>
                            <option value="system_info">System Information</option>
                            <option value="users">User Accounts</option>
                            <option value="processes">Running Processes</option>
                            <option value="listening_ports">Listening Ports</option>
                            <option value="launchd">LaunchDaemons & Agents</option>
                          </select>
                          <button onClick={() => loadOsqueryInventory(0)} disabled={inventoryLoading} className="rounded-lg bg-cyan-500 px-4 py-2 text-sm font-semibold text-slate-950 hover:bg-cyan-400 disabled:opacity-50">{inventoryLoading ? "Loading..." : "Load Inventory"}</button>
                        </div>
                      </div>
                      <div className="mb-4 grid grid-cols-2 gap-3 lg:grid-cols-4">
                        <div className="rounded-lg border border-slate-800 bg-slate-950 p-4"><p className="text-xs text-slate-500">Total Records</p><p className="mt-2 text-2xl font-bold text-white">{inventoryTotal}</p></div>
                        <div className="rounded-lg border border-slate-800 bg-slate-950 p-4"><p className="text-xs text-slate-500">Unique Applications</p><p className="mt-2 text-2xl font-bold text-cyan-300">{new Set(inventoryData.map((item) => item.result?.bundle_identifier || item.result?.name).filter(Boolean)).size}</p></div>
                        <div className="rounded-lg border border-slate-800 bg-slate-950 p-4"><p className="text-xs text-slate-500">Matching Results</p><p className="mt-2 text-2xl font-bold text-white">{filteredInventory.length}</p></div>
                        <div className="rounded-lg border border-slate-800 bg-slate-950 p-4"><p className="text-xs text-slate-500">Duplicate Applications</p><p className="mt-2 text-2xl font-bold text-amber-400">{inventoryQuery === "installed_apps" ? duplicateApplications : "—"}</p></div>
                        <div className="rounded-lg border border-slate-800 bg-slate-950 p-4"><p className="text-xs text-slate-500">Hosts</p><p className="mt-2 text-2xl font-bold text-green-400">{new Set(inventoryData.map((item) => item.hostname).filter(Boolean)).size}</p></div>
                      </div>
                      <div className="mb-3 flex flex-wrap items-center justify-between gap-3">
                        <input type="date" value={inventoryDateFrom} onChange={(event) => setInventoryDateFrom(event.target.value)} aria-label="From date" className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white" />
                        <input type="date" value={inventoryDateTo} onChange={(event) => setInventoryDateTo(event.target.value)} aria-label="To date" className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white" />
                        <button onClick={exportInventoryCsv} disabled={!inventoryData.length} className="rounded-lg border border-cyan-700 px-4 py-2 text-sm font-semibold text-cyan-300 hover:bg-cyan-950 disabled:opacity-50">Export CSV</button>
                        <input type="text" value={inventorySearch} onChange={(event) => setInventorySearch(event.target.value)} placeholder="Search applications, bundle ID, version, path..." className="w-full max-w-md rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white placeholder:text-slate-500" />
                        <span className="text-xs text-slate-400">{filteredInventory.length} matching records</span>
                      </div>
                      <div className="mb-5 w-full max-w-full overflow-x-auto rounded-lg border border-slate-800 bg-slate-950">
                        <table className="w-full min-w-[1100px] bg-slate-950 text-left text-sm">
                          <thead><tr className="border-b border-slate-800 text-xs text-slate-500"><th className="px-3 py-3">Hostname</th><th className="px-3 py-3">Query</th><th className="px-3 py-3">Timestamp</th>{inventoryQuery === "installed_apps" ? <><th className="px-3 py-3">Application</th><th className="px-3 py-3">Version</th><th className="px-3 py-3">Bundle ID</th><th className="px-3 py-3">Path</th></> : <th className="px-3 py-3">Result</th>}</tr></thead>
                          <tbody>
                            {filteredInventory.map((item) => (
                              <tr key={item.id} className="border-b border-slate-800/70 text-slate-300">
                                <td className="px-3 py-3">{item.hostname || "—"}</td>
                                <td className="px-3 py-3 font-mono text-cyan-300">{item.query || "—"}</td>
                                <td className="px-3 py-3 text-xs">{item.timestamp || "—"}</td>
                                {inventoryQuery === "installed_apps" ? <>
                                  <td className="px-3 py-3 font-medium text-white">{item.result?.name || "—"}</td>
                                  <td className="px-3 py-3">{item.result?.bundle_short_version || item.result?.bundle_version || "—"}</td>
                                  <td className="px-3 py-3 font-mono text-xs">{item.result?.bundle_identifier || "—"}</td>
                                  <td className="w-[240px] max-w-[240px] px-3 py-2 font-mono text-xs"><div className="block max-w-[240px] truncate whitespace-nowrap" title={item.result?.path || "—"}>{item.result?.path || "—"}</div></td>
                                </> : <td className="max-w-[420px] px-3 py-3"><pre className="whitespace-pre-wrap break-all text-xs">{JSON.stringify(item.result, null, 2)}</pre></td>}
                              </tr>
                            ))}
                            {inventoryData.length === 0 && <tr><td colSpan={inventoryQuery === "installed_apps" ? 7 : 4} className="px-3 py-6 text-center text-slate-500">No inventory loaded. Select a query and click Load Inventory.</td></tr>}
                          </tbody>
                        </table>
                      </div>
                      <div className="mb-5 flex flex-wrap items-center justify-between gap-3">
                        <p className="text-sm text-slate-400">
                          Showing {inventoryTotal === 0 ? 0 : inventoryOffset + 1}–{Math.min(inventoryOffset + inventoryData.length, inventoryTotal)} of {inventoryTotal} records
                        </p>
                        <div className="flex gap-2">
                          <button
                            onClick={() => loadOsqueryInventory(Math.max(0, inventoryOffset - 50))}
                            disabled={inventoryLoading || inventoryOffset === 0}
                            className="rounded-lg border border-slate-700 px-4 py-2 text-sm text-slate-300 hover:bg-slate-800 disabled:opacity-40"
                          >
                            Previous
                          </button>
                          <button
                            onClick={() => loadOsqueryInventory(inventoryOffset + 50)}
                            disabled={inventoryLoading || inventoryOffset + inventoryData.length >= inventoryTotal}
                            className="rounded-lg border border-cyan-700 px-4 py-2 text-sm text-cyan-300 hover:bg-cyan-950 disabled:opacity-40"
                          >
                            Next
                          </button>
                        </div>
                      </div>
                      <div className="my-5 border-t border-slate-800" />
                      <h3 className="font-semibold text-white">Endpoint Inventory</h3>
                      <p className="mt-1 text-xs text-slate-500">IP addresses discovered from the latest 100 backend events</p>
                    </div>
                    <span className="rounded-lg bg-cyan-500/10 px-3 py-2 text-xs text-cyan-300">{endpoints.length} endpoints</span>
                  </div>

                  <div className="mt-5 overflow-x-auto">
                    <table className="w-full min-w-[750px] text-left text-sm">
                      <thead>
                        <tr className="border-b border-slate-800 text-xs text-slate-500">
                          <th className="px-3 py-3">Endpoint IP</th>
                          <th className="px-3 py-3">Hostname</th>
                          <th className="px-3 py-3">Events</th>
                          <th className="px-3 py-3">Alerts</th>
                          <th className="px-3 py-3">Risk</th>
                          <th className="px-3 py-3">Last Activity</th>
                        </tr>
                      </thead>
                      <tbody>
                        {endpoints.map((endpoint) => {
                          const risk = endpoint.critical > 0 ? "Critical" : endpoint.high > 0 ? "High" : endpoint.alerts > 0 ? "Medium" : "Normal";
                          const riskStyle = risk === "Critical" ? "text-red-400 bg-red-400/10" : risk === "High" ? "text-orange-400 bg-orange-400/10" : risk === "Medium" ? "text-yellow-400 bg-yellow-400/10" : "text-green-400 bg-green-400/10";

                          return (
                            <tr key={endpoint.ip} className="border-b border-slate-800/70 hover:bg-slate-800/40">
                              <td className="px-3 py-4 font-mono text-cyan-300">{endpoint.ip}</td>
                              <td className="px-3 py-4 text-slate-300">{endpoint.hostname}</td>
                              <td className="px-3 py-4 text-slate-300">{endpoint.totalEvents}</td>
                              <td className="px-3 py-4 text-slate-300">{endpoint.alerts}</td>
                              <td className="px-3 py-4"><span className={`rounded-full px-3 py-1 text-xs ${riskStyle}`}>{risk}</span></td>
                              <td className="px-3 py-4 text-xs text-slate-500">{formatTimestamp(endpoint.lastActivity)}</td>
                            </tr>
                          );
                        })}
                      </tbody>
                    </table>
                    {endpoints.length === 0 && <p className="py-10 text-center text-sm text-slate-500">No endpoints discovered yet. Ingest network events to populate the inventory.</p>}
                  </div>
                </div>

                <div className="rounded-xl border border-slate-800 bg-slate-900 p-5">
                  <h3 className="font-semibold text-white">Endpoint Event Sources</h3>
                  <div className="mt-4 flex flex-wrap gap-2">
                    {[...activeSources].map((source) => (
                      <span key={source} className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-300">{source}</span>
                    ))}
                    {activeSources.size === 0 && <p className="text-sm text-slate-500">No event sources available.</p>}
                  </div>
                </div>
                <p className="text-xs text-slate-600">Endpoint discovery is based on observed source and destination IP addresses. It does not represent a live device inventory or active device health check.</p>
              </div>
            );
          })()}

          {/* HONEYPOT */}
          {activePage === "Honeypot" && (() => {
            const cowrieEvents = events
              .filter((event) => event.source === "cowrie")
              .sort((a, b) => new Date(b.timestamp || 0) - new Date(a.timestamp || 0));

            const attackers = new Set(
              cowrieEvents.map((event) => event.source_ip).filter(Boolean)
            );

            const failedLogins = cowrieEvents.filter((event) =>
              event.event_type?.includes("LOGIN_FAILED")
            );

            const successfulLogins = cowrieEvents.filter((event) =>
              event.event_type?.includes("LOGIN_SUCCESS")
            );

            const commands = cowrieEvents.filter((event) =>
              event.event_type?.includes("COMMAND_INPUT")
            );

            const sessions = cowrieEvents.filter((event) =>
              event.event_type?.includes("SESSION_CONNECT")
            );

            const criticalEvents = cowrieEvents.filter((event) =>
              event.severity === "critical" || event.severity === "high"
            );

            const eventTypes = cowrieEvents.reduce((acc, event) => {
              const type = event.event_type || "Unknown";
              acc[type] = (acc[type] || 0) + 1;
              return acc;
            }, {});

            const latestEvent = cowrieEvents[0];

            return (
              <div className="space-y-6">
                <div className="flex flex-wrap items-start justify-between gap-4">
                  <div>
                    <p className="text-xs font-semibold tracking-widest text-cyan-400">
                      SSH THREAT INTELLIGENCE
                    </p>
                    <h2 className="mt-2 text-2xl font-bold text-white">
                      Cowrie Honeypot Monitoring
                    </h2>
                    <p className="mt-1 text-sm text-slate-400">
                      Monitor attacker activity, SSH login attempts, commands and honeypot sessions.
                    </p>
                  </div>

                  <button
                    onClick={() => fetchDashboardData(true)}
                    className="flex items-center gap-2 rounded-lg border border-slate-700 px-3 py-2 text-xs text-slate-300 hover:bg-slate-800"
                  >
                    <RefreshCw size={14} /> Refresh
                  </button>
                </div>

                <div className={`flex flex-wrap items-center justify-between gap-4 rounded-xl border p-5 ${
                  cowrieEvents.length > 0
                    ? "border-emerald-500/30 bg-emerald-500/5"
                    : "border-amber-500/30 bg-amber-500/5"
                }`}>
                  <div className="flex items-center gap-3">
                    <div className="rounded-lg bg-slate-900 p-3">
                      <Terminal size={23} className={cowrieEvents.length > 0 ? "text-emerald-400" : "text-amber-400"} />
                    </div>
                    <div>
                      <h3 className="font-semibold text-white">Cowrie Integration</h3>
                      <p className="mt-1 text-xs text-slate-400">
                        {cowrieEvents.length > 0
                          ? "Cowrie events have been received by the backend."
                          : "No Cowrie events have been received yet."}
                      </p>
                    </div>
                  </div>

                  <span className={`rounded-full border px-3 py-2 text-xs ${
                    cowrieEvents.length > 0
                      ? "border-emerald-500/30 bg-emerald-500/10 text-emerald-300"
                      : "border-amber-500/30 bg-amber-500/10 text-amber-300"
                  }`}>
                    {cowrieEvents.length > 0 ? "Events detected" : "Not connected / No events"}
                  </span>
                </div>

                <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
                  <StatCard
                    title="Total Honeypot Events"
                    value={cowrieEvents.length}
                    detail="Cowrie events in latest 100 records"
                    icon={Activity}
                  />
                  <StatCard
                    title="Unique Attacker IPs"
                    value={attackers.size}
                    detail="Distinct observed source IPs"
                    icon={Globe}
                  />
                  <StatCard
                    title="Failed SSH Logins"
                    value={failedLogins.length}
                    detail="Recorded authentication failures"
                    icon={Lock}
                  />
                  <StatCard
                    title="Successful Logins"
                    value={successfulLogins.length}
                    detail="Recorded successful authentications"
                    icon={CheckCircle2}
                  />
                </div>

                <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
                  <StatCard
                    title="Commands Captured"
                    value={commands.length}
                    detail="Recorded command input events"
                    icon={Command}
                  />
                  <StatCard
                    title="Session Connections"
                    value={sessions.length}
                    detail="Recorded session connections"
                    icon={Wifi}
                  />
                  <StatCard
                    title="High / Critical Events"
                    value={criticalEvents.length}
                    detail="Higher severity Cowrie events"
                    icon={ShieldAlert}
                  />
                  <StatCard
                    title="Event Types"
                    value={Object.keys(eventTypes).length}
                    detail="Distinct Cowrie event categories"
                    icon={FileText}
                  />
                </div>

                <div className="grid grid-cols-1 gap-6 xl:grid-cols-2">
                  <div className="rounded-xl border border-slate-800 bg-slate-900 p-5">
                    <h3 className="font-semibold text-white">Honeypot Event Distribution</h3>
                    <p className="mt-1 text-xs text-slate-500">Breakdown of observed Cowrie event types</p>

                    <div className="mt-5 space-y-4">
                      {Object.entries(eventTypes).length === 0 ? (
                        <p className="py-5 text-center text-sm text-slate-500">
                          No Cowrie event data available.
                        </p>
                      ) : Object.entries(eventTypes).sort((a, b) => b[1] - a[1]).map(([type, count]) => (
                        <div key={type}>
                          <div className="mb-2 flex justify-between gap-3 text-sm">
                            <span className="break-all text-slate-300">{type}</span>
                            <span className="text-cyan-300">{count}</span>
                          </div>
                          <div className="h-2 overflow-hidden rounded-full bg-slate-800">
                            <div
                              className="h-full rounded-full bg-cyan-400"
                              style={{ width: `${(count / cowrieEvents.length) * 100}%` }}
                            />
                          </div>
                        </div>
                      ))}
                    </div>
                  </div>

                  <div className="rounded-xl border border-slate-800 bg-slate-900 p-5">
                    <h3 className="font-semibold text-white">Latest Honeypot Activity</h3>
                    <p className="mt-1 text-xs text-slate-500">Most recent event received from Cowrie</p>

                    {latestEvent ? (
                      <div className="mt-5 rounded-lg border border-slate-800 bg-slate-950 p-4">
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <span className="text-sm font-semibold text-cyan-300">{latestEvent.event_type}</span>
                          <span className={`rounded-full border px-2 py-1 text-xs ${severityStyles[latestEvent.severity] || severityStyles.info}`}>
                            {latestEvent.severity}
                          </span>
                        </div>
                        <p className="mt-4 text-sm text-slate-300">{latestEvent.message}</p>
                        <div className="mt-4 space-y-3 text-xs text-slate-500">
                          <div className="flex items-center gap-2">
                            <Globe size={14} /> Attacker IP: <span className="font-mono text-cyan-300">{latestEvent.source_ip || "Unknown"}</span>
                          </div>
                          <div className="flex items-center gap-2">
                            <Server size={14} /> Destination IP: <span className="font-mono text-slate-300">{latestEvent.destination_ip || "Unknown"}</span>
                          </div>
                          <div className="flex items-center gap-2">
                            <Clock size={14} /> {formatTimestamp(latestEvent.timestamp)}
                          </div>
                        </div>
                      </div>
                    ) : (
                      <div className="mt-5 flex min-h-40 flex-col items-center justify-center text-center">
                        <Terminal size={32} className="text-slate-600" />
                        <p className="mt-3 text-sm text-slate-400">No honeypot activity yet</p>
                        <p className="mt-1 text-xs text-slate-600">Cowrie events will appear here after ingestion.</p>
                      </div>
                    )}
                  </div>
                </div>

                <div className="rounded-xl border border-slate-800 bg-slate-900 p-5">
                  <div className="flex flex-wrap items-center justify-between gap-3">
                    <div>
                      <h3 className="font-semibold text-white">Attacker IP Inventory</h3>
                      <p className="mt-1 text-xs text-slate-500">Source IP addresses observed in Cowrie events</p>
                    </div>
                    <span className="rounded-lg bg-cyan-500/10 px-3 py-2 text-xs text-cyan-300">
                      {attackers.size} unique IPs
                    </span>
                  </div>

                  {attackers.size === 0 ? (
                    <p className="py-8 text-center text-sm text-slate-500">
                      No attacker IP addresses recorded yet.
                    </p>
                  ) : (
                    <div className="mt-4 overflow-x-auto">
                      <table className="w-full min-w-[600px] text-left text-sm">
                        <thead>
                          <tr className="border-b border-slate-800 text-xs text-slate-500">
                            <th className="px-3 py-3">Attacker IP</th>
                            <th className="px-3 py-3">Events</th>
                            <th className="px-3 py-3">Failed Logins</th>
                            <th className="px-3 py-3">Commands</th>
                            <th className="px-3 py-3">Last Seen</th>
                          </tr>
                        </thead>
                        <tbody>
                          {[...attackers].map((ip) => {
                            const ipEvents = cowrieEvents.filter((event) => event.source_ip === ip);
                            const ipFailed = ipEvents.filter((event) => event.event_type?.includes("LOGIN_FAILED")).length;
                            const ipCommands = ipEvents.filter((event) => event.event_type?.includes("COMMAND_INPUT")).length;
                            const lastSeen = ipEvents[0]?.timestamp;

                            return (
                              <tr key={ip} className="border-b border-slate-800/70">
                                <td className="px-3 py-4 font-mono text-cyan-300">{ip}</td>
                                <td className="px-3 py-4 text-slate-300">{ipEvents.length}</td>
                                <td className="px-3 py-4 text-orange-300">{ipFailed}</td>
                                <td className="px-3 py-4 text-slate-300">{ipCommands}</td>
                                <td className="px-3 py-4 text-xs text-slate-500">{formatTimestamp(lastSeen)}</td>
                              </tr>
                            );
                          })}
                        </tbody>
                      </table>
                    </div>
                  )}
                </div>

                <div className="rounded-xl border border-slate-800 bg-slate-900 p-5">
                  <div className="flex flex-wrap items-center justify-between gap-3">
                    <div>
                      <h3 className="font-semibold text-white">Recent Honeypot Events</h3>
                      <p className="mt-1 text-xs text-slate-500">Latest Cowrie authentication, session and command events</p>
                    </div>
                    <span className="text-xs text-slate-500">{cowrieEvents.length} events</span>
                  </div>

                  {cowrieEvents.length === 0 ? (
                    <div className="flex min-h-44 flex-col items-center justify-center text-center">
                      <ShieldAlert size={34} className="text-slate-600" />
                      <p className="mt-3 text-sm text-slate-400">No Cowrie events found</p>
                      <p className="mt-1 max-w-md text-xs text-slate-600">
                        Configure Cowrie and ingest its JSON log to populate this activity table.
                      </p>
                    </div>
                  ) : (
                    <div className="mt-5 space-y-3">
                      {cowrieEvents.slice(0, 20).map((event) => (
                        <div key={event.id} className="rounded-lg border border-slate-800 bg-slate-950 p-4">
                          <div className="flex flex-wrap items-center justify-between gap-2">
                            <div>
                              <p className="text-sm font-semibold text-white">{event.event_type}</p>
                              <p className="mt-1 text-xs text-slate-500">Event ID: {event.id}</p>
                            </div>
                            <span className={`rounded-full border px-3 py-1 text-xs ${severityStyles[event.severity] || severityStyles.info}`}>
                              {event.severity}
                            </span>
                          </div>
                          <p className="mt-3 break-words text-sm text-slate-300">{event.message}</p>
                          <div className="mt-3 flex flex-wrap gap-x-5 gap-y-2 text-xs text-slate-500">
                            <span className="flex items-center gap-1"><Globe size={12} /> {event.source_ip || "Unknown IP"}</span>
                            <span className="flex items-center gap-1"><Clock size={12} /> {formatTimestamp(event.timestamp)}</span>
                          </div>
                        </div>
                      ))}
                    </div>
                  )}
                </div>

                <div className="rounded-xl border border-cyan-900/40 bg-cyan-950/20 p-5">
                  <h3 className="font-semibold text-cyan-300">Cowrie Integration Setup</h3>
                  <p className="mt-2 text-sm text-slate-400">
                    The backend ingestion endpoint reads the Cowrie JSON log configured through the COWRIE_LOG_PATH environment variable.
                  </p>
                  <div className="mt-4 rounded-lg border border-slate-800 bg-slate-950 p-3 font-mono text-xs text-cyan-200">
                    POST /api/v1/events/cowrie/ingest
                  </div>
                  <p className="mt-3 text-xs text-slate-500">
                    This dashboard does not start a Cowrie service. It displays actual Cowrie events after the honeypot log has been ingested.
                  </p>
                </div>

                <p className="text-xs text-slate-600">
                  Honeypot data is based on the latest 100 backend events. Dashboard refreshes automatically every 10 seconds. Passwords and raw authentication secrets are not displayed.
                </p>
              </div>
            );
          })()}

          
{/* REPORTS */}
{activePage === "Reports" && (
  <div className="space-y-6">
    <div className="flex flex-wrap items-center justify-between gap-4">
      <div>
        <p className="text-xs font-semibold tracking-widest text-cyan-400">
          SECURITY ANALYTICS
        </p>
        <h2 className="mt-2 text-2xl font-bold text-white">
          Security Reports
        </h2>
        <p className="mt-1 text-sm text-slate-400">
          Security event statistics and detection source analysis.
        </p>
      </div>

      <button
        onClick={downloadReportsCsv}
        disabled={!metrics}
        className="flex items-center gap-2 rounded-lg bg-cyan-500 px-4 py-2.5 text-sm font-semibold text-slate-950 hover:bg-cyan-400 disabled:cursor-not-allowed disabled:opacity-50"
      >
        <FileText size={16} />
        Export CSV Report
      </button>
    </div>

    {error && (
      <p className="rounded-lg border border-red-500/30 bg-red-500/10 p-3 text-sm text-red-300">
        {error}
      </p>
    )}

    <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
      <StatCard
        title="Total Security Events"
        value={reportTotalEvents}
        detail="All stored backend events"
        icon={ShieldAlert}
      />
      <StatCard
        title="Critical Events"
        value={severityCounts.critical || 0}
        detail="Critical severity events"
        icon={AlertTriangle}
      />
      <StatCard
        title="Detection Sources"
        value={reportSources.length}
        detail="Sources with recorded events"
        icon={Network}
      />
      <StatCard
        title="Latest Events Analyzed"
        value={events.length}
        detail="Maximum 100 recent records"
        icon={Activity}
      />
    </div>

    <div className="grid gap-6 xl:grid-cols-2">
      <section className="rounded-xl border border-slate-800 bg-slate-900 p-5">
        <h3 className="font-semibold text-white">Severity Distribution</h3>
        <p className="mt-1 text-xs text-slate-500">
          Distribution across all stored events
        </p>

        <div className="mt-6 space-y-5">
          {reportSeverities.map((item) => {
            const percentage =
              reportTotalEvents > 0
                ? (item.value / reportTotalEvents) * 100
                : 0;

            return (
              <div key={item.name}>
                <div className="mb-2 flex justify-between text-sm">
                  <span className="text-slate-300">{item.name}</span>
                  <span className="text-slate-400">
                    {item.value} ({percentage.toFixed(1)}%)
                  </span>
                </div>
                <div className="h-2 overflow-hidden rounded-full bg-slate-800">
                  <div
                    className={`h-full rounded-full ${item.color}`}
                    style={{ width: `${percentage}%` }}
                  />
                </div>
              </div>
            );
          })}
        </div>
      </section>

      <section className="rounded-xl border border-slate-800 bg-slate-900 p-5">
        <h3 className="font-semibold text-white">Detection Source Analysis</h3>
        <p className="mt-1 text-xs text-slate-500">
          Events recorded by each security integration
        </p>

        <div className="mt-5 space-y-4">
          {reportSources.map(([source, count]) => {
            const percentage =
              reportTotalEvents > 0
                ? (count / reportTotalEvents) * 100
                : 0;

            return (
              <div key={source}>
                <div className="mb-2 flex justify-between text-sm">
                  <span className="capitalize text-slate-300">{source}</span>
                  <span className="text-cyan-300">{count}</span>
                </div>
                <div className="h-2 overflow-hidden rounded-full bg-slate-800">
                  <div
                    className="h-full rounded-full bg-cyan-400"
                    style={{ width: `${percentage}%` }}
                  />
                </div>
              </div>
            );
          })}

          {reportSources.length === 0 && (
            <p className="text-sm text-slate-500">
              No detection source data available.
            </p>
          )}
        </div>
      </section>
    </div>

    <section className="rounded-xl border border-slate-800 bg-slate-900 p-5">
      <h3 className="font-semibold text-white">Top Observed IP Addresses</h3>
      <p className="mt-1 text-xs text-slate-500">
        Based on source IPs in the latest 100 backend events
      </p>

      <div className="mt-5 overflow-x-auto">
        <table className="w-full min-w-[500px] text-left text-sm">
          <thead>
            <tr className="border-b border-slate-800 text-xs text-slate-500">
              <th className="px-3 py-3">Rank</th>
              <th className="px-3 py-3">IP Address</th>
              <th className="px-3 py-3">Recorded Events</th>
            </tr>
          </thead>
          <tbody>
            {reportTopIPs.map(([ip, count], index) => (
              <tr
                key={ip}
                className="border-b border-slate-800/70"
              >
                <td className="px-3 py-4 text-slate-400">
                  #{index + 1}
                </td>
                <td className="px-3 py-4 font-mono text-cyan-300">
                  {ip}
                </td>
                <td className="px-3 py-4 text-slate-300">
                  {count}
                </td>
              </tr>
            ))}
          </tbody>
        </table>

        {reportTopIPs.length === 0 && (
          <p className="py-8 text-center text-sm text-slate-500">
            No IP address data available.
          </p>
        )}
      </div>
    </section>

    <section className="rounded-xl border border-slate-800 bg-slate-900 p-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h3 className="font-semibold text-white">Report Event Records</h3>
          <p className="mt-1 text-xs text-slate-500">
            Latest backend security events
          </p>
        </div>
        <span className="rounded-lg bg-cyan-500/10 px-3 py-2 text-xs text-cyan-300">
          {events.length} records
        </span>
      </div>

      <div className="mt-5 overflow-x-auto">
        <table className="w-full min-w-[850px] text-left text-sm">
          <thead>
            <tr className="border-b border-slate-800 text-xs text-slate-500">
              <th className="px-3 py-3">ID</th>
              <th className="px-3 py-3">Event Type</th>
              <th className="px-3 py-3">Source</th>
              <th className="px-3 py-3">Severity</th>
              <th className="px-3 py-3">Source IP</th>
              <th className="px-3 py-3">Timestamp</th>
            </tr>
          </thead>
          <tbody>
            {reportEvents.map((event) => (
              <tr
                key={event.id}
                className="border-b border-slate-800/70 hover:bg-slate-800/40"
              >
                <td className="px-3 py-4 text-slate-500">
                  #{event.id}
                </td>
                <td className="px-3 py-4 font-medium text-white">
                  {event.event_type}
                </td>
                <td className="px-3 py-4 capitalize text-slate-300">
                  {event.source}
                </td>
                <td className="px-3 py-4">
                  <span
                    className={`rounded-full border px-2 py-1 text-xs ${
                      severityStyles[event.severity] || severityStyles.info
                    }`}
                  >
                    {event.severity}
                  </span>
                </td>
                <td className="px-3 py-4 font-mono text-xs text-cyan-300">
                  {event.source_ip || "N/A"}
                </td>
                <td className="px-3 py-4 text-xs text-slate-500">
                  {formatTimestamp(event.timestamp)}
                </td>
              </tr>
            ))}
          </tbody>
        </table>

        {events.length === 0 && (
          <p className="py-8 text-center text-sm text-slate-500">
            No report records available.
          </p>
        )}
      </div>
    </section>

    <p className="text-xs text-slate-600">
      Total event and severity statistics use backend metrics.
      IP analysis and event records use the latest 100 fetched events.
      CSV export includes the same reporting data.
    </p>
  </div>
)}

{/* LAB SETTINGS */}
{activePage === "Lab Settings" && (
  <div className="max-w-4xl space-y-6">
    <div>
      <p className="text-xs font-semibold tracking-widest text-cyan-400">
        CONFIGURATION
      </p>
      <h2 className="mt-2 text-2xl font-bold text-white">Lab Settings</h2>
      <p className="mt-1 text-sm text-slate-400">
        Manage dashboard refresh behavior and monitor your local lab.
      </p>
    </div>

    <section className="rounded-xl border border-slate-800 bg-slate-900 p-5">
      <h3 className="font-semibold text-white">Dashboard Auto-refresh</h3>
      <p className="mt-1 text-sm text-slate-400">
        Automatically fetch the latest security events from your backend.
      </p>

      <div className="mt-5 flex items-center justify-between gap-4">
        <div>
          <p className="text-sm font-medium text-white">Auto-refresh</p>
          <p className="text-xs text-slate-500">
            {autoRefresh ? "Dashboard refresh is enabled" : "Dashboard refresh is paused"}
          </p>
        </div>
        <button
          type="button"
          onClick={() => setAutoRefresh((enabled) => !enabled)}
          className={`rounded-lg px-4 py-2 text-sm font-semibold ${
            autoRefresh
              ? "bg-green-500/15 text-green-400"
              : "bg-slate-700 text-slate-300"
          }`}
        >
          {autoRefresh ? "ON" : "OFF"}
        </button>
      </div>

      <div className="mt-6 border-t border-slate-800 pt-5">
        <label className="text-sm font-medium text-white">
          Refresh interval
        </label>
        <p className="mt-1 text-xs text-slate-500">
          Choose how frequently dashboard data is fetched.
        </p>
        <select
          value={refreshInterval}
          onChange={(e) => setRefreshInterval(Number(e.target.value))}
          disabled={!autoRefresh}
          className="mt-3 w-full max-w-xs rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white disabled:opacity-50"
        >
          <option value={5}>Every 5 seconds</option>
          <option value={10}>Every 10 seconds</option>
          <option value={30}>Every 30 seconds</option>
          <option value={60}>Every 60 seconds</option>
        </select>
      </div>

      <button
        type="button"
        onClick={() => fetchDashboardData(true)}
        disabled={loading}
        className="mt-5 rounded-lg bg-cyan-500 px-4 py-2 text-sm font-semibold text-slate-950 hover:bg-cyan-400 disabled:opacity-50"
      >
        {loading ? "Refreshing..." : "Refresh Now"}
      </button>
    </section>

    <section className="rounded-xl border border-slate-800 bg-slate-900 p-5">
      <h3 className="font-semibold text-white">Alert Preferences</h3>
      <p className="mt-1 text-sm text-slate-400">
        Choose which alerts appear in your notification bell.
      </p>

      <div className="mt-5 space-y-5">
        <div className="flex items-center justify-between gap-4">
          <div>
            <p className="text-sm font-medium text-white">Critical alerts</p>
            <p className="text-xs text-slate-500">Show critical severity notifications</p>
          </div>
          <button
            type="button"
            onClick={() => setNotifyCritical((value) => !value)}
            className={`rounded-lg px-4 py-2 text-sm font-semibold ${
              notifyCritical ? "bg-red-500/15 text-red-400" : "bg-slate-700 text-slate-300"
            }`}
          >
            {notifyCritical ? "ON" : "OFF"}
          </button>
        </div>

        <div className="flex items-center justify-between gap-4">
          <div>
            <p className="text-sm font-medium text-white">High alerts</p>
            <p className="text-xs text-slate-500">Show high severity notifications</p>
          </div>
          <button
            type="button"
            onClick={() => setNotifyHigh((value) => !value)}
            className={`rounded-lg px-4 py-2 text-sm font-semibold ${
              notifyHigh ? "bg-orange-500/15 text-orange-400" : "bg-slate-700 text-slate-300"
            }`}
          >
            {notifyHigh ? "ON" : "OFF"}
          </button>
        </div>

        <div className="flex items-center justify-between gap-4 border-t border-slate-800 pt-5">
          <div>
            <p className="text-sm font-medium text-white">Notification sound</p>
            <p className="text-xs text-slate-500">Beep when a new matching alert arrives</p>
          </div>
          <button
            type="button"
            onClick={() => {
              const enable = !notificationSound;
              if (enable && !audioContextRef.current) {
                const AudioContextClass = window.AudioContext || window.webkitAudioContext;
                if (AudioContextClass) audioContextRef.current = new AudioContextClass();
              }
              if (enable && audioContextRef.current?.state === "suspended") {
                audioContextRef.current.resume();
              }
              setNotificationSound(enable);
            }}
            className={`rounded-lg px-4 py-2 text-sm font-semibold ${
              notificationSound ? "bg-cyan-500/15 text-cyan-300" : "bg-slate-700 text-slate-300"
            }`}
          >
            {notificationSound ? "ON" : "OFF"}
          </button>
        </div>
      </div>
    </section>

    <section className="rounded-xl border border-slate-800 bg-slate-900 p-5">
      <h3 className="font-semibold text-white">Data Management</h3>
      <p className="mt-1 text-sm text-slate-400">
        Export your security reports and manage dashboard filters.
      </p>

      <div className="mt-5 grid gap-4 sm:grid-cols-2">
        <div className="rounded-lg border border-slate-800 bg-slate-950 p-4">
          <p className="text-xs text-slate-500">Fetched records</p>
          <p className="mt-2 text-2xl font-bold text-white">{events.length}</p>
          <p className="mt-1 text-xs text-slate-500">Latest records received from backend</p>
        </div>

        <div className="rounded-lg border border-slate-800 bg-slate-950 p-4">
          <p className="text-xs text-slate-500">Currently matching filters</p>
          <p className="mt-2 text-2xl font-bold text-cyan-300">{filteredEvents.length}</p>
          <p className="mt-1 text-xs text-slate-500">Records matching search and source filters</p>
        </div>
      </div>

      <div className="mt-5 flex flex-wrap gap-3 border-t border-slate-800 pt-5">
        <button
          type="button"
          onClick={downloadReportsCsv}
          disabled={!metrics}
          className="rounded-lg bg-cyan-500 px-4 py-2.5 text-sm font-semibold text-slate-950 hover:bg-cyan-400 disabled:cursor-not-allowed disabled:opacity-50"
        >
          Export Events CSV
        </button>

        <button
          type="button"
          onClick={() => {
            setGlobalSearch("");
            setSourceFilter("all");
          }}
          disabled={!globalSearch && sourceFilter === "all"}
          className="rounded-lg border border-slate-700 px-4 py-2.5 text-sm font-semibold text-slate-200 hover:bg-slate-800 disabled:cursor-not-allowed disabled:opacity-50"
        >
          Clear Search &amp; Filters
        </button>
      </div>

      <p className="mt-4 text-xs text-slate-500">
        Export uses the existing security report data. Clearing filters does not delete events or modify the backend database.
      </p>
    </section>

    <section className="rounded-xl border border-slate-800 bg-slate-900 p-5">
      <h3 className="font-semibold text-white">Local Lab Status</h3>
      <div className="mt-4 space-y-4 text-sm">
        <div className="flex justify-between gap-4">
          <span className="text-slate-400">Backend connection</span>
          <span className={connection === "connected" ? "text-green-400" : connection === "disconnected" ? "text-red-400" : "text-yellow-400"}>
            {connection}
          </span>
        </div>
        <div className="flex justify-between gap-4">
          <span className="text-slate-400">Fetched events</span>
          <span className="text-white">{events.length}</span>
        </div>
        <div className="flex justify-between gap-4">
          <span className="text-slate-400">Critical alerts</span>
          <span className="text-red-400">
            {events.filter((event) => event.severity === "critical").length}
          </span>
        </div>
        <div className="flex justify-between gap-4">
          <span className="text-slate-400">High alerts</span>
          <span className="text-orange-400">
            {events.filter((event) => event.severity === "high").length}
          </span>
        </div>
      </div>
    </section>

    <section className="rounded-xl border border-slate-800 bg-slate-900 p-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h3 className="font-semibold text-white">Detection Settings</h3>
          <p className="mt-1 text-xs text-slate-500">
            Live detection-source activity and YARA API status
          </p>
        </div>
        <span className="rounded-full bg-slate-800 px-3 py-1 text-xs text-slate-300">
          Read-only status
        </span>
      </div>

      <div className="mt-5 grid gap-3 sm:grid-cols-2 xl:grid-cols-3">
        {[
          { name: "Snort", key: "snort", description: "Network intrusion detection" },
          { name: "Suricata", key: "suricata", description: "Network threat detection" },
          { name: "Cowrie", key: "cowrie", description: "SSH honeypot activity" },
        ].map((tool) => {
          const count = metrics?.source_counts?.[tool.key];
          const status = !metrics
            ? "Waiting for metrics"
            : Number(count ?? 0) > 0
              ? "Activity recorded"
              : "No events recorded";

          return (
            <div key={tool.key} className="rounded-lg border border-slate-800 bg-slate-950 p-4">
              <div className="flex items-center justify-between gap-2">
                <p className="text-sm font-medium text-white">{tool.name}</p>
                <span className={`text-xs ${
                  !metrics ? "text-yellow-400" :
                  Number(count ?? 0) > 0 ? "text-green-400" : "text-slate-400"
                }`}>
                  {status}
                </span>
              </div>
              <p className="mt-2 text-xs text-slate-500">{tool.description}</p>
              <p className="mt-3 text-2xl font-semibold text-white">
                {metrics ? (count ?? 0) : "--"}
              </p>
              <p className="text-xs text-slate-500">Recorded events</p>
            </div>
          );
        })}

        <div className="rounded-lg border border-slate-800 bg-slate-950 p-4">
          <div className="flex items-center justify-between gap-2">
            <p className="text-sm font-medium text-white">YARA</p>
            <span className={`text-xs ${
              yaraApiStatus === "available" ? "text-green-400" :
              yaraApiStatus === "unavailable" ? "text-red-400" : "text-yellow-400"
            }`}>
              {yaraApiStatus === "available" ? "API Available" :
               yaraApiStatus === "unavailable" ? "API Unavailable" : "Checking API"}
            </span>
          </div>
          <p className="mt-2 text-xs text-slate-500">File pattern detection</p>
          <p className="mt-3 text-2xl font-semibold text-white">{yaraRules.length}</p>
          <p className="text-xs text-slate-500">Loaded rules</p>
          {yaraMessage && (
            <p className="mt-2 text-xs text-red-400">{yaraMessage}</p>
          )}
          <button
            type="button"
            onClick={fetchYaraRules}
            className="mt-3 rounded-lg border border-slate-700 px-3 py-2 text-xs text-slate-300 hover:bg-slate-800"
          >
            Refresh YARA Status
          </button>
        </div>
      </div>

      <p className="mt-4 text-xs text-slate-500">
        Event counts reflect records received by the dashboard. They do not indicate whether a detection service is currently running.
      </p>
    </section>

    <section className="rounded-xl border border-slate-800 bg-slate-900 p-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h3 className="font-semibold text-white">System Diagnostics</h3>
          <p className="mt-1 text-xs text-slate-500">
            Backend health and dashboard data diagnostics
          </p>
        </div>
        <button
          type="button"
          onClick={() => fetchDashboardData(true)}
          disabled={loading}
          className="rounded-lg border border-slate-700 px-3 py-2 text-xs text-slate-300 hover:bg-slate-800 disabled:opacity-50"
        >
          {loading ? "Checking..." : "Run Diagnostics"}
        </button>
      </div>

      <div className="mt-5 grid gap-3 sm:grid-cols-2 xl:grid-cols-3">
        <div className="rounded-lg border border-slate-800 bg-slate-950 p-4">
          <p className="text-xs text-slate-500">Backend connection</p>
          <p className={`mt-2 text-lg font-semibold ${
            connection === "connected" ? "text-green-400" :
            connection === "disconnected" ? "text-red-400" : "text-yellow-400"
          }`}>
            {connection}
          </p>
        </div>

        <div className="rounded-lg border border-slate-800 bg-slate-950 p-4">
          <p className="text-xs text-slate-500">Last successful refresh</p>
          <p className="mt-2 text-sm font-semibold text-white">
            {lastSuccessfulRefresh
              ? new Date(lastSuccessfulRefresh).toLocaleString()
              : "Not yet refreshed"}
          </p>
        </div>

        <div className="rounded-lg border border-slate-800 bg-slate-950 p-4">
          <p className="text-xs text-slate-500">Fetched event records</p>
          <p className="mt-2 text-2xl font-semibold text-white">{events.length}</p>
        </div>

        <div className="rounded-lg border border-slate-800 bg-slate-950 p-4">
          <p className="text-xs text-slate-500">Metrics API data</p>
          <p className={`mt-2 text-lg font-semibold ${
            metrics ? "text-green-400" : "text-yellow-400"
          }`}>
            {metrics ? "Available" : "Not available"}
          </p>
        </div>

        <div className="rounded-lg border border-slate-800 bg-slate-950 p-4">
          <p className="text-xs text-slate-500">YARA rules API</p>
          <p className={`mt-2 text-lg font-semibold ${
            yaraApiStatus === "available" ? "text-green-400" :
            yaraApiStatus === "unavailable" ? "text-red-400" : "text-yellow-400"
          }`}>
            {yaraApiStatus}
          </p>
        </div>

        <div className="rounded-lg border border-slate-800 bg-slate-950 p-4">
          <p className="text-xs text-slate-500">Dashboard auto-refresh</p>
          <p className="mt-2 text-lg font-semibold text-white">
            {autoRefresh ? `Enabled (${refreshInterval}s)` : "Disabled"}
          </p>
        </div>
      </div>

      {error && (
        <div className="mt-4 rounded-lg border border-red-500/30 bg-red-500/10 p-3">
          <p className="text-xs font-medium text-red-400">Latest backend error</p>
          <p className="mt-1 text-sm text-red-300">{error}</p>
        </div>
      )}

      <p className="mt-4 text-xs text-slate-500">
        Diagnostics checks the dashboard's existing API responses. It does not perform an external security scan.
      </p>
    </section>
  </div>
)}
        </div>
      </main>
    </div>
  );
}

export default App;

