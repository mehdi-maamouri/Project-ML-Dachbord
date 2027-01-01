import React, { useEffect, useRef, useState } from "react";
import {
  ShieldCheck, Home, Globe2, Search, ChartNoAxesColumn, Activity, BrainCircuit,
  ChartPie, FileText, Settings, Bell, UserCircle, Crosshair, Database, ArrowUpRight,
  CircleAlert, Clock3, Menu, ChevronDown
} from "lucide-react";
import {
  ResponsiveContainer, AreaChart, Area, XAxis, YAxis, CartesianGrid, Tooltip,
  PieChart, Pie, Cell, BarChart, Bar
} from "recharts";
import CsvAnalysis from "./components/CsvAnalysis.jsx";
import AnalysisHistory from "./components/AnalysisHistory.jsx";
import AiExplainability from "./components/AiExplainability.jsx";
import ThreatDetection from "./components/ThreatDetection.jsx";
import AttackAnalysis from "./components/AttackAnalysis.jsx";
import ModelPerformance from "./components/ModelPerformance.jsx";
import AnomalyDetection from "./components/AnomalyDetection.jsx";
import Reports from "./components/Reports.jsx";
import GlobalThreatMap from "./components/GlobalThreatMap.jsx";
import LeafletThreatMap from "./components/LeafletThreatMap.jsx";
import SettingsPage from "./components/Settings.jsx";
import { useAnalysisContext } from "./AnalysisContext.jsx";

const nav = [
  [Home,"Overview"],[Database,"CSV Analysis"],[Clock3,"Analysis History"],[Globe2,"Global Threat Map"],[Search,"Threat Detection"],
  [ChartNoAxesColumn,"Attack Analysis"],[Activity,"Anomaly Detection"],
  [BrainCircuit,"AI Explainability"],[ChartPie,"Model Performance"],
  [FileText,"Reports"],[Settings,"Settings"]
];
const traffic = [
  {t:"00:00",total:35,suspicious:12},{t:"02:00",total:48,suspicious:18},
  {t:"04:00",total:44,suspicious:20},{t:"06:00",total:58,suspicious:23},
  {t:"08:00",total:52,suspicious:19},{t:"10:00",total:66,suspicious:32},
  {t:"12:00",total:78,suspicious:42},{t:"14:00",total:73,suspicious:37},
  {t:"16:00",total:55,suspicious:27},{t:"18:00",total:47,suspicious:21},
  {t:"20:00",total:64,suspicious:33},{t:"22:00",total:82,suspicious:46},
  {t:"24:00",total:61,suspicious:29}
];
const events = [
  ["14:32:18","192.0.2.10","198.51.100.24","DoS","99.1%","Attack","red"],
  ["14:31:57","203.0.113.5","192.0.2.15","PortScan","98.7%","Suspicious","amber"],
  ["14:31:33","198.51.100.24","192.0.2.10","PingScan","98.4%","Attack","red"],
  ["14:31:12","203.0.113.8","192.0.2.20","Normal","99.8%","Clean","green"]
];
const threatMix = [{name:"Normal",value:38,color:"#14b8a6"},{name:"DoS",value:22,color:"#ef4444"},{name:"PortScan",value:17,color:"#f59e0b"},{name:"PingScan",value:13,color:"#2499ff"},{name:"BruteForce",value:10,color:"#8b5cf6"}];

const API_BASE = "http://127.0.0.1:8000";

export default function App() {
  const {
    analyses,
    dataSource,
    selectedAnalysis,
    selectedAnalysisId,
    selectAnalysis,
    setDataSource,
  } = useAnalysisContext();
  const [active, setActive] = useState("Overview");
  const [api, setApi] = useState("checking");
  const [modelInfo, setModelInfo] = useState(null);
  const [status, setStatus] = useState(null);
  const [predictions, setPredictions] = useState([]);
  const [detections, setDetections] = useState([]);
  const [detectionCounts, setDetectionCounts] = useState({ count: 0, live_count: 0, historical_count: 0 });
  const [threatMap, setThreatMap] = useState(null);
  const [analysisAggregates, setAnalysisAggregates] = useState(null);
  const [interfaceId, setInterfaceId] = useState(() => localStorage.getItem("cybershield-default-interface") || "4");
  const [refreshInterval, setRefreshInterval] = useState(() => {
    const saved = Number(localStorage.getItem("cybershield-refresh-interval") || 2000);
    return [1000, 2000, 5000, 10000, 30000].includes(saved) ? saved : 2000;
  });
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState("");
  const [now, setNow] = useState(new Date());
  const dashboardRefreshInFlight = useRef(false);
  const online = api === "online";

  async function request(path, options = {}) {
    const response = await fetch(`${API_BASE}${path}`, options);
    const data = await response.json().catch(() => ({}));

    if (!response.ok) {
      throw new Error(data.detail || data.message || `HTTP ${response.status}`);
    }

    return data;
  }

 
async function refreshDashboard() {
  if (dashboardRefreshInFlight.current) return;
  dashboardRefreshInFlight.current = true;
  try {
    const detectionParams = new URLSearchParams({
      page: "1",
      page_size: "100",
      data_source: dataSource,
    });
    if (selectedAnalysisId && dataSource !== "Live Monitoring") {
      detectionParams.set("analysis_id", selectedAnalysisId);
    }
    const [health, model, liveStatus] = await Promise.all([
      request("/api/health"),
      request("/api/model-info"),
      request("/api/live/status"),
    ]);

    setApi(health.model_file_present ? "online" : "api-only");
    setModelInfo(model);
    setStatus(liveStatus);

    const detectionData = await request(`/api/detections?${detectionParams}`);
    const combinedDetections = Array.isArray(detectionData.detections)
      ? detectionData.detections
      : [];
    const liveDetections = combinedDetections.filter(item => item.source === "Live Capture");

    setDetections(combinedDetections);
    setDetectionCounts({
      count: detectionData.count ?? combinedDetections.length,
      live_count: detectionData.live_count ?? liveDetections.length,
      historical_count: detectionData.historical_count ?? combinedDetections.length - liveDetections.length,
      live_attack_count: detectionData.live_attack_count ?? 0,
      live_normal_count: detectionData.live_normal_count ?? 0,
      live_attack_family_distribution: detectionData.live_attack_family_distribution || {},
      live_hourly_activity: detectionData.live_hourly_activity || [],
    });
    setPredictions(liveDetections);
    setMessage("");

  } catch (error) {
    console.error("Dashboard refresh error:", error);
    setMessage(error.message);
  } finally {
    dashboardRefreshInFlight.current = false;
  }
}

  useEffect(() => {
    if (dataSource === "Live Monitoring" || !selectedAnalysisId) {
      setAnalysisAggregates(null);
      return;
    }
    let active = true;
    request(`/api/csv/analyses/${encodeURIComponent(selectedAnalysisId)}/aggregates`)
      .then(data => { if (active) setAnalysisAggregates(data); })
      .catch(error => {
        if (active) {
          setAnalysisAggregates(null);
          console.error("Unable to load CSV analysis aggregates:", error);
        }
      });
    return () => { active = false; };
  }, [selectedAnalysisId, dataSource]);

  useEffect(() => {
    let active = true;
    const mapParams = new URLSearchParams({
      source: "All",
      classification: "All",
      attack_family: "All",
      data_source: dataSource,
    });
    if (selectedAnalysisId && dataSource !== "Live Monitoring") {
      mapParams.set("analysis_id", selectedAnalysisId);
    }
    request(`/api/threat-map?${mapParams}`)
      .then(data => { if (active) setThreatMap(data); })
      .catch(error => {
        if (active) console.error("Unable to load dashboard threat map:", error);
      });
    return () => { active = false; };
  }, [dataSource, selectedAnalysisId]);
  useEffect(() => {
    refreshDashboard();

    const refreshTimer = setInterval(refreshDashboard, refreshInterval);
    const clockTimer = setInterval(() => setNow(new Date()), 1000);

    return () => {
      clearInterval(refreshTimer);
      clearInterval(clockTimer);
    };
  }, [refreshInterval, dataSource, selectedAnalysisId]);

  async function startCapture() {
    if (!interfaceId.trim()) {
      setMessage("Enter a network interface number.");
      return;
    }

    setBusy(true);
    setMessage("");

    try {
      const result = await request(
        `/api/live/start?interface=${encodeURIComponent(interfaceId)}`,
        { method: "POST" }
      );

      setMessage(result.message || "Live capture started.");
      await refreshDashboard();
    } catch (error) {
      setMessage(`Start failed: ${error.message}`);
    } finally {
      setBusy(false);
    }
  }

  async function stopCapture() {
    setBusy(true);
    setMessage("");

    try {
      const result = await request("/api/live/stop", {
        method: "POST"
      });

      setMessage(result.message || "Live capture stopped.");
      await refreshDashboard();
    } catch (error) {
      setMessage(`Stop failed: ${error.message}`);
    } finally {
      setBusy(false);
    }
  }

  const capture = status?.capture || {};
  const pipeline = status?.pipeline || {};

  const running = Boolean(capture.running || status?.running);

  const attackPredictions = predictions.filter(
    item => item.classification === "Attack"
  );

  const normalPredictions = predictions.filter(
    item => item.classification === "Normal"
  );

  const attackCount = attackPredictions.length;
  const normalCount = normalPredictions.length;

  const attackRate = predictions.length
    ? ((attackCount / predictions.length) * 100).toFixed(1)
    : "0.0";

  const recentEvents = [...detections].sort((left, right) =>
    String(right.timestamp || "").localeCompare(String(left.timestamp || ""))
  ).slice(0, 15);

  const liveDetections = detections.filter(item => item.source === "Live Capture");
  const csvSummaryAggregates = selectedAnalysis ? {
    total_records: selectedAnalysis.total_records,
    attack_count: selectedAnalysis.attack_count,
    normal_count: selectedAnalysis.normal_count,
    attack_family_distribution: selectedAnalysis.attack_family_distribution || {},
    hourly_activity: [],
  } : null;
  const activeCsvAggregates = analysisAggregates || csvSummaryAggregates;
  const includeCsv = dataSource !== "Live Monitoring" && Boolean(activeCsvAggregates);
  const includeLive = dataSource !== "CSV Analysis";
  const liveAttackCount = includeLive
    ? (detectionCounts.live_attack_count
      ?? liveDetections.filter(item => item.classification === "Attack").length)
    : 0;
  const liveNormalCount = includeLive
    ? (detectionCounts.live_normal_count
      ?? liveDetections.filter(item => item.classification === "Normal").length)
    : 0;
  const overviewAttackCount = (includeCsv ? activeCsvAggregates.attack_count : 0) + liveAttackCount;
  const overviewNormalCount = (includeCsv ? activeCsvAggregates.normal_count : 0) + liveNormalCount;
  const overviewTotal = (includeCsv ? activeCsvAggregates.total_records : 0)
    + (includeLive ? detectionCounts.live_count : 0);
  const overviewAttackRate = overviewTotal
    ? ((overviewAttackCount / overviewTotal) * 100).toFixed(1)
    : "0.0";
  const overviewFamilyDistribution = {
    ...(includeCsv ? activeCsvAggregates.attack_family_distribution : {}),
  };
  if (includeLive) {
    const liveFamilies = Object.keys(detectionCounts.live_attack_family_distribution || {}).length
      ? detectionCounts.live_attack_family_distribution
      : liveDetections
          .filter(item => item.classification === "Attack" && item.attack_family)
          .reduce((groups, item) => {
            groups[item.attack_family] = (groups[item.attack_family] || 0) + 1;
            return groups;
          }, {});
    Object.entries(liveFamilies).forEach(([family, count]) => {
        overviewFamilyDistribution[family] =
          (overviewFamilyDistribution[family] || 0) + count;
      });
  }
  const overviewFamilies = Object.keys(overviewFamilyDistribution).length;
  const overviewFamilyChart = Object.entries(overviewFamilyDistribution)
    .map(([name, count]) => ({ name, count }))
    .sort((left, right) => right.count - left.count);
  const overviewLiveAttacks = liveAttackCount;
  const overviewHistoricalAttacks = includeCsv ? activeCsvAggregates.attack_count : 0;
  const latestLiveDetection = [...predictions]
    .map(item => item.timestamp)
    .filter(Boolean)
    .sort()
    .reverse()[0];
  const overviewActivity = (detectionCounts.live_hourly_activity || []).reduce(
    (buckets, item) => {
      const timestamp = `${item.hour}:00:00+00:00`;
      buckets[timestamp] = item.count;
      return buckets;
    },
    {}
  );
  if (includeCsv) {
    activeCsvAggregates.hourly_activity.forEach(item => {
      const timestamp = `${item.hour}:00:00+00:00`;
      overviewActivity[timestamp] = (overviewActivity[timestamp] || 0) + item.count;
    });
  }
  const overviewActivityChart = Object.entries(overviewActivity)
    .map(([timestamp, count]) => ({
      timestamp,
      label: new Date(timestamp).toLocaleString([], { month: "short", day: "numeric", hour: "2-digit" }),
      count
    }))
    .sort((left, right) => left.timestamp.localeCompare(right.timestamp));

  function formatTime(value) {
    if (!value) return "—";

    const date = new Date(value);
    return Number.isNaN(date.getTime())
      ? value
      : date.toLocaleTimeString();
  }

  function getFamily(item) {
    if (item.classification !== "Attack") return "Normal";

    return item.attack_family || "Unclassified";
  }

  function getConfidence(item) {
    const value =
      item.family_confidence ??
      item.confidence ??
      item.attack_probability;

    if (value === null || value === undefined) return "—";

    return `${(Number(value) * 100).toFixed(1)}%`;
  }

  const captureState = running ? "CAPTURING" : "STOPPED";

  return (
    <div className="shell">
      <aside className="sidebar">
        <div className="brand">
          <div className="brand-mark">
            <ShieldCheck size={43} />
          </div>
          <div className="brand-name">
            CYBER<span>SHIELD</span>
          </div>
          <small>SOC DASHBOARD</small>
        </div>

        <nav>
          {nav.map(([Icon, label]) => (
            <button
              key={label}
              className={active === label ? "nav active" : "nav"}
              onClick={() => setActive(label)}
            >
              <Icon size={19} />
              <span>{label}</span>
            </button>
          ))}
        </nav>

        <div className="system-card">
          <ShieldCheck size={35} />
          <div>
            <small>System Status</small>
            <b className={online ? "ok" : "warn"}>
              {api === "offline"
                ? "API OFFLINE"
                : api === "checking"
                ? "CHECKING"
                : api === "online"
                ? "MODEL ONLINE"
                : "API ONLINE"}
            </b>
          </div>
          <Activity className="pulse" />
        </div>
      </aside>

      <main className="main">
        <header className="topbar">
          <div className="crumb">
            ⌂ <span>Security Operations</span>
            <b>›</b>{active}
          </div>

          <div className="searchbox">
            <Search size={17} />
            {dataSource === "Live Monitoring"
              ? "Live network monitoring"
              : selectedAnalysis?.filename || "Select a saved CSV analysis"}
          </div>

          <label className="analysis-source-control">
            <span>Data source</span>
            <select
              aria-label="Application data source"
              value={dataSource}
              onChange={event => setDataSource(event.target.value)}
            >
              <option>Live Monitoring</option>
              <option>CSV Analysis</option>
              <option>Combined</option>
            </select>
          </label>
          <label className="analysis-session-control">
            <span>CSV session</span>
            <select
              aria-label="Selected CSV analysis session"
              value={selectedAnalysisId}
              onChange={event => selectAnalysis(event.target.value)}
            >
              <option value="">No session selected</option>
              {analyses.map(item => (
                <option key={item.analysis_id} value={item.analysis_id}>
                  {item.filename} · {item.status}
                </option>
              ))}
            </select>
          </label>
          <Bell size={20} />
          <div className="avatar">A</div>
          <b>Admin</b>
          <ChevronDown size={15} />
        </header>

        <section className="content">
          {active === "Global Threat Map" ? (
            <GlobalThreatMap />
          ) : active === "CSV Analysis" ? (
            <CsvAnalysis />
          ) : active === "Analysis History" ? (
            <AnalysisHistory onViewResults={() => setActive("Overview")} />
          ) : active === "Threat Detection" ? (
            <ThreatDetection />
          ) : active === "Attack Analysis" ? (
            <AttackAnalysis />
          ) : active === "Model Performance" ? (
            <ModelPerformance />
          ) : active === "Anomaly Detection" ? (
            <AnomalyDetection />
          ) : active === "Reports" ? (
            <Reports />
          ) : active === "Settings" ? (
            <SettingsPage
              interfaceId={interfaceId}
              onInterfaceChange={setInterfaceId}
              refreshInterval={refreshInterval}
              onRefreshIntervalChange={setRefreshInterval}
            />
          ) : active === "AI Explainability" ? (
            <AiExplainability />
          ) : (
            <>
          <div className="heading">
            <div className="globe-icon">
              <Globe2 size={39} />
            </div>

            <div>
              <h1>
                {active === "Overview"
                  ? "Global Threat Intelligence"
                  : active}
              </h1>
              <p>
                CyberShield ML · Live Network Threat Detection
              </p>
            </div>

            <button className="range" onClick={refreshDashboard}>
              <Activity size={16} />
              Refresh Data
            </button>
          </div>

          <div className="metrics overview-metrics">
            <Metric
              icon={<Database />}
              label="Total detections"
              value={overviewTotal.toLocaleString()}
              color="blue"
              sub={`${(includeLive ? detectionCounts.live_count : 0).toLocaleString()} live · ${(includeCsv ? activeCsvAggregates.total_records : 0).toLocaleString()} historical`}
            />

            <Metric
              icon={<ShieldCheck />}
              label="Total attacks"
              value={overviewAttackCount.toLocaleString()}
              color="green"
              sub={`${overviewLiveAttacks.toLocaleString()} live · ${overviewHistoricalAttacks.toLocaleString()} historical`}
            />

            <Metric
              icon={<Activity />}
              label="Normal traffic"
              value={overviewNormalCount.toLocaleString()}
              color="purple"
              sub="Combined retained detections"
            />

            <Metric
              icon={<Crosshair />}
              label="Attack percentage"
              value={`${overviewAttackRate}%`}
              color="blue"
              sub="Attacks / retained detections"
            />

            <Metric
              icon={<Globe2 />}
              label="Active network flows"
              value={(capture.active_flows ?? 0).toLocaleString()}
              color="green"
              sub={running ? "Live capture running" : "Live capture stopped"}
            />

            <Metric
              icon={<ChartPie />}
              label="Attack families"
              value={overviewFamilies.toLocaleString()}
              color="purple"
              sub="Distinct detected families"
            />
          </div>
          <Panel
            title="Live Network Monitoring"
            icon={<Activity />}
            extra={
              <span className="live">
                <i style={{
                  background: running ? "#20df9a" : "#ffae32"
                }} />
                {captureState}
              </span>
            }
          >
            <div className="monitor-controls">
              <div className="interface-control">
                <label htmlFor="interface-id">
                  Network Interface
                </label>
                <input
                  id="interface-id"
                  type="number"
                  min="1"
                  value={interfaceId}
                  onChange={e => setInterfaceId(e.target.value)}
                  disabled={running || busy}
                />
              </div>

              <button
                className="capture-button start-button"
                onClick={startCapture}
                disabled={busy || running || !online}
              >
                ▶ Start Capture
              </button>

              <button
                className="capture-button stop-button"
                onClick={stopCapture}
                disabled={busy || !running}
              >
                ■ Stop Capture
              </button>

              <span className="monitor-refresh">
                <Activity size={14} />
                Auto refresh: {refreshInterval / 1000} seconds
              </span>
            </div>

            {message && (
              <div className="monitor-message">
                {message}
              </div>
            )}

            {api === "offline" && (
              <div className="monitor-message error-message">
                Backend unavailable. Check that FastAPI is running on
                port 8000.
              </div>
            )}

            <div className="capture-stats">
              <CaptureStat
                label="Packets Captured"
                value={capture.packets_captured}
              />
              <CaptureStat
                label="Flows Created"
                value={capture.flows_created}
              />
              <CaptureStat
                label="Flows Completed"
                value={capture.flows_completed}
              />
              <CaptureStat
                label="Flows Released"
                value={capture.flows_released}
              />
              <CaptureStat
                label="Flows Predicted"
                value={pipeline.flows_predicted}
              />
              <CaptureStat
                label="Prediction Errors"
                value={pipeline.prediction_errors}
              />
              <CaptureStat
                label="Latest Packet"
                value={capture.latest_packet_time ? formatTime(capture.latest_packet_time) : "—"}
              />
              <CaptureStat
                label="Latest Prediction"
                value={latestLiveDetection ? formatTime(latestLiveDetection) : "—"}
              />
            </div>
          </Panel>

          <div className="overview-charts">
            <Panel title="Attack versus normal" icon={<ChartPie />}>
              {detections.length ? (
                <div className="overview-chart-body">
                  <ResponsiveContainer width="100%" height="100%">
                    <PieChart>
                      <Pie
                        data={[
                          { name: "Attack", value: overviewAttackCount },
                          { name: "Normal", value: overviewNormalCount }
                        ]}
                        dataKey="value"
                        nameKey="name"
                        innerRadius="58%"
                        outerRadius="82%"
                        paddingAngle={2}
                      >
                        <Cell fill="#ef4444" />
                        <Cell fill="#14b8a6" />
                      </Pie>
                      <Tooltip contentStyle={{ background: "#041528", border: "1px solid #15527e" }} />
                    </PieChart>
                  </ResponsiveContainer>
                </div>
              ) : <div className="overview-empty">No detections available.</div>}
            </Panel>

            <Panel title="Recent detection activity" icon={<Activity />}>
              {overviewActivityChart.length ? (
                <div className="overview-chart-body">
                  <ResponsiveContainer width="100%" height="100%">
                    <BarChart data={overviewActivityChart}>
                      <CartesianGrid stroke="#123653" strokeDasharray="3 3" />
                      <XAxis dataKey="label" stroke="#9bb7d2" />
                      <YAxis allowDecimals={false} stroke="#6f91b1" />
                      <Tooltip contentStyle={{ background: "#041528", border: "1px solid #15527e" }} />
                      <Bar dataKey="count" fill="#2499ff" radius={[4, 4, 0, 0]} />
                    </BarChart>
                  </ResponsiveContainer>
                </div>
              ) : <div className="overview-empty">No timestamped detections available.</div>}
            </Panel>

            <Panel title="Attack family distribution" icon={<ChartNoAxesColumn />}>
              {overviewFamilyChart.length ? (
                <div className="overview-chart-body">
                  <ResponsiveContainer width="100%" height="100%">
                    <BarChart data={overviewFamilyChart} layout="vertical" margin={{ left: 18, right: 18 }}>
                      <CartesianGrid stroke="#123653" strokeDasharray="3 3" />
                      <XAxis type="number" allowDecimals={false} stroke="#6f91b1" />
                      <YAxis type="category" dataKey="name" width={95} stroke="#9bb7d2" />
                      <Tooltip contentStyle={{ background: "#041528", border: "1px solid #15527e" }} />
                      <Bar dataKey="count" fill="#ef4444" radius={[0, 4, 4, 0]} />
                    </BarChart>
                  </ResponsiveContainer>
                </div>
              ) : <div className="overview-empty">No attack family data available.</div>}
            </Panel>
          </div>

          <div className="map-grid">
            <Panel
              title="Global Threat Map"
              icon={<Globe2 />}
              extra={
                <span className="live">
                  <i /> {threatMap?.provider ? `Geolocated via ${threatMap.provider}` : "Geolocation unavailable"}
                </span>
              }
            >
              <LeafletThreatMap result={threatMap} />
            </Panel>

            <Panel
              title="Live Threat Intelligence"
              icon={<ShieldCheck />}
            >
              <div className="regions">
                <div className="region-list">
                  <Region
                    color="red"
                    name="Attack Predictions"
                    state={`${attackCount} in current prediction buffer`}
                  />
                  <Region
                    color="green"
                    name="Normal Traffic"
                    state={`${normalCount} in current prediction buffer`}
                  />
                  <Region
                    color="amber"
                    name="Attack Rate"
                    state={`${attackRate}% of current buffer`}
                  />
                  <Region
                    color="blue"
                    name="Pending Flows"
                    state={`${capture.pending_flows || 0} waiting`}
                  />
                </div>

                <div className="mini-map">
                  <Globe2 size={94} />
                  <span>
                    LIVE
                    <br />
                    ANALYSIS
                  </span>
                </div>
              </div>

              <div className="intel-alert">
                <CircleAlert size={18} />
                <div>
                  <b>{threatMap?.marker_count ? `${threatMap.marker_count} geolocated locations` : "No geolocated locations"}</b>
                  <small>
                    {threatMap?.filtered_record_count
                      ? `${threatMap.excluded_ip_count + threatMap.invalid_ip_count} private or invalid IPs excluded · ${threatMap.failed_geolocation_count || 0} geolocation lookups unavailable`
                      : "No detections are available for geolocation."}
                  </small>
                </div>
              </div>
            </Panel>
          </div>

          <div className="bottom-grid">
            <Panel
              title="Recent Threat Events"
              icon={<ChartNoAxesColumn />}
              extra={
                <button type="button" className="overview-view-button" onClick={() => setActive("Threat Detection")}>View all</button>
              }
            >
              <div className="table-wrap">
                <table>
                  <thead>
                    <tr>
                      <th>Time</th>
                      <th>Source IP</th>
                      <th>Destination IP</th>
                      <th>Classification</th>
                      <th>Attack Family</th>
                      <th>Confidence</th>
                      <th>Detection Source</th>
                    </tr>
                  </thead>

                  <tbody>
                    {recentEvents.map((item, index) => {
                      const attack =
                        item.classification === "Attack";

                      const color = attack ? "red" : "green";

                      return (
                        <tr key={`${item.timestamp}-${index}`}>
                          <td>{formatTime(item.timestamp)}</td>
                          <td>{item.source_ip || "—"}</td>
                          <td>{item.destination_ip || "—"}</td>
                          <td>
                            <span className={`pill ${color}`}>
                              {attack ? "Attack" : "Normal"}
                            </span>
                          </td>
                          <td>{item.attack_family || "—"}</td>
                          <td>{getConfidence(item)}</td>
                          <td>
                            <span className={item.source === "Live Capture" ? "pill blue" : "pill amber"}>
                              {item.source || "—"}
                            </span>
                          </td>
                        </tr>
                      );
                    })}

                    {recentEvents.length === 0 && (
                      <tr>
                        <td colSpan="7">
                          No detections available.
                        </td>
                      </tr>
                    )}
                  </tbody>
                </table>
              </div>

              <div className="sample-warning">
                Showing actual retained live and historical model detections.
                Predictions are not independently confirmed attacks.
              </div>
            </Panel>

            <Panel title="Model Status" icon={<Database />}>
              <Status
                name="Binary Classifier"
                detail="Normal vs Attack"
                state={
                  modelInfo?.binary_available
                    ? "AVAILABLE"
                    : "UNAVAILABLE"
                }
                color={
                  modelInfo?.binary_available ? "green" : "amber"
                }
              />

              <Status
                name="Multiclass Classifier"
                detail="Attack family prediction"
                state={
                  modelInfo?.multiclass_available
                    ? "AVAILABLE"
                    : "UNAVAILABLE"
                }
                color={
                  modelInfo?.multiclass_available ? "green" : "amber"
                }
              />

              <Status
                name="Live Capture"
                detail={`Interface ${capture.interface ?? "—"}`}
                state={running ? "RUNNING" : "STOPPED"}
                color={running ? "green" : "amber"}
              />

              <Status
                name="Prediction Pipeline"
                detail={`${pipeline.flows_received || 0} flows received`}
                state={
                  (pipeline.prediction_errors || 0) === 0
                    ? "HEALTHY"
                    : "ERRORS"
                }
                color={
                  (pipeline.prediction_errors || 0) === 0
                    ? "green"
                    : "red"
                }
              />
            </Panel>
          </div>

          <footer>
            CYBERSHIELD SOC · CIDDS-001 ML PIPELINE
            <span>
              Local time {now.toLocaleTimeString()}
            </span>
          </footer>
            </>
          )}
        </section>
      </main>
    </div>
  );
}

function Metric({ icon, label, value, color, sub }) {
  return (
    <div className={`metric ${color}`}>
      <div className="metric-icon">{icon}</div>
      <div>
        <small>{label}</small>
        <strong>{value}</strong>
        <em>{sub}</em>
      </div>
      <Activity className="metric-wave" />
    </div>
  );
}

function Panel({ title, icon, extra, children }) {
  return (
    <section className="panel">
      <div className="panel-head">
        <div>
          {icon}
          <b>{title}</b>
        </div>
        {extra}
      </div>
      {children}
    </section>
  );
}

function Region({ color, name, state }) {
  return (
    <div className="region">
      <i className={`dot ${color}`} />
      <div>
        <b>{name}</b>
        <small>{state}</small>
      </div>
    </div>
  );
}

function Status({ name, detail, state, color }) {
  return (
    <div className="status-row">
      <i className={`dot ${color}`} />
      <div>
        <b>{name}</b>
        <small>{detail}</small>
      </div>
      <span className={`pill ${color}`}>{state}</span>
    </div>
  );
}

function CaptureStat({ label, value }) {
  return (
    <div className="capture-stat">
      <small>{label}</small>
      <strong>{(value ?? 0).toLocaleString()}</strong>
    </div>
  );
}

