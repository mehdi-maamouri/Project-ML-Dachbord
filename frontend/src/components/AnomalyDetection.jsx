import { useEffect, useMemo, useState } from "react";
import {
  AlertCircle,
  Activity,
  BarChart3,
  RefreshCw,
  Search,
  ShieldAlert,
  Target
} from "lucide-react";
import {
  BarChart,
  Bar,
  CartesianGrid,
  Cell,
  Legend,
  PieChart,
  Pie,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis
} from "recharts";

const API_BASE = "http://127.0.0.1:8000";

function displayValue(value) {
  return value === null || value === undefined || value === "" ? "—" : String(value);
}

function formatTimestamp(value) {
  if (!value) return "—";
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? String(value) : date.toLocaleString();
}

function formatConfidence(value) {
  return value === null || value === undefined ? "—" : `${(Number(value) * 100).toFixed(1)}%`;
}

function countsBy(items, field) {
  const counts = new Map();
  items.forEach(item => {
    const value = item[field];
    if (value === null || value === undefined || value === "") return;
    counts.set(value, (counts.get(value) || 0) + 1);
  });
  return [...counts.entries()].map(([name, count]) => ({ name, count })).sort((a, b) => b.count - a.count);
}

export default function AnomalyDetection() {
  const [records, setRecords] = useState([]);
  const [metadata, setMetadata] = useState({});
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [source, setSource] = useState("All");
  const [status, setStatus] = useState("All");
  const [protocol, setProtocol] = useState("All");
  const [search, setSearch] = useState("");
  const [scoreMin, setScoreMin] = useState("");
  const [scoreMax, setScoreMax] = useState("");
  const [startTime, setStartTime] = useState("");
  const [endTime, setEndTime] = useState("");

  async function loadAnomalies() {
    setLoading(true);
    try {
      const response = await fetch(`${API_BASE}/api/anomalies?limit=20000`);
      const data = await response.json().catch(() => ({}));
      if (!response.ok) throw new Error(data.detail || data.message || `HTTP ${response.status}`);
      setRecords(Array.isArray(data.anomalies) ? data.anomalies : []);
      setMetadata(data);
      setError("");
    } catch (requestError) {
      setError(requestError.message || "Unable to load anomaly detection results.");
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    loadAnomalies();
  }, []);

  const protocols = useMemo(() => {
    return [...new Set(records.map(item => item.protocol).filter(Boolean))].sort();
  }, [records]);

  const filtered = useMemo(() => {
    const query = search.trim().toLowerCase();
    const minimum = scoreMin === "" ? null : Number(scoreMin);
    const maximum = scoreMax === "" ? null : Number(scoreMax);
    const start = startTime ? new Date(startTime).getTime() : null;
    const end = endTime ? new Date(endTime).getTime() : null;

    return records.filter(item => {
      if (source !== "All" && item.source !== source) return false;
      if (status !== "All" && item.anomaly_status !== status) return false;
      if (protocol !== "All" && item.protocol !== protocol) return false;

      if (query) {
        const searchable = `${item.source_ip || ""} ${item.destination_ip || ""}`.toLowerCase();
        if (!searchable.includes(query)) return false;
      }

      if (minimum !== null && !(item.anomaly_score_normalized >= minimum)) return false;
      if (maximum !== null && !(item.anomaly_score_normalized <= maximum)) return false;

      if (start || end) {
        if (!item.timestamp) return false;
        const timestamp = new Date(item.timestamp).getTime();
        if (Number.isNaN(timestamp)) return false;
        if (start && timestamp < start) return false;
        if (end && timestamp > end) return false;
      }

      return true;
    });
  }, [records, source, status, protocol, search, scoreMin, scoreMax, startTime, endTime]);

  const anomalous = filtered.filter(item => item.anomaly_status === "Anomalous");
  const normal = filtered.filter(item => item.anomaly_status === "Normal");
  const anomalyPercentage = filtered.length ? (anomalous.length / filtered.length * 100).toFixed(1) : "0.0";
  const averageScore = filtered.length
    ? filtered.reduce((sum, item) => sum + Number(item.anomaly_score_normalized || 0), 0) / filtered.length
    : null;

  const anomalyDistribution = [
    { name: "Normal", count: normal.length },
    { name: "Anomalous", count: anomalous.length }
  ];

  const scoreBins = useMemo(() => {
    const bins = Array.from({ length: 10 }, (_, index) => ({
      name: `${index * 10}-${(index + 1) * 10}`,
      count: 0
    }));
    filtered.forEach(item => {
      const value = Number(item.anomaly_score_normalized ?? 0);
      const binIndex = Math.min(9, Math.max(0, Math.floor(value * 10)));
      bins[binIndex].count += 1;
    });
    return bins;
  }, [filtered]);

  const activity = useMemo(() => {
    const buckets = new Map();
    anomalous.forEach(item => {
      if (!item.timestamp) return;
      const date = new Date(item.timestamp);
      if (Number.isNaN(date.getTime())) return;
      const bucket = new Date(date.getFullYear(), date.getMonth(), date.getDate(), date.getHours()).toISOString();
      buckets.set(bucket, (buckets.get(bucket) || 0) + 1);
    });
    return [...buckets.entries()].map(([timestamp, count]) => ({
      timestamp,
      label: new Date(timestamp).toLocaleString([], { month: "short", day: "numeric", hour: "2-digit" }),
      count
    })).sort((a, b) => a.timestamp.localeCompare(b.timestamp));
  }, [anomalous]);

  const topSourceIps = useMemo(() => countsBy(anomalous, "source_ip").slice(0, 8), [anomalous]);
  const topDestinationIps = useMemo(() => countsBy(anomalous, "destination_ip").slice(0, 8), [anomalous]);

  function resetFilters() {
    setSource("All");
    setStatus("All");
    setProtocol("All");
    setSearch("");
    setScoreMin("");
    setScoreMax("");
    setStartTime("");
    setEndTime("");
  }

  return (
    <div className="anomaly-page">
      <div className="heading anomaly-heading">
        <div className="globe-icon"><ShieldAlert size={38} /></div>
        <div><h1>Anomaly Detection</h1><p>Separate unsupervised anomaly scores independent of supervised attack predictions.</p></div>
        <button type="button" className="range" onClick={loadAnomalies} disabled={loading}><RefreshCw size={15} className={loading ? "anomaly-spinner" : ""} /> Refresh</button>
      </div>

      {error && <div className="csv-error anomaly-error" role="alert"><AlertCircle size={18}/><span>{error}</span></div>}

      <section className="panel anomaly-method-panel">
        <div className="panel-head"><div><Target /><b>Anomaly methodology</b></div><span className="live"><i /> Independent detector</span></div>
        <div className="anomaly-method-grid">
          <div><small>Algorithm</small><strong>{metadata.algorithm || "IsolationForest"}</strong></div>
          <div><small>Training data</small><strong>{metadata.training_data || "Normal CIDDS sample rows"}</strong></div>
          <div><small>Training rows</small><strong>{(metadata.training_rows || 14115).toLocaleString()}</strong></div>
          <div><small>Contamination</small><strong>{percent(metadata.contamination ?? 0.05)}</strong></div>
        </div>
        <p>{metadata.score_type || "Higher anomaly score means more anomalous."}</p>
        <p>{metadata.severity_method || "Severity uses percentile bands from training scores."}</p>
      </section>

      <section className="panel anomaly-filter-panel">
        <div className="panel-head"><div><Activity /><b>Anomaly filters</b></div><button type="button" className="anomaly-reset" onClick={resetFilters}>Reset filters</button></div>
        <div className="anomaly-toolbar">
          <label><span>Source</span><select value={source} onChange={event => setSource(event.target.value)}><option>All</option><option>Live Capture</option><option>Historical CSV</option></select></label>
          <label><span>Anomaly status</span><select value={status} onChange={event => setStatus(event.target.value)}><option>All</option><option>Normal</option><option>Anomalous</option></select></label>
          <label><span>Protocol</span><select value={protocol} onChange={event => setProtocol(event.target.value)}><option>All</option>{protocols.map(item => <option key={item}>{item}</option>)}</select></label>
          <label className="anomaly-search"><span>IP address</span><div><Search size={14}/><input value={search} onChange={event => setSearch(event.target.value)} placeholder="Source or destination IP"/></div></label>
          <label><span>Minimum score</span><input type="number" min="0" max="1" step="0.01" value={scoreMin} onChange={event => setScoreMin(event.target.value)} placeholder="0.00" /></label>
          <label><span>Maximum score</span><input type="number" min="0" max="1" step="0.01" value={scoreMax} onChange={event => setScoreMax(event.target.value)} placeholder="1.00" /></label>
          <label><span>Start date/time</span><input type="datetime-local" value={startTime} onChange={event => setStartTime(event.target.value)} /></label>
          <label><span>End date/time</span><input type="datetime-local" value={endTime} onChange={event => setEndTime(event.target.value)} /></label>
        </div>
      </section>

      <div className="anomaly-metrics">
        <div className="capture-stat"><small>Total analyzed</small><strong>{filtered.length.toLocaleString()}</strong></div>
        <div className="capture-stat"><small>Normal flows</small><strong className="anomaly-normal">{normal.length.toLocaleString()}</strong></div>
        <div className="capture-stat"><small>Anomalous flows</small><strong className="anomaly-danger">{anomalous.length.toLocaleString()}</strong></div>
        <div className="capture-stat"><small>Anomaly percentage</small><strong className="anomaly-amber">{anomalyPercentage}%</strong></div>
        <div className="capture-stat"><small>Average score</small><strong>{averageScore === null ? "—" : averageScore.toFixed(3)}</strong></div>
      </div>

      <div className="anomaly-chart-grid">
        <section className="panel"><div className="panel-head"><div><Activity/><b>Normal versus anomalous</b></div></div><div className="anomaly-chart-body">{filtered.length ? <ResponsiveContainer width="100%" height="100%"><PieChart><Pie data={anomalyDistribution} dataKey="count" nameKey="name" innerRadius="58%" outerRadius="82%" paddingAngle={2}><Cell fill="#14b8a6"/><Cell fill="#ef4444"/></Pie><Tooltip contentStyle={{ background:"#041528", border:"1px solid #15527e" }}/><Legend/></PieChart></ResponsiveContainer> : <div className="anomaly-empty">No anomaly records for these filters.</div>}</div></section>

        <section className="panel"><div className="panel-head"><div><BarChart3/><b>Anomaly score distribution</b></div></div><div className="anomaly-chart-body">{filtered.length ? <ResponsiveContainer width="100%" height="100%"><BarChart data={scoreBins}><CartesianGrid stroke="#123653" strokeDasharray="3 3"/><XAxis dataKey="name" stroke="#9bb7d2"/><YAxis allowDecimals={false} stroke="#6f91b1"/><Tooltip contentStyle={{ background:"#041528", border:"1px solid #15527e" }}/><Bar dataKey="count" fill="#2499ff" radius={[4,4,0,0]}/></BarChart></ResponsiveContainer> : <div className="anomaly-empty">No anomaly scores for these filters.</div>}</div></section>

        <section className="panel"><div className="panel-head"><div><Activity/><b>Anomaly activity over time</b></div></div><div className="anomaly-chart-body">{activity.length ? <ResponsiveContainer width="100%" height="100%"><BarChart data={activity}><CartesianGrid stroke="#123653" strokeDasharray="3 3"/><XAxis dataKey="label" stroke="#9bb7d2"/><YAxis allowDecimals={false} stroke="#6f91b1"/><Tooltip contentStyle={{ background:"#041528", border:"1px solid #15527e" }}/><Bar dataKey="count" fill="#f59e0b" radius={[4,4,0,0]}/></BarChart></ResponsiveContainer> : <div className="anomaly-empty">No timestamped anomalous records for these filters.</div>}</div></section>

        <section className="panel"><div className="panel-head"><div><Target/><b>Top anomalous source IPs</b></div></div><div className="anomaly-chart-body">{topSourceIps.length ? <ResponsiveContainer width="100%" height="100%"><BarChart data={topSourceIps} layout="vertical" margin={{left:20,right:18}}><CartesianGrid stroke="#123653" strokeDasharray="3 3"/><XAxis type="number" allowDecimals={false} stroke="#6f91b1"/><YAxis type="category" dataKey="name" width={105} stroke="#9bb7d2"/><Tooltip contentStyle={{ background:"#041528", border:"1px solid #15527e" }}/><Bar dataKey="count" fill="#a78bfa" radius={[0,4,4,0]}/></BarChart></ResponsiveContainer> : <div className="anomaly-empty">No source IP values in anomalous records.</div>}</div></section>

        <section className="panel"><div className="panel-head"><div><Target/><b>Top anomalous destination IPs</b></div></div><div className="anomaly-chart-body">{topDestinationIps.length ? <ResponsiveContainer width="100%" height="100%"><BarChart data={topDestinationIps} layout="vertical" margin={{left:20,right:18}}><CartesianGrid stroke="#123653" strokeDasharray="3 3"/><XAxis type="number" allowDecimals={false} stroke="#6f91b1"/><YAxis type="category" dataKey="name" width={105} stroke="#9bb7d2"/><Tooltip contentStyle={{ background:"#041528", border:"1px solid #15527e" }}/><Bar dataKey="count" fill="#ec4899" radius={[0,4,4,0]}/></BarChart></ResponsiveContainer> : <div className="anomaly-empty">No destination IP values in anomalous records.</div>}</div></section>
      </div>

      <section className="panel anomaly-records-panel">
        <div className="panel-head"><div><ShieldAlert/><b>Detailed anomaly records</b></div><span className="live"><i/> {filtered.length.toLocaleString()} records</span></div>
        <div className="table-wrap"><table className="anomaly-table"><thead><tr><th>Timestamp</th><th>Source</th><th>Source IP</th><th>Destination IP</th><th>Protocol</th><th>ML classification</th><th>Attack family</th><th>Anomaly status</th><th>Severity</th><th>Score</th></tr></thead><tbody>{filtered.slice(0,50).map(item => <tr key={item.id || `${item.source}-${item.row}-${item.timestamp}`}><td>{formatTimestamp(item.timestamp)}</td><td>{displayValue(item.source)}</td><td>{displayValue(item.source_ip)}</td><td>{displayValue(item.destination_ip)}</td><td>{displayValue(item.protocol)}</td><td><span className={item.classification === "Attack" ? "pill red" : "pill green"}>{displayValue(item.classification)}</span></td><td>{displayValue(item.attack_family)}</td><td><span className={item.anomaly_status === "Anomalous" ? "pill red" : "pill green"}>{displayValue(item.anomaly_status)}</span></td><td>{displayValue(item.anomaly_severity)}</td><td>{item.anomaly_score_normalized === null || item.anomaly_score_normalized === undefined ? "—" : Number(item.anomaly_score_normalized).toFixed(3)}</td></tr>)}</tbody></table></div>
        {!filtered.length && <div className="anomaly-empty anomaly-table-empty">No anomaly records match the current filters.</div>}
      </section>

      <div className="anomaly-source-note">Live anomaly records require completed live flows. Historical results are real sample predictions and Isolation Forest scores.</div>
    </div>
  );
}

function percent(value) {
  return `${(Number(value) * 100).toFixed(1)}%`;
}
