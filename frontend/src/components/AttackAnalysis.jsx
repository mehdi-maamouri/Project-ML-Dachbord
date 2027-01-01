import { useEffect, useMemo, useState } from "react";
import {
  AlertCircle,
  Crosshair,
  RefreshCw,
  Search,
  ShieldAlert,
  ShieldCheck,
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
  if (value === null || value === undefined) return "—";
  return `${(Number(value) * 100).toFixed(1)}%`;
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

function timestampBucket(value) {
  if (!value) return null;
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return null;
  return new Date(date.getFullYear(), date.getMonth(), date.getDate(), date.getHours()).toISOString();
}

export default function AttackAnalysis() {
  const [detections, setDetections] = useState([]);
  const [counts, setCounts] = useState({ count: 0, live_count: 0, historical_count: 0 });
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [source, setSource] = useState("All");
  const [family, setFamily] = useState("All");
  const [protocol, setProtocol] = useState("All");
  const [search, setSearch] = useState("");
  const [startTime, setStartTime] = useState("");
  const [endTime, setEndTime] = useState("");
  const [selectedFamily, setSelectedFamily] = useState("");

  async function loadDetections() {
    try {
      const response = await fetch(`${API_BASE}/api/detections?limit=20000`);
      const data = await response.json().catch(() => ({}));
      if (!response.ok) throw new Error(data.detail || data.message || `HTTP ${response.status}`);
      setDetections(Array.isArray(data.detections) ? data.detections : []);
      setCounts({ count: data.count ?? 0, live_count: data.live_count ?? 0, historical_count: data.historical_count ?? 0 });
      setError("");
    } catch (requestError) {
      setError(requestError.message || "Unable to load attack analytics.");
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    loadDetections();
    const timer = setInterval(loadDetections, 5000);
    return () => clearInterval(timer);
  }, []);

  const families = useMemo(() => countsBy(detections.filter(item => item.classification === "Attack"), "attack_family"), [detections]);
  const protocols = useMemo(() => [...new Set(detections.map(item => item.protocol).filter(Boolean))].sort(), [detections]);

  useEffect(() => {
    if (!selectedFamily && families.length) setSelectedFamily(families[0].name);
  }, [families, selectedFamily]);

  const filtered = useMemo(() => {
    const query = search.trim().toLowerCase();
    const start = startTime ? new Date(startTime).getTime() : null;
    const end = endTime ? new Date(endTime).getTime() : null;

    return detections.filter(item => {
      if (source !== "All" && item.source !== source) return false;
      if (family !== "All" && item.attack_family !== family) return false;
      if (protocol !== "All" && item.protocol !== protocol) return false;

      if (query) {
        const searchable = `${item.source_ip || ""} ${item.destination_ip || ""}`.toLowerCase();
        if (!searchable.includes(query)) return false;
      }

      if (start || end) {
        const timestamp = item.timestamp ? new Date(item.timestamp).getTime() : null;
        if (timestamp === null || Number.isNaN(timestamp)) return false;
        if (start && timestamp < start) return false;
        if (end && timestamp > end) return false;
      }

      return true;
    });
  }, [detections, source, family, protocol, search, startTime, endTime]);

  const attacks = useMemo(() => filtered.filter(item => item.classification === "Attack"), [filtered]);
  const normalCount = filtered.filter(item => item.classification === "Normal").length;
  const attackPercentage = filtered.length ? (attacks.length / filtered.length * 100).toFixed(1) : "0.0";
  const familyDistribution = useMemo(() => countsBy(attacks, "attack_family"), [attacks]);
  const protocolDistribution = useMemo(() => countsBy(attacks, "protocol"), [attacks]);
  const topSourceIps = useMemo(() => countsBy(attacks, "source_ip").slice(0, 8), [attacks]);
  const topDestinationIps = useMemo(() => countsBy(attacks, "destination_ip").slice(0, 8), [attacks]);

  const activity = useMemo(() => {
    const buckets = new Map();
    attacks.forEach(item => {
      const bucket = timestampBucket(item.timestamp);
      if (!bucket) return;
      buckets.set(bucket, (buckets.get(bucket) || 0) + 1);
    });
    return [...buckets.entries()].map(([timestamp, count]) => ({
      timestamp,
      label: new Date(timestamp).toLocaleString([], { month: "short", day: "numeric", hour: "2-digit" }),
      count
    })).sort((a, b) => a.timestamp.localeCompare(b.timestamp));
  }, [attacks]);

  const liveAttackCount = attacks.filter(item => item.source === "Live Capture").length;
  const historicalAttackCount = attacks.filter(item => item.source === "Historical CSV").length;
  const uniqueSourceIps = new Set(attacks.map(item => item.source_ip).filter(Boolean)).size;
  const mostFrequentFamily = familyDistribution[0]?.name || "—";

  const selectedFamilyRecords = useMemo(() => {
    if (!selectedFamily) return [];
    return attacks.filter(item => item.attack_family === selectedFamily);
  }, [attacks, selectedFamily]);

  const selectedFamilyProtocols = useMemo(() => countsBy(selectedFamilyRecords, "protocol"), [selectedFamilyRecords]);
  const selectedFamilySources = useMemo(() => countsBy(selectedFamilyRecords, "source_ip").slice(0, 5), [selectedFamilyRecords]);
  const selectedFamilyDestinations = useMemo(() => countsBy(selectedFamilyRecords, "destination_ip").slice(0, 5), [selectedFamilyRecords]);
  const averageConfidence = useMemo(() => {
    const values = selectedFamilyRecords.map(item => item.confidence).filter(value => value !== null && value !== undefined);
    return values.length ? values.reduce((sum, value) => sum + Number(value), 0) / values.length : null;
  }, [selectedFamilyRecords]);

  function resetFilters() {
    setSource("All"); setFamily("All"); setProtocol("All"); setSearch(""); setStartTime(""); setEndTime("");
  }

  return (
    <div className="attack-page">
      <div className="heading attack-heading">
        <div className="globe-icon"><Crosshair size={38} /></div>
        <div><h1>Attack Analysis</h1><p>Real attack analytics from live capture and historical CSV detections.</p></div>
        <button type="button" className="range" onClick={loadDetections} disabled={loading}><RefreshCw size={15} className={loading ? "attack-spinner" : ""} /> Refresh</button>
      </div>

      {error && <div className="csv-error attack-error" role="alert"><AlertCircle size={18} /><span>{error}</span></div>}

      <section className="panel attack-filter-panel">
        <div className="panel-head"><div><Target /><b>Analysis filters</b></div><button type="button" className="attack-reset" onClick={resetFilters}>Reset filters</button></div>
        <div className="attack-toolbar">
          <label><span>Source</span><select value={source} onChange={event => setSource(event.target.value)}><option>All</option><option>Live Capture</option><option>Historical CSV</option></select></label>
          <label><span>Attack family</span><select value={family} onChange={event => setFamily(event.target.value)}><option>All</option>{families.map(item => <option key={item.name}>{item.name}</option>)}</select></label>
          <label><span>Protocol</span><select value={protocol} onChange={event => setProtocol(event.target.value)}><option>All</option>{protocols.map(item => <option key={item}>{item}</option>)}</select></label>
          <label className="attack-search"><span>IP address</span><div><Search size={14}/><input value={search} onChange={event => setSearch(event.target.value)} placeholder="Source or destination IP" /></div></label>
          <label><span>Start date/time</span><input type="datetime-local" value={startTime} onChange={event => setStartTime(event.target.value)} /></label>
          <label><span>End date/time</span><input type="datetime-local" value={endTime} onChange={event => setEndTime(event.target.value)} /></label>
        </div>
      </section>

      <div className="attack-metrics">
        <div className="capture-stat"><small>Total attacks</small><strong className="attack-red">{attacks.length.toLocaleString()}</strong><em>{liveAttackCount.toLocaleString()} live · {historicalAttackCount.toLocaleString()} historical</em></div>
        <div className="capture-stat"><small>Normal traffic</small><strong className="attack-green">{normalCount.toLocaleString()}</strong><em>Filtered detections</em></div>
        <div className="capture-stat"><small>Attack percentage</small><strong className="attack-amber">{attackPercentage}%</strong><em>Attacks / filtered records</em></div>
        <div className="capture-stat"><small>Attack families</small><strong>{familyDistribution.length.toLocaleString()}</strong><em>Most frequent: {mostFrequentFamily}</em></div>
        <div className="capture-stat"><small>Unique attack source IPs</small><strong>{uniqueSourceIps.toLocaleString()}</strong><em>Available IP fields only</em></div>
      </div>

      <div className="attack-chart-grid">
        <section className="panel attack-chart"><div className="panel-head"><div><ShieldAlert /><b>Attack family distribution</b></div><span className="live"><i /> Attack records</span></div><div className="attack-chart-body">{familyDistribution.length ? <ResponsiveContainer width="100%" height="100%"><BarChart data={familyDistribution} layout="vertical" margin={{ left: 18, right: 18 }}><CartesianGrid stroke="#123653" strokeDasharray="3 3"/><XAxis type="number" allowDecimals={false} stroke="#6f91b1"/><YAxis type="category" dataKey="name" width={95} stroke="#9bb7d2"/><Tooltip contentStyle={{ background:"#041528", border:"1px solid #15527e" }}/><Bar dataKey="count" fill="#ef4444" radius={[0,4,4,0]}/></BarChart></ResponsiveContainer> : <div className="attack-empty">No attack family data for these filters.</div>}</div></section>

        <section className="panel attack-chart"><div className="panel-head"><div><ShieldCheck /><b>Attack versus normal</b></div></div><div className="attack-chart-body">{filtered.length ? <ResponsiveContainer width="100%" height="100%"><PieChart><Pie data={[{ name:"Attack", value:attacks.length },{ name:"Normal", value:normalCount }]} dataKey="value" nameKey="name" innerRadius="58%" outerRadius="82%" paddingAngle={2}>{["#ef4444","#14b8a6"].map(color => <Cell key={color} fill={color}/>)}</Pie><Tooltip contentStyle={{ background:"#041528", border:"1px solid #15527e" }}/><Legend /></PieChart></ResponsiveContainer> : <div className="attack-empty">No detection records for these filters.</div>}</div></section>

        <section className="panel attack-chart"><div className="panel-head"><div><Crosshair /><b>Protocol distribution among attacks</b></div></div><div className="attack-chart-body">{protocolDistribution.length ? <ResponsiveContainer width="100%" height="100%"><BarChart data={protocolDistribution}><CartesianGrid stroke="#123653" strokeDasharray="3 3"/><XAxis dataKey="name" stroke="#9bb7d2"/><YAxis allowDecimals={false} stroke="#6f91b1"/><Tooltip contentStyle={{ background:"#041528", border:"1px solid #15527e" }}/><Bar dataKey="count" fill="#2499ff" radius={[4,4,0,0]}/></BarChart></ResponsiveContainer> : <div className="attack-empty">No attack protocol data for these filters.</div>}</div></section>

        <section className="panel attack-chart"><div className="panel-head"><div><Target /><b>Attack activity over time</b></div></div><div className="attack-chart-body">{activity.length ? <ResponsiveContainer width="100%" height="100%"><BarChart data={activity}><CartesianGrid stroke="#123653" strokeDasharray="3 3"/><XAxis dataKey="label" stroke="#9bb7d2"/><YAxis allowDecimals={false} stroke="#6f91b1"/><Tooltip contentStyle={{ background:"#041528", border:"1px solid #15527e" }}/><Bar dataKey="count" fill="#f59e0b" radius={[4,4,0,0]}/></BarChart></ResponsiveContainer> : <div className="attack-empty">No timestamped attack records for these filters.</div>}</div></section>

        <section className="panel attack-chart"><div className="panel-head"><div><Crosshair /><b>Top source IP addresses</b></div></div><div className="attack-chart-body">{topSourceIps.length ? <ResponsiveContainer width="100%" height="100%"><BarChart data={topSourceIps} layout="vertical" margin={{ left: 20, right: 18 }}><CartesianGrid stroke="#123653" strokeDasharray="3 3"/><XAxis type="number" allowDecimals={false} stroke="#6f91b1"/><YAxis type="category" dataKey="name" width={105} stroke="#9bb7d2"/><Tooltip contentStyle={{ background:"#041528", border:"1px solid #15527e" }}/><Bar dataKey="count" fill="#a78bfa" radius={[0,4,4,0]}/></BarChart></ResponsiveContainer> : <div className="attack-empty">No source IP values in the filtered attacks.</div>}</div></section>

        <section className="panel attack-chart"><div className="panel-head"><div><Crosshair /><b>Top destination IP addresses</b></div></div><div className="attack-chart-body">{topDestinationIps.length ? <ResponsiveContainer width="100%" height="100%"><BarChart data={topDestinationIps} layout="vertical" margin={{ left: 20, right: 18 }}><CartesianGrid stroke="#123653" strokeDasharray="3 3"/><XAxis type="number" allowDecimals={false} stroke="#6f91b1"/><YAxis type="category" dataKey="name" width={105} stroke="#9bb7d2"/><Tooltip contentStyle={{ background:"#041528", border:"1px solid #15527e" }}/><Bar dataKey="count" fill="#ec4899" radius={[0,4,4,0]}/></BarChart></ResponsiveContainer> : <div className="attack-empty">No destination IP values in the filtered attacks.</div>}</div></section>
      </div>

      <section className="panel attack-family-details">
        <div className="panel-head"><div><ShieldAlert /><b>Attack family details</b></div><label className="attack-family-select"><span>Family</span><select value={selectedFamily} onChange={event => setSelectedFamily(event.target.value)}><option value="">Select a family</option>{familyDistribution.map(item => <option key={item.name}>{item.name}</option>)}</select></label></div>
        {selectedFamily ? <div className="attack-details-body">
          <div className="attack-family-summary">
            <div className="capture-stat"><small>Detections</small><strong>{selectedFamilyRecords.length.toLocaleString()}</strong></div>
            <div className="capture-stat"><small>Average confidence</small><strong>{formatConfidence(averageConfidence)}</strong></div>
            <div className="capture-stat"><small>Protocols</small><strong>{selectedFamilyProtocols.length.toLocaleString()}</strong></div>
            <div className="capture-stat"><small>Related source IPs</small><strong>{selectedFamilySources.length.toLocaleString()}</strong></div>
            <div className="capture-stat"><small>Related destination IPs</small><strong>{selectedFamilyDestinations.length.toLocaleString()}</strong></div>
          </div>
          <div className="attack-family-lists">
            <div><h3>Protocols</h3>{selectedFamilyProtocols.length ? selectedFamilyProtocols.map(item => <div key={item.name}><span>{item.name}</span><strong>{item.count}</strong></div>) : <p>No protocol values.</p>}</div>
            <div><h3>Top source IPs</h3>{selectedFamilySources.length ? selectedFamilySources.map(item => <div key={item.name}><span>{item.name}</span><strong>{item.count}</strong></div>) : <p>No source IP values.</p>}</div>
            <div><h3>Top destination IPs</h3>{selectedFamilyDestinations.length ? selectedFamilyDestinations.map(item => <div key={item.name}><span>{item.name}</span><strong>{item.count}</strong></div>) : <p>No destination IP values.</p>}</div>
          </div>
          <div className="attack-representatives"><h3>Representative detections</h3><div className="table-wrap"><table><thead><tr><th>Timestamp</th><th>Source</th><th>Source IP</th><th>Destination IP</th><th>Protocol</th><th>Confidence</th></tr></thead><tbody>{selectedFamilyRecords.slice(0, 10).map(item => <tr key={item.id || `${item.source}-${item.row}-${item.timestamp}`}><td>{formatTimestamp(item.timestamp)}</td><td>{displayValue(item.source)}</td><td>{displayValue(item.source_ip)}</td><td>{displayValue(item.destination_ip)}</td><td>{displayValue(item.protocol)}</td><td>{formatConfidence(item.confidence)}</td></tr>)}</tbody></table></div></div>
        </div> : <div className="attack-empty attack-details-empty">Select an attack family to inspect it.</div>}
      </section>

      <div className="attack-source-note">Current data: {counts.live_count.toLocaleString()} live records · {counts.historical_count.toLocaleString()} historical records · {counts.count.toLocaleString()} total retained detections.</div>
    </div>
  );
}
