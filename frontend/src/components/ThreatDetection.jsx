import { useEffect, useMemo, useState } from "react";
import {
  AlertCircle,
  ArrowDownUp,
  ChevronLeft,
  ChevronRight,
  Database,
  RefreshCw,
  Search,
  ShieldCheck,
  X
} from "lucide-react";
import { useAnalysisContext } from "../AnalysisContext.jsx";

const API_BASE = "http://127.0.0.1:8000";
const PAGE_SIZE = 15;

function displayValue(value) {
  return value === null || value === undefined || value === ""
    ? "—"
    : String(value);
}

function formatTimestamp(value) {
  if (!value) return "—";
  const date = new Date(value);
  return Number.isNaN(date.getTime())
    ? String(value)
    : date.toLocaleString();
}

function formatConfidence(value) {
  if (value === null || value === undefined) return "—";
  return `${(Number(value) * 100).toFixed(1)}%`;
}

export default function ThreatDetection() {
  const { dataSource, selectedAnalysis, selectedAnalysisId } = useAnalysisContext();
  const [detections, setDetections] = useState([]);
  const [counts, setCounts] = useState({
    count: 0,
    live_count: 0,
    historical_count: 0,
    attack_count: 0,
  });
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [search, setSearch] = useState("");
  const [classification, setClassification] = useState("All");
  const [attackFamily, setAttackFamily] = useState("All");
  const [sortKey, setSortKey] = useState("timestamp");
  const [sortDirection, setSortDirection] = useState("desc");
  const [page, setPage] = useState(1);
  const [selected, setSelected] = useState(null);

  async function loadDetections() {
    try {
      const parameters = new URLSearchParams({
        page: String(page),
        page_size: String(PAGE_SIZE),
        data_source: dataSource,
        classification,
        attack_family: attackFamily,
        search,
      });
      if (selectedAnalysisId && dataSource !== "Live Monitoring") {
        parameters.set("analysis_id", selectedAnalysisId);
      }
      const response = await fetch(`${API_BASE}/api/detections?${parameters}`);
      const data = await response.json().catch(() => ({}));

      if (!response.ok) {
        throw new Error(data.detail || data.message || `HTTP ${response.status}`);
      }

      setDetections(Array.isArray(data.detections) ? data.detections : []);
      setCounts({
        count: data.count ?? 0,
        live_count: data.live_count ?? 0,
        historical_count: data.historical_count ?? 0,
        attack_count: data.attack_count ?? 0,
      });
      setError("");
    } catch (requestError) {
      setError(requestError.message || "Unable to load detections.");
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    loadDetections();
    if (dataSource === "CSV Analysis") return undefined;
    const timer = setInterval(loadDetections, 2000);
    return () => clearInterval(timer);
  }, [
    page,
    classification,
    attackFamily,
    search,
    dataSource,
    selectedAnalysisId,
  ]);

  const families = useMemo(() => {
    return [...new Set([
      ...Object.keys(selectedAnalysis?.attack_family_distribution || {}),
      ...detections.map(item => item.attack_family).filter(Boolean),
    ])].sort();
  }, [detections, selectedAnalysis]);

  const filtered = useMemo(() => {
    const query = search.trim().toLowerCase();

    const matches = detections.filter(item => {
      const searchable = [
        item.timestamp,
        item.source,
        item.source_ip,
        item.destination_ip,
        item.source_port,
        item.destination_port,
        item.protocol,
        item.classification,
        item.attack_family,
        item.confidence
      ].join(" ").toLowerCase();

      return (!query || searchable.includes(query))
        && (classification === "All" || item.classification === classification)
        && (attackFamily === "All" || item.attack_family === attackFamily);
    });

    return [...matches].sort((left, right) => {
      const leftValue = left[sortKey];
      const rightValue = right[sortKey];

      let comparison;
      if (typeof leftValue === "number" && typeof rightValue === "number") {
        comparison = leftValue - rightValue;
      } else {
        comparison = String(leftValue ?? "").localeCompare(String(rightValue ?? ""), undefined, { numeric: true });
      }

      return sortDirection === "asc" ? comparison : -comparison;
    });
  }, [detections, search, classification, attackFamily, sortKey, sortDirection]);

  useEffect(() => setPage(1), [search, classification, attackFamily]);

  const pageCount = Math.max(1, Math.ceil(counts.count / PAGE_SIZE));
  const safePage = Math.min(page, pageCount);
  const paged = filtered;
  const attackMetric = classification === "Attack"
    ? counts.count
    : classification === "Normal"
      ? 0
      : counts.attack_count;

  function changeSort(key) {
    if (sortKey === key) {
      setSortDirection(current => current === "asc" ? "desc" : "asc");
    } else {
      setSortKey(key);
      setSortDirection(key === "timestamp" ? "desc" : "asc");
    }
  }

  const sortHeader = (label, key) => (
    <th>
      <button type="button" className="th-sort" onClick={() => changeSort(key)}>
        {label} <ArrowDownUp size={12} />
      </button>
    </th>
  );

  return (
    <div className="threat-page">
      <div className="heading threat-heading">
        <div className="globe-icon"><ShieldCheck size={38} /></div>
        <div>
          <h1>Threat Detection</h1>
          <p>{dataSource} detections{selectedAnalysis?.filename ? ` · ${selectedAnalysis.filename}` : ""}.</p>
        </div>
        <button type="button" className="range" onClick={loadDetections} disabled={loading}>
          <RefreshCw size={15} className={loading ? "threat-spinner" : ""} /> Refresh
        </button>
      </div>

      <div className="threat-metrics">
        <div className="capture-stat"><small>Total detections</small><strong>{counts.count.toLocaleString()}</strong></div>
        <div className="capture-stat"><small>Live capture</small><strong>{counts.live_count.toLocaleString()}</strong></div>
        <div className="capture-stat"><small>Historical CSV</small><strong>{counts.historical_count.toLocaleString()}</strong></div>
        <div className="capture-stat"><small>Attacks</small><strong className="threat-attack-value">{attackMetric.toLocaleString()}</strong></div>
      </div>

      {error && (
        <div className="csv-error threat-error" role="alert">
          <AlertCircle size={18} /><span>{error}</span>
        </div>
      )}

      <section className="panel threat-table-panel">
        <div className="panel-head">
          <div><Database /><b>Detection records</b></div>
          <span className="live"><i /> Real model output</span>
        </div>

        <div className="threat-toolbar">
          <label className="threat-search">
            <Search size={16} />
            <input
              value={search}
              onChange={event => setSearch(event.target.value)}
              placeholder="Search IP, port, protocol, family..."
            />
          </label>

          <label className="threat-filter">
            <span>Classification</span>
            <select value={classification} onChange={event => setClassification(event.target.value)}>
              <option>All</option><option>Attack</option><option>Normal</option>
            </select>
          </label>

          <label className="threat-filter">
            <span>Attack family</span>
            <select value={attackFamily} onChange={event => setAttackFamily(event.target.value)}>
              <option>All</option>
              {families.map(family => <option key={family}>{family}</option>)}
            </select>
          </label>
        </div>

        <div className="threat-table-wrap">
          <table className="threat-table">
            <thead>
              <tr>
                {sortHeader("Timestamp", "timestamp")}
                {sortHeader("Source", "source")}
                {sortHeader("Source IP", "source_ip")}
                {sortHeader("Destination IP", "destination_ip")}
                {sortHeader("Src port", "source_port")}
                {sortHeader("Dst port", "destination_port")}
                {sortHeader("Protocol", "protocol")}
                {sortHeader("Classification", "classification")}
                {sortHeader("Attack family", "attack_family")}
                {sortHeader("Confidence", "confidence")}
              </tr>
            </thead>
            <tbody>
              {paged.map(item => (
                <tr key={item.id || `${item.source}-${item.timestamp}-${item.row}`} onClick={() => setSelected(item)}>
                  <td>{formatTimestamp(item.timestamp)}</td>
                  <td><span className={item.source === "Live Capture" ? "pill blue" : "pill amber"}>{item.source}</span></td>
                  <td>{displayValue(item.source_ip)}</td>
                  <td>{displayValue(item.destination_ip)}</td>
                  <td>{displayValue(item.source_port)}</td>
                  <td>{displayValue(item.destination_port)}</td>
                  <td>{displayValue(item.protocol)}</td>
                  <td><span className={item.classification === "Attack" ? "pill red" : "pill green"}>{displayValue(item.classification)}</span></td>
                  <td>{displayValue(item.attack_family)}</td>
                  <td>{formatConfidence(item.confidence)}</td>
                </tr>
              ))}
              {!loading && !paged.length && (
                <tr><td className="threat-empty" colSpan="10">No detections match the current filters or no detections are available.</td></tr>
              )}
            </tbody>
          </table>
        </div>

        <div className="threat-pagination">
          <span>{counts.count ? `${(safePage - 1) * PAGE_SIZE + 1}-${Math.min(safePage * PAGE_SIZE, counts.count)} of ${counts.count}` : "0 records"}</span>
          <div>
            <button type="button" onClick={() => setPage(current => Math.max(1, current - 1))} disabled={safePage <= 1} aria-label="Previous page"><ChevronLeft size={16} /></button>
            <span>Page {safePage} of {pageCount}</span>
            <button type="button" onClick={() => setPage(current => Math.min(pageCount, current + 1))} disabled={safePage >= pageCount} aria-label="Next page"><ChevronRight size={16} /></button>
          </div>
        </div>
      </section>

      {selected && (
        <aside className="threat-details" aria-label="Detection details">
          <div className="threat-details-head">
            <div><small>Detection details</small><strong>{selected.classification || "Unknown"}</strong></div>
            <button type="button" onClick={() => setSelected(null)} aria-label="Close detection details"><X size={18} /></button>
          </div>
          <div className="threat-details-grid">
            <div><small>Timestamp</small><strong>{formatTimestamp(selected.timestamp)}</strong></div>
            <div><small>Source</small><strong>{displayValue(selected.source)}</strong></div>
            <div><small>Source IP</small><strong>{displayValue(selected.source_ip)}</strong></div>
            <div><small>Destination IP</small><strong>{displayValue(selected.destination_ip)}</strong></div>
            <div><small>Source port</small><strong>{displayValue(selected.source_port)}</strong></div>
            <div><small>Destination port</small><strong>{displayValue(selected.destination_port)}</strong></div>
            <div><small>Protocol</small><strong>{displayValue(selected.protocol)}</strong></div>
            <div><small>Attack family</small><strong>{displayValue(selected.attack_family)}</strong></div>
            <div><small>Confidence</small><strong>{formatConfidence(selected.confidence)}</strong></div>
            <div><small>Attack probability</small><strong>{formatConfidence(selected.attack_probability)}</strong></div>
            <div><small>Family confidence</small><strong>{formatConfidence(selected.family_confidence)}</strong></div>
            {selected.filename && <div><small>CSV file</small><strong>{selected.filename}</strong></div>}
            {selected.row && <div><small>CSV row</small><strong>{selected.row}</strong></div>}
          </div>
        </aside>
      )}
    </div>
  );
}
