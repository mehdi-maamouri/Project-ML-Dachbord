import { useEffect, useMemo, useState } from "react";
import { AlertCircle, Globe2, RefreshCw, Target } from "lucide-react";
import LeafletThreatMap from "./LeafletThreatMap.jsx";
import { useAnalysisContext } from "../AnalysisContext.jsx";

const API_BASE = "http://127.0.0.1:8000";
const CSV_MAP_CACHE_TTL_MS = 5 * 60 * 1000;
const csvMapCache = new Map();
const mapRequests = new Map();

async function requestThreatMap(url, cacheCompletedCsv, forceRefresh = false) {
  if (forceRefresh) csvMapCache.delete(url);
  if (cacheCompletedCsv && !forceRefresh) {
    const cached = csvMapCache.get(url);
    if (cached && cached.expiresAt > Date.now()) return cached.result;
    csvMapCache.delete(url);
  }

  let request = mapRequests.get(url);
  if (!request) {
    request = (async () => {
      const response = await fetch(url);
      const data = await response.json().catch(() => ({}));
      if (!response.ok) throw new Error(data.detail || data.message || `HTTP ${response.status}`);
      return data;
    })();
    mapRequests.set(url, request);
  }

  try {
    const result = await request;
    if (cacheCompletedCsv) {
      if (csvMapCache.size >= 8) csvMapCache.delete(csvMapCache.keys().next().value);
      csvMapCache.set(url, {
        result,
        expiresAt: Date.now() + CSV_MAP_CACHE_TTL_MS
      });
    }
    return result;
  } finally {
    if (mapRequests.get(url) === request) mapRequests.delete(url);
  }
}

function projectLongitude(longitude) {
  return ((longitude + 180) / 360) * 1000;
}

function projectLatitude(latitude) {
  return ((90 - latitude) / 180) * 470;
}

function displayValue(value) {
  return value === null || value === undefined || value === "" ? "—" : String(value);
}

export default function GlobalThreatMap() {
  const { dataSource, selectedAnalysis, selectedAnalysisId } = useAnalysisContext();
  const [result, setResult] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [source, setSource] = useState("All");
  const [classification, setClassification] = useState("All");
  const [attackFamily, setAttackFamily] = useState("All");
  const [startTime, setStartTime] = useState("");
  const [endTime, setEndTime] = useState("");
  const [selected, setSelected] = useState(null);

  const families = useMemo(() => {
    if (selectedAnalysis && dataSource !== "Live Monitoring") {
      return Object.keys(selectedAnalysis.attack_family_distribution || {}).sort();
    }
    if (!result?.markers) return [];
    return [...new Set(result.markers.flatMap(marker => Object.keys(marker.attack_families || {})))].sort();
  }, [dataSource, result, selectedAnalysis]);

  async function loadThreatMap(forceRefresh = false) {
    setLoading(true);
    setError("");

    const parameters = new URLSearchParams({
      source,
      data_source: dataSource,
      classification,
      attack_family: attackFamily,
    });
    if (selectedAnalysisId && dataSource !== "Live Monitoring") {
      parameters.set("analysis_id", selectedAnalysisId);
    }
    if (startTime) parameters.set("start_time", startTime);
    if (endTime) parameters.set("end_time", endTime);

    try {
      const url = `${API_BASE}/api/threat-map?${parameters}`;
      const data = await requestThreatMap(
        url,
        dataSource === "CSV Analysis" && selectedAnalysis?.status === "completed",
        forceRefresh
      );
      setResult(data);
      setSelected(null);
    } catch (requestError) {
      setError(requestError.message || "Unable to load geolocated threat data.");
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    loadThreatMap();
  }, [
    source,
    classification,
    attackFamily,
    startTime,
    endTime,
    dataSource,
    selectedAnalysisId,
  ]);

  function resetFilters() {
    setSource("All");
    setClassification("All");
    setAttackFamily("All");
    setStartTime("");
    setEndTime("");
  }

  const markers = result?.markers || [];
  const connections = result?.connections || [];
  const unfilteredCsvView = Boolean(
    selectedAnalysis
    && dataSource === "CSV Analysis"
    && source === "All"
    && classification === "All"
    && attackFamily === "All"
    && !startTime
    && !endTime
  );
  const filteredRecordCount = result?.filtered_record_count
    ?? (unfilteredCsvView ? selectedAnalysis.total_records : 0);
  const emptyMapTitle = !result?.filtered_record_count
    ? "No detections available"
    : result.eligible_public_ip_count
      ? "Public IP geolocation unavailable"
      : "No public IPs among the endpoints checked";
  const emptyMapDescription = !result?.filtered_record_count
    ? "No real public-IP detection coordinates are available."
    : result.eligible_public_ip_count
      ? `${result.failed_geolocation_count || 0} of ${result.eligible_public_ip_count} eligible public IP lookups did not resolve.`
      : `${result.excluded_ip_count || 0} private/reserved and ${result.invalid_ip_count || 0} invalid/non-IP endpoints were skipped; only public IPs can be geolocated.`;
  const providerLabel = loading
    ? "Loading geolocation..."
    : result?.provider || "Provider unavailable";
  const providerStatusClass = loading
    ? "threat-map-status-loading"
    : error || !result?.provider
      ? "threat-map-status-unavailable"
      : "threat-map-status-configured";

  return (
    <div className="threat-map-page">
      <div className="heading threat-map-heading">
        <div className="globe-icon"><Globe2 size={38} /></div>
        <div><h1>Global Threat Map</h1><p>Public IP network-location estimates from real detection records.</p></div>
        <button type="button" className="range" onClick={() => loadThreatMap(true)} disabled={loading}><RefreshCw size={15} className={loading ? "threat-map-spinner" : ""}/> Refresh</button>
      </div>

      {error && <div className="csv-error threat-map-error" role="alert"><AlertCircle size={18}/><span>{error}</span></div>}
      {loading && unfilteredCsvView && (
        <p role="status">Loading geolocation aggregates for {selectedAnalysis.filename}; the saved session contains {selectedAnalysis.total_records.toLocaleString()} detections.</p>
      )}

      <section className="panel threat-map-filter-panel">
        <div className="panel-head"><div><Target/><b>Map filters</b></div><button type="button" className="threat-map-reset" onClick={resetFilters}>Reset filters</button></div>
        <div className="threat-map-toolbar">
          <label><span>Source</span><select value={source} onChange={event => setSource(event.target.value)}><option>All</option><option>Live Capture</option><option>Historical CSV</option></select></label>
          <label><span>Classification</span><select value={classification} onChange={event => setClassification(event.target.value)}><option>All</option><option>Attack</option><option>Normal</option></select></label>
          <label><span>Attack family</span><select value={attackFamily} onChange={event => setAttackFamily(event.target.value)}><option>All</option>{families.map(family => <option key={family}>{family}</option>)}</select></label>
          <label><span>Start date/time</span><input type="datetime-local" value={startTime} onChange={event => setStartTime(event.target.value)} /></label>
          <label><span>End date/time</span><input type="datetime-local" value={endTime} onChange={event => setEndTime(event.target.value)} /></label>
        </div>
      </section>

      <div className="threat-map-metrics">
        <div className="capture-stat"><small>Filtered detections</small><strong>{filteredRecordCount.toLocaleString()}</strong></div>
        <div className="capture-stat"><small>Eligible public IPs</small><strong>{loading ? "…" : (result?.eligible_public_ip_count ?? 0).toLocaleString()}</strong></div>
        <div className="capture-stat"><small>Map locations</small><strong>{loading ? "…" : (result?.marker_count ?? 0).toLocaleString()}</strong></div>
        <div className="capture-stat"><small>Private/invalid excluded</small><strong>{loading ? "…" : ((result?.excluded_ip_count ?? 0) + (result?.invalid_ip_count ?? 0)).toLocaleString()}</strong></div>
      </div>

      <section className="panel threat-map-panel">
        <div className="panel-head"><div><Globe2/><b>Geolocated network locations</b></div><span className={`live ${providerStatusClass}`}><i/> {providerLabel}</span></div>
        <div className="threat-map-layout">
          <div className="threat-map-canvas">
            <LeafletThreatMap result={result} />
            {/* Real geographic rendering is provided by Leaflet. */}
            {!loading && !markers.length && (
              <div className="threat-map-empty">
                <strong>{emptyMapTitle}</strong>
                <span>{emptyMapDescription}</span>
              </div>
            )}
          </div>

          <aside className="threat-map-details">
            {selected ? (
              <>
                <div className="threat-map-details-head"><div><small>Selected network location</small><strong>{selected.city || selected.country || "Unknown location"}</strong></div><span>{selected.count} records</span></div>
                <div className="threat-map-detail-grid">
                  <div><small>Country</small><strong>{displayValue(selected.country)}</strong></div>
                  <div><small>Region</small><strong>{displayValue(selected.region)}</strong></div>
                  <div><small>Latitude</small><strong>{selected.latitude.toFixed(5)}</strong></div>
                  <div><small>Longitude</small><strong>{selected.longitude.toFixed(5)}</strong></div>
                  <div><small>Attack count</small><strong>{selected.attack_count}</strong></div>
                  <div><small>Normal count</small><strong>{selected.normal_count}</strong></div>
                </div>
                <p className="threat-map-notice">IP registration/network-estimated location. This does not identify an exact attacker or device.</p>
                <h3>Recent detections</h3>
                <div className="threat-map-records">{selected.records.map((record, index) => (
                  <div key={`${record.source_ip}-${record.destination_ip}-${index}`}>
                    <span className={record.classification === "Attack" ? "pill red" : "pill green"}>{displayValue(record.classification)}</span>
                    <strong>{displayValue(record.source_ip)} → {displayValue(record.destination_ip)}</strong>
                    <small>{displayValue(record.attack_family)} · {displayValue(record.timestamp)}</small>
                  </div>
                ))}</div>
              </>
            ) : (
              <div className="threat-map-details-empty"><Globe2 size={34}/><strong>No location selected</strong><span>Select a marker to inspect real network-location records.</span></div>
            )}
          </aside>
        </div>
        <div className="threat-map-provider"><strong>Provider:</strong> {providerLabel} · {result?.accuracy_notice || "Coordinates are estimated network locations."} · {loading ? "…" : (result?.connection_count || 0)} verified connections</div>
      </section>
    </div>
  );
}
