import { useEffect, useMemo, useState } from "react";
import {
  AlertCircle,
  Download,
  FileSpreadsheet,
  FileText,
  LoaderCircle,
  RefreshCw
} from "lucide-react";
import { useAnalysisContext } from "../AnalysisContext.jsx";

const API_BASE = "http://127.0.0.1:8000";

const REPORT_TYPES = [
  "Security Overview Report",
  "Attack Detection Report",
  "Attack Family Analysis Report",
  "Anomaly Detection Report",
  "Network Monitoring Report",
  "Model Performance Report",
  "AI Explainability Report"
];

function displayValue(value) {
  return value === null || value === undefined || value === "" ? "—" : String(value);
}

export default function Reports() {
  const { dataSource, setDataSource, selectedAnalysis, selectedAnalysisId } = useAnalysisContext();
  const [reportType, setReportType] = useState(REPORT_TYPES[0]);
  const [startTime, setStartTime] = useState("");
  const [endTime, setEndTime] = useState("");
  const [attackFamily, setAttackFamily] = useState("All");
  const [anomalyStatus, setAnomalyStatus] = useState("All");
  const [preview, setPreview] = useState(null);
  const [history, setHistory] = useState([]);
  const [families, setFamilies] = useState([]);
  const [loading, setLoading] = useState(false);
  const [exporting, setExporting] = useState("");
  const [error, setError] = useState("");

  async function requestJson(path, options) {
    const response = await fetch(`${API_BASE}${path}`, options);
    const data = await response.json().catch(() => ({}));
    if (!response.ok) throw new Error(data.detail || data.message || `HTTP ${response.status}`);
    return data;
  }

  async function loadContext() {
    try {
      if (dataSource !== "Live Monitoring" && selectedAnalysisId) {
        setFamilies(
          selectedAnalysis?.analysis_id === selectedAnalysisId
            ? Object.keys(selectedAnalysis.attack_family_distribution || {}).sort()
            : []
        );
        return;
      }
      const detections = await requestJson("/api/detections?limit=20000");
      setFamilies([...new Set(detections.detections
        ?.filter(item => item.classification === "Attack" && item.attack_family)
        .map(item => item.attack_family))].sort());
    } catch (requestError) {
      setError(requestError.message || "Unable to load report filters.");
    }
  }

  async function loadHistory() {
    try {
      const data = await requestJson("/api/reports/history");
      setHistory(Array.isArray(data.reports) ? data.reports : []);
    } catch (requestError) {
      setError(requestError.message || "Unable to load report history.");
    }
  }

  useEffect(() => {
    setPreview(null);
    setError("");
    loadContext();
    loadHistory();
  }, [dataSource, selectedAnalysisId]);

  useEffect(() => {
    if (
      dataSource !== "Live Monitoring"
      && selectedAnalysis?.analysis_id === selectedAnalysisId
    ) {
      setFamilies(
        Object.keys(selectedAnalysis.attack_family_distribution || {}).sort()
      );
    }
  }, [dataSource, selectedAnalysis, selectedAnalysisId]);

  function config() {
    return {
      report_type: reportType,
      source: dataSource,
      analysis_id: dataSource === "Live Monitoring" ? null : selectedAnalysisId || null,
      start_time: startTime || null,
      end_time: endTime || null,
      attack_family: attackFamily,
      anomaly_status: anomalyStatus
    };
  }

  async function generatePreview() {
    setLoading(true);
    setError("");
    try {
      const data = await requestJson("/api/reports/preview", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(config())
      });
      setPreview(data);
    } catch (requestError) {
      setPreview(null);
      setError(requestError.message || "Unable to generate report preview.");
    } finally {
      setLoading(false);
    }
  }

  async function exportReport(format) {
    setExporting(format);
    setError("");
    try {
      const response = await fetch(`${API_BASE}/api/reports/export`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ ...config(), format })
      });

      if (!response.ok) {
        const data = await response.json().catch(() => ({}));
        throw new Error(data.detail || data.message || `HTTP ${response.status}`);
      }

      const blob = await response.blob();
      const disposition = response.headers.get("Content-Disposition") || "";
      const filenameMatch = disposition.match(/filename=([^;]+)/i);
      const filename = filenameMatch?.[1]?.replaceAll('"', '')
        || `cybershield-report.${format.toLowerCase()}`;

      const url = URL.createObjectURL(blob);
      const link = document.createElement("a");
      link.href = url;
      link.download = filename;
      document.body.appendChild(link);
      link.click();
      link.remove();
      URL.revokeObjectURL(url);

      await loadHistory();
    } catch (requestError) {
      setError(requestError.message || `Unable to export ${format}.`);
    } finally {
      setExporting("");
    }
  }

  const previewRecords = preview?.records || [];
  const previewStats = preview?.statistics || {};
  const canExport = useMemo(() => {
    if (!preview) return false;
    if (["Model Performance Report", "AI Explainability Report", "Network Monitoring Report"].includes(reportType)) return true;
    return (preview.statistics?.total_records ?? previewRecords.length) > 0;
  }, [preview, previewRecords.length, reportType]);

  return (
    <div className="reports-page">
      <div className="heading reports-heading">
        <div className="globe-icon"><FileText size={38} /></div>
        <div><h1>Reports</h1><p>Generate genuine CyberShield reports from retained application data.</p></div>
        <button type="button" className="range" onClick={() => { loadContext(); loadHistory(); }}><RefreshCw size={15} /> Refresh</button>
      </div>

      {error && <div className="csv-error reports-error" role="alert"><AlertCircle size={18}/><span>{error}</span></div>}

      <section className="panel reports-config-panel">
        <div className="panel-head"><div><FileText /><b>Report configuration</b></div><span className="live"><i /> Real application data</span></div>
        <div className="reports-config-grid">
          <label><span>Report type</span><select value={reportType} onChange={event => { setReportType(event.target.value); setPreview(null); }}>{REPORT_TYPES.map(type => <option key={type}>{type}</option>)}</select></label>
          <label><span>Data source</span><select value={dataSource} onChange={event => { setDataSource(event.target.value); setPreview(null); }}><option>Live Monitoring</option><option>CSV Analysis</option><option>Combined</option></select></label>
          <label><span>Attack family</span><select value={attackFamily} onChange={event => setAttackFamily(event.target.value)}><option>All</option>{families.map(family => <option key={family}>{family}</option>)}</select></label>
          <label><span>Anomaly status</span><select value={anomalyStatus} onChange={event => setAnomalyStatus(event.target.value)}><option>All</option><option>Normal</option><option>Anomalous</option></select></label>
          <label><span>Start date/time</span><input type="datetime-local" value={startTime} onChange={event => setStartTime(event.target.value)} /></label>
          <label><span>End date/time</span><input type="datetime-local" value={endTime} onChange={event => setEndTime(event.target.value)} /></label>
        </div>

        <div className="reports-config-summary">
          <div><small>Selected report</small><strong>{reportType}</strong></div>
          <div><small>Source</small><strong>{dataSource}{selectedAnalysis?.filename && dataSource !== "Live Monitoring" ? ` · ${selectedAnalysis.filename}` : ""}</strong></div>
          <div><small>Date range</small><strong>{startTime || "Any start"} — {endTime || "Any end"}</strong></div>
          <div><small>Filters</small><strong>{attackFamily} · {anomalyStatus}</strong></div>
        </div>

        <div className="reports-actions">
          <button type="button" className="reports-preview-button" onClick={generatePreview} disabled={loading}>{loading ? <LoaderCircle className="anomaly-spinner" size={16}/> : <FileText size={16}/>} {loading ? "Generating preview..." : "Generate preview"}</button>
          <button type="button" className="reports-export-button" onClick={() => exportReport("CSV")} disabled={!canExport || Boolean(exporting)}><FileSpreadsheet size={16}/>{exporting === "CSV" ? "Generating..." : "Download CSV"}</button>
          <button type="button" className="reports-export-button pdf" onClick={() => exportReport("PDF")} disabled={!canExport || Boolean(exporting)}><Download size={16}/>{exporting === "PDF" ? "Generating..." : "Download PDF"}</button>
        </div>
      </section>

      {preview && (
        <section className="panel reports-preview-panel">
          <div className="panel-head"><div><FileText/><b>Report preview</b></div><span className="live"><i/> {(preview.statistics?.total_records ?? preview.records?.length ?? 0).toLocaleString()} matching records</span></div>
          <div className="reports-preview-body">
            <div className="reports-preview-summary">
              <div className="capture-stat"><small>Report type</small><strong>{preview.report_type}</strong></div>
              <div className="capture-stat"><small>Generation date</small><strong>{new Date(preview.generated_at).toLocaleString()}</strong></div>
              <div className="capture-stat"><small>Total records</small><strong>{preview.statistics?.total_records?.toLocaleString() ?? preview.records?.length?.toLocaleString() ?? "N/A"}</strong></div>
              {preview.statistics?.attacks !== undefined && <div className="capture-stat"><small>Attacks</small><strong>{preview.statistics.attacks.toLocaleString()}</strong></div>}
              {preview.statistics?.normal !== undefined && <div className="capture-stat"><small>Normal</small><strong>{preview.statistics.normal.toLocaleString()}</strong></div>}
              {preview.statistics?.anomalous !== undefined && <div className="capture-stat"><small>Anomalous</small><strong>{preview.statistics.anomalous.toLocaleString()}</strong></div>}
            </div>

            {preview.model_performance && (
              <div className="reports-model-preview"><h3>Model performance</h3><p>Binary accuracy: {(preview.model_performance.binary.accuracy * 100).toFixed(2)}%</p><p>Binary F1: {(preview.model_performance.binary.f1_score * 100).toFixed(2)}%</p><p>Multiclass macro F1: {(preview.model_performance.multiclass.macro_f1 * 100).toFixed(2)}%</p></div>
            )}

            {preview.explainability && (
              <div className="reports-model-preview"><h3>AI explainability</h3><p>{preview.explainability.experiment}</p><p>{preview.explainability.features?.length || 0} ranked features</p></div>
            )}

            {preview.live_status && (
              <div className="reports-model-preview"><h3>Live monitoring status</h3><p>Running: {preview.live_status.running ? "Yes" : "No"}</p><p>Interface: {preview.live_status.capture?.interface ?? "—"}</p><p>Flows predicted: {preview.live_status.pipeline?.flows_predicted ?? 0}</p></div>
            )}

            {previewRecords.length > 0 && (
              <div className="table-wrap reports-preview-table"><table><thead><tr><th>Timestamp</th><th>Source</th><th>Source IP</th><th>Destination IP</th><th>Classification</th><th>Attack family</th><th>Anomaly status</th></tr></thead><tbody>{previewRecords.slice(0, 20).map((item, index) => <tr key={item.id || index}><td>{displayValue(item.timestamp)}</td><td>{displayValue(item.source)}</td><td>{displayValue(item.source_ip)}</td><td>{displayValue(item.destination_ip)}</td><td>{displayValue(item.classification)}</td><td>{displayValue(item.attack_family)}</td><td>{displayValue(item.anomaly_status)}</td></tr>)}</tbody></table></div>
            )}
          </div>
        </section>
      )}

      <section className="panel reports-history-panel">
        <div className="panel-head"><div><FileSpreadsheet/><b>Report history</b></div><span className="live"><i/> {history.length} generated reports</span></div>
        {history.length ? (
          <div className="table-wrap"><table className="reports-history-table"><thead><tr><th>Report name</th><th>Report type</th><th>Generation date</th><th>Data source</th><th>Format</th></tr></thead><tbody>{history.map((item, index) => <tr key={`${item.name}-${index}`}><td>{item.name}</td><td>{item.report_type}</td><td>{new Date(item.generation_date).toLocaleString()}</td><td>{item.data_source}</td><td><span className={item.export_format === "PDF" ? "pill red" : "pill green"}>{item.export_format}</span></td></tr>)}</tbody></table></div>
        ) : <div className="reports-empty">No reports have been generated yet.</div>}
      </section>
    </div>
  );
}
