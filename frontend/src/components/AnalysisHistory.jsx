import { useEffect, useState } from "react";
import {
  AlertCircle,
  CheckCircle2,
  ChevronLeft,
  ChevronRight,
  Clock3,
  Download,
  Eye,
  FileClock,
  FileText,
  RefreshCw,
  Search,
  Trash2,
  X,
} from "lucide-react";
import { useAnalysisContext } from "../AnalysisContext.jsx";

const API_BASE = "http://127.0.0.1:8000";
const PAGE_SIZE = 20;

function formatDate(value) {
  if (!value) return "—";
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? "—" : date.toLocaleString();
}

function formatDuration(session) {
  let seconds = session.processing_duration_seconds;
  if (seconds === null || seconds === undefined) {
    if (!["queued", "running"].includes(session.status)) return "—";
    seconds = (Date.now() - new Date(session.created_at).getTime()) / 1000;
  }
  if (!Number.isFinite(Number(seconds))) return "—";
  const totalSeconds = Math.max(0, Number(seconds));
  if (totalSeconds < 1) return `${totalSeconds.toFixed(2)}s`;
  if (totalSeconds < 60) return `${totalSeconds.toFixed(1)}s`;
  return `${Math.floor(totalSeconds / 60)}m ${Math.floor(totalSeconds % 60)}s`;
}

function statusLabel(status) {
  if (["queued", "running"].includes(status)) return "Processing";
  return status ? `${status[0].toUpperCase()}${status.slice(1)}` : "Unknown";
}

function formatCount(value) {
  return Number(value || 0).toLocaleString();
}

export default function AnalysisHistory({ onViewResults }) {
  const {
    selectedAnalysisId,
    selectAnalysis,
    setDataSource,
    refreshAnalyses,
  } = useAnalysisContext();
  const [analyses, setAnalyses] = useState([]);
  const [summary, setSummary] = useState({});
  const [count, setCount] = useState(0);
  const [page, setPage] = useState(1);
  const [refreshKey, setRefreshKey] = useState(0);
  const [search, setSearch] = useState("");
  const [status, setStatus] = useState("All");
  const [startDate, setStartDate] = useState("");
  const [endDate, setEndDate] = useState("");
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [details, setDetails] = useState(null);
  const [detailsLoading, setDetailsLoading] = useState(false);
  const [deleteTarget, setDeleteTarget] = useState(null);
  const [deleting, setDeleting] = useState(false);
  const [generatingId, setGeneratingId] = useState("");

  useEffect(() => setPage(1), [search, status, startDate, endDate]);

  useEffect(() => {
    let active = true;
    let refreshTimer;

    async function loadHistory() {
      const parameters = new URLSearchParams({
        page: String(page),
        page_size: String(PAGE_SIZE),
        status,
      });
      if (search.trim()) parameters.set("search", search.trim());
      if (startDate) parameters.set("start_date", startDate);
      if (endDate) parameters.set("end_date", endDate);

      try {
        const response = await fetch(
          `${API_BASE}/api/csv/analyses?${parameters}`
        );
        const data = await response.json().catch(() => ({}));
        if (!response.ok) {
          throw new Error(data.detail || `HTTP ${response.status}`);
        }
        if (!active) return;
        setAnalyses(Array.isArray(data.analyses) ? data.analyses : []);
        setSummary(data.summary || {});
        setCount(data.count || 0);
        setError("");
        refreshTimer = setTimeout(
          loadHistory,
          data.summary?.processing_count ? 2000 : 5000
        );
      } catch (requestError) {
        if (!active) return;
        setError(requestError.message || "Unable to load analysis history.");
        refreshTimer = setTimeout(loadHistory, 5000);
      } finally {
        if (active) setLoading(false);
      }
    }

    setLoading(true);
    loadHistory();
    return () => {
      active = false;
      clearTimeout(refreshTimer);
    };
  }, [page, search, status, startDate, endDate, refreshKey]);

  async function showDetails(session) {
    setDetailsLoading(true);
    setDetails(null);
    try {
      const response = await fetch(
        `${API_BASE}/api/csv/analyses/${encodeURIComponent(session.analysis_id)}`
      );
      const data = await response.json().catch(() => ({}));
      if (!response.ok) {
        throw new Error(data.detail || `HTTP ${response.status}`);
      }
      setDetails(data);
    } catch (requestError) {
      setError(requestError.message || "Unable to load analysis details.");
    } finally {
      setDetailsLoading(false);
    }
  }

  function viewResults(session) {
    selectAnalysis(session.analysis_id);
    onViewResults();
  }

  async function generateReport(session) {
    setGeneratingId(session.analysis_id);
    setError("");
    setNotice("");
    try {
      const response = await fetch(`${API_BASE}/api/reports/export`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          report_type: "Security Overview Report",
          source: "CSV Analysis",
          analysis_id: session.analysis_id,
          format: "CSV",
        }),
      });
      if (!response.ok) {
        const data = await response.json().catch(() => ({}));
        throw new Error(data.detail || data.message || `HTTP ${response.status}`);
      }

      const blob = await response.blob();
      const url = URL.createObjectURL(blob);
      const link = document.createElement("a");
      link.href = url;
      link.download = `${session.filename.replace(/[^\w.-]+/g, "_")}-report.csv`;
      document.body.appendChild(link);
      link.click();
      link.remove();
      URL.revokeObjectURL(url);
      setNotice(`CSV report generated for ${session.filename}.`);
    } catch (requestError) {
      setError(requestError.message || "Unable to generate the report.");
    } finally {
      setGeneratingId("");
    }
  }

  async function confirmDelete() {
    if (!deleteTarget) return;
    const target = deleteTarget;
    setDeleting(true);
    setError("");
    setNotice("");
    try {
      const response = await fetch(
        `${API_BASE}/api/csv/analyses/${encodeURIComponent(target.analysis_id)}`,
        { method: "DELETE" }
      );
      const data = await response.json().catch(() => ({}));
      if (!response.ok) {
        throw new Error(data.detail || `HTTP ${response.status}`);
      }
      if (selectedAnalysisId === target.analysis_id) {
        selectAnalysis("");
        setDataSource("Live Monitoring");
      }
      setDeleteTarget(null);
      setNotice(`Analysis ${target.filename} was deleted.`);
      setRefreshKey(value => value + 1);
      await refreshAnalyses();
    } catch (requestError) {
      setError(requestError.message || "Unable to delete the analysis.");
    } finally {
      setDeleting(false);
    }
  }

  const pageCount = Math.max(1, Math.ceil(count / PAGE_SIZE));
  const processingCount = formatCount(summary.processing_count);

  return (
    <div className="analysis-history-page">
      <div className="heading">
        <div className="globe-icon"><FileClock size={37} /></div>
        <div>
          <h1>Analysis History</h1>
          <p>Browse, reopen, report on, or remove saved CSV analyses.</p>
        </div>
        <button
          type="button"
          className="range"
          onClick={() => setRefreshKey(value => value + 1)}
        >
          <RefreshCw size={15} /> Refresh
        </button>
      </div>

      {error && (
        <div className="csv-error" role="alert">
          <AlertCircle size={18} /><span>{error}</span>
        </div>
      )}
      {notice && (
        <div className="history-notice" role="status">
          <CheckCircle2 size={17} /><span>{notice}</span>
          <button type="button" onClick={() => setNotice("")} aria-label="Dismiss notice">
            <X size={15} />
          </button>
        </div>
      )}

      <section className="history-summary-grid" aria-label="Analysis history summary">
        <div className="history-summary-card"><small>Analysis sessions</small><strong>{formatCount(summary.analysis_count)}</strong></div>
        <div className="history-summary-card"><small>Completed</small><strong>{formatCount(summary.completed_count)}</strong></div>
        <div className="history-summary-card"><small>Processing</small><strong>{processingCount}</strong></div>
        <div className="history-summary-card"><small>Failed</small><strong>{formatCount(summary.failed_count)}</strong></div>
        <div className="history-summary-card"><small>Records processed</small><strong>{formatCount(summary.total_records)}</strong></div>
        <div className="history-summary-card"><small>Attack records</small><strong>{formatCount(summary.attack_count)}</strong></div>
      </section>

      <section className="panel history-panel">
        <div className="panel-head">
          <div><FileText /><b>Saved analyses</b></div>
          <span>{formatCount(count)} matching</span>
        </div>
        <div className="history-filters">
          <label className="history-search">
            <Search size={16} />
            <input
              value={search}
              onChange={event => setSearch(event.target.value)}
              placeholder="Search filename or analysis ID"
              aria-label="Search analysis history"
            />
          </label>
          <label>
            <span>Status</span>
            <select value={status} onChange={event => setStatus(event.target.value)}>
              <option value="All">All statuses</option>
              <option value="completed">Completed</option>
              <option value="processing">Processing</option>
              <option value="failed">Failed</option>
            </select>
          </label>
          <label>
            <span>Uploaded from</span>
            <input type="date" value={startDate} onChange={event => setStartDate(event.target.value)} />
          </label>
          <label>
            <span>Uploaded through</span>
            <input type="date" value={endDate} onChange={event => setEndDate(event.target.value)} />
          </label>
        </div>

        <div className="table-wrap history-table-wrap">
          <table className="history-table">
            <thead>
              <tr>
                <th>Analysis</th>
                <th>Analysis ID</th>
                <th>Uploaded</th>
                <th>Completed</th>
                <th>Format</th>
                <th>Status</th>
                <th>Records</th>
                <th>Attacks</th>
                <th>Normal</th>
                <th>Duration</th>
                <th>Actions</th>
              </tr>
            </thead>
            <tbody>
              {analyses.map(session => (
                <tr
                  key={session.analysis_id}
                  className={session.analysis_id === selectedAnalysisId ? "history-selected-row" : ""}
                >
                  <td className="history-filename" title={session.filename}>{session.filename}</td>
                  <td className="history-id">{session.analysis_id}</td>
                  <td>{formatDate(session.created_at)}</td>
                  <td>{formatDate(session.completed_at)}</td>
                  <td>{session.format || "Undetected"}</td>
                  <td><span className={`history-status status-${session.status}`}>
                    <i />{statusLabel(session.status)}
                  </span></td>
                  <td>{formatCount(session.total_records)}</td>
                  <td>{formatCount(session.attack_count)}</td>
                  <td>{formatCount(session.normal_count)}</td>
                  <td>{formatDuration(session)}</td>
                  <td>
                    <div className="history-actions">
                      <button type="button" onClick={() => viewResults(session)} title="View analysis results">
                        <Eye size={14} /> View Results
                      </button>
                      <button type="button" onClick={() => showDetails(session)} title="View analysis details">
                        <FileText size={14} /> View Details
                      </button>
                      <button
                        type="button"
                        onClick={() => generateReport(session)}
                        disabled={session.status !== "completed" || Boolean(generatingId)}
                        title="Generate a CSV report"
                      >
                        <Download size={14} /> {generatingId === session.analysis_id ? "Generating..." : "Generate Report"}
                      </button>
                      <button
                        type="button"
                        className="history-delete-button"
                        onClick={() => setDeleteTarget(session)}
                        disabled={["queued", "running"].includes(session.status)}
                        title="Delete analysis"
                      >
                        <Trash2 size={14} /> Delete
                      </button>
                    </div>
                  </td>
                </tr>
              ))}
              {!loading && analyses.length === 0 && (
                <tr><td className="history-empty" colSpan="11">No analyses match these filters.</td></tr>
              )}
              {loading && analyses.length === 0 && (
                <tr><td className="history-empty" colSpan="11">Loading saved analyses…</td></tr>
              )}
            </tbody>
          </table>
        </div>

        <div className="history-pagination">
          <span>Page {Math.min(page, pageCount)} of {pageCount}</span>
          <div>
            <button type="button" aria-label="Previous page" disabled={page <= 1} onClick={() => setPage(value => value - 1)}>
              <ChevronLeft size={16} /> Previous
            </button>
            <button type="button" aria-label="Next page" disabled={page >= pageCount} onClick={() => setPage(value => value + 1)}>
              Next <ChevronRight size={16} />
            </button>
          </div>
        </div>
      </section>

      {detailsLoading && (
        <div className="history-modal-backdrop" role="presentation">
          <section className="history-modal" role="dialog" aria-modal="true" aria-label="Analysis details">
            <Clock3 size={22} /><p>Loading analysis details…</p>
          </section>
        </div>
      )}
      {details && (
        <div className="history-modal-backdrop" role="presentation" onMouseDown={event => {
          if (event.target === event.currentTarget) setDetails(null);
        }}>
          <section className="history-modal" role="dialog" aria-modal="true" aria-labelledby="history-details-title">
            <div className="history-modal-head">
              <div><FileText size={20} /><h2 id="history-details-title">Analysis details</h2></div>
              <button type="button" onClick={() => setDetails(null)} aria-label="Close details"><X size={18} /></button>
            </div>
            <dl className="history-detail-grid">
              <div><dt>Filename</dt><dd>{details.filename}</dd></div>
              <div><dt>Analysis ID</dt><dd>{details.analysis_id}</dd></div>
              <div><dt>Format</dt><dd>{details.format || "Undetected"}</dd></div>
              <div><dt>Status</dt><dd>{statusLabel(details.status)}</dd></div>
              <div><dt>Uploaded</dt><dd>{formatDate(details.created_at)}</dd></div>
              <div><dt>Completed</dt><dd>{formatDate(details.completed_at)}</dd></div>
              <div><dt>Duration</dt><dd>{formatDuration(details)}</dd></div>
              <div><dt>Records</dt><dd>{formatCount(details.total_records)}</dd></div>
              <div><dt>Attacks / Normal</dt><dd>{formatCount(details.attack_count)} / {formatCount(details.normal_count)}</dd></div>
            </dl>
            {details.errors?.length > 0 && (
              <div className="history-detail-errors">
                <strong>Processing errors</strong>
                {details.errors.map((item, index) => <p key={`${index}-${item}`}>{item}</p>)}
              </div>
            )}
            {details.metadata?.warnings?.length > 0 && (
              <div className="history-detail-errors">
                <strong>Processing notes</strong>
                {details.metadata.warnings.map((item, index) => <p key={`${index}-${item}`}>{item}</p>)}
              </div>
            )}
            <div className="history-modal-actions">
              <button type="button" onClick={() => viewResults(details)}>View Results</button>
              <button type="button" className="history-secondary-button" onClick={() => setDetails(null)}>Close</button>
            </div>
          </section>
        </div>
      )}
      {deleteTarget && (
        <div className="history-modal-backdrop">
          <section className="history-modal history-confirm-modal" role="alertdialog" aria-modal="true" aria-labelledby="history-delete-title">
            <div className="history-modal-head">
              <div><Trash2 size={20} /><h2 id="history-delete-title">Delete analysis?</h2></div>
              <button type="button" onClick={() => setDeleteTarget(null)} aria-label="Cancel deletion"><X size={18} /></button>
            </div>
            <p>This permanently removes <strong>{deleteTarget.filename}</strong> and its saved CSV results. Live monitoring records are not affected.</p>
            <div className="history-modal-actions">
              <button type="button" className="history-delete-confirm" onClick={confirmDelete} disabled={deleting}>
                {deleting ? "Deleting…" : "Delete Analysis"}
              </button>
              <button type="button" className="history-secondary-button" onClick={() => setDeleteTarget(null)} disabled={deleting}>Cancel</button>
            </div>
          </section>
        </div>
      )}
    </div>
  );
}
