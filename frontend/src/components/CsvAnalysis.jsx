import { useEffect, useRef, useState } from "react";
import { useAnalysisContext } from "../AnalysisContext.jsx";
import {
  AlertCircle,
  CheckCircle2,
  Database,
  FileText,
  FileUp,
  LoaderCircle,
  X
} from "lucide-react";

const CSV_PREDICTION_URL = "http://127.0.0.1:8000/api/predict/csv/jobs";
const CSV_JOB_URL = "http://127.0.0.1:8000/api/predict/csv/jobs";

function formatFileSize(bytes) {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
}

function formatConfidence(item) {
  const value = item.family_confidence ?? item.confidence ?? item.attack_probability;
  return value === null || value === undefined
    ? "—"
    : `${(Number(value) * 100).toFixed(1)}%`;
}

export default function CsvAnalysis() {
  const [csvFile, setCsvFile] = useState(null);
  const [busy, setBusy] = useState(false);
  const [localResult, setLocalResult] = useState(null);
  const [progress, setProgress] = useState(null);
  const [error, setError] = useState("");
  const [progressError, setProgressError] = useState("");
  const fileInput = useRef(null);
  const {
    analyses,
    selectedAnalysis,
    selectedAnalysisId,
    selectAnalysis,
    refreshAnalyses,
  } = useAnalysisContext();

  const selectedSession = selectedAnalysis?.analysis_id === selectedAnalysisId
    ? selectedAnalysis
    : null;
  const result = selectedSession?.status === "completed"
    ? {
        ...selectedSession.metadata,
        ...selectedSession,
        total_rows: selectedSession.total_records,
      }
    : localResult;
  const storedProgress = selectedSession?.metadata?.progress;
  const currentProgress = progress?.analysis_id === selectedAnalysisId
    ? progress
    : null;
  const visibleProgress = currentProgress || storedProgress;

  useEffect(() => {
    setProgressError("");
  }, [selectedAnalysisId]);

  useEffect(() => {
    if (
      busy
      || !selectedAnalysisId
      || !["queued", "running"].includes(selectedSession?.status)
    ) {
      return undefined;
    }

    let active = true;
    let timeout;
    const poll = async () => {
      try {
        const response = await fetch(
          `${CSV_JOB_URL}/${encodeURIComponent(selectedAnalysisId)}`
        );
        const data = await response.json().catch(() => ({}));
        if (!response.ok) {
          const detail = data.detail;
          throw new Error(
            typeof detail === "string"
              ? detail
              : detail?.message || JSON.stringify(detail)
                || "Unable to refresh CSV analysis progress."
          );
        }
        if (!active) return;

        setProgress(data);
        setProgressError("");
        if (data.status === "completed") {
          setLocalResult(data.result);
          refreshAnalyses().catch(refreshError => {
            if (active) setError(refreshError.message);
          });
          return;
        }
        if (data.status === "failed") {
          setError(
            typeof data.error === "string"
              ? data.error
              : JSON.stringify(data.error) || "CSV analysis failed."
          );
          refreshAnalyses().catch(refreshError => {
            if (active) setError(refreshError.message);
          });
          return;
        }
      } catch (requestError) {
        if (!active) return;
        setProgressError(
          requestError.message || "Unable to refresh CSV analysis progress."
        );
      }

      if (active) timeout = setTimeout(poll, 1000);
    };

    poll();
    return () => {
      active = false;
      clearTimeout(timeout);
    };
  }, [busy, refreshAnalyses, selectedAnalysisId, selectedSession?.status]);

  function selectFile(event) {
    const selected = event.target.files?.[0] || null;
    setProgress(null);
    setError("");
    setProgressError("");

    if (selected && !selected.name.toLowerCase().endsWith(".csv")) {
      setCsvFile(null);
      setError("Choose a CSV file to continue.");
      event.target.value = "";
      return;
    }

    setCsvFile(selected);
  }

  function removeFile() {
    setCsvFile(null);
    setProgress(null);
    setError("");
    setProgressError("");
    if (fileInput.current) fileInput.current.value = "";
  }

  async function analyzeCsv() {
    if (!csvFile) {
      setError("Select a CSV file before starting analysis.");
      return;
    }

    setBusy(true);
    setError("");
    setProgressError("");
    setProgress(null);

    try {
      const formData = new FormData();
      formData.append("file", csvFile);

      const startResponse = await fetch(CSV_PREDICTION_URL, {
        method: "POST",
        body: formData
      });
      const startData = await startResponse.json().catch(() => ({}));

      if (!startResponse.ok) {
        const detail = startData.detail;
        throw new Error(
          typeof detail === "string"
            ? detail
            : detail?.message || JSON.stringify(detail) || "CSV analysis failed."
        );
      }

      const analysisId = startData.analysis_id || startData.job_id;
      if (analysisId) selectAnalysis(analysisId);
      const jobUrl = `${CSV_JOB_URL}/${encodeURIComponent(startData.job_id)}`;
      while (true) {
        await new Promise(resolve => setTimeout(resolve, 750));
        const response = await fetch(jobUrl);
        const data = await response.json().catch(() => ({}));

        if (!response.ok) {
          const detail = data.detail;
          throw new Error(
            typeof detail === "string"
              ? detail
              : detail?.message || JSON.stringify(detail) || "CSV analysis failed."
          );
        }

        setProgress(data);
        if (data.status === "failed") {
          throw new Error(
            typeof data.error === "string"
              ? data.error
              : JSON.stringify(data.error) || "CSV analysis failed."
          );
        }
        if (data.status === "completed") {
          setLocalResult(data.result);
          await refreshAnalyses();
          break;
        }
      }
    } catch (requestError) {
      setError(requestError.message || "Unable to analyze this CSV file.");
    } finally {
      setBusy(false);
    }
  }

  const samplePredictions = result?.sample_predictions || [];
  const familyDistribution = Object.entries(result?.attack_family_distribution || {});
  const featureProgress = visibleProgress?.feature_engineering_progress;
  const predictionProgress = visibleProgress?.prediction_progress;
  const progressTotal = featureProgress?.total;

  return (
    <div className="csv-page">
      <div className="heading">
        <div className="globe-icon">
          <Database size={37} />
        </div>
        <div>
          <h1>CSV Analysis</h1>
          <p>Analyze raw CIDDS-001 or pre-engineered traffic datasets.</p>
        </div>
        <span className="csv-mode-label">HISTORICAL ANALYSIS</span>
      </div>

      <section className="panel csv-upload-panel">
        <div className="panel-head">
          <div>
            <FileUp />
            <b>Upload traffic data</b>
          </div>
          <span className="live"><i /> Batch prediction</span>
        </div>

        <div className="csv-upload-body">
          <p className="csv-description">
            Select a raw CIDDS-001 export or a CSV containing the trained model features.
          </p>
          <input
            ref={fileInput}
            id="csv-analysis-file"
            className="csv-file-input"
            type="file"
            accept=".csv,text/csv"
            onChange={selectFile}
          />

          {csvFile ? (
            <div className="csv-selected-file">
              <div className="csv-file-icon"><FileText size={22} /></div>
              <div className="csv-file-details">
                <strong title={csvFile.name}>{csvFile.name}</strong>
                <span>{formatFileSize(csvFile.size)} · CSV file</span>
              </div>
              <label className="csv-secondary-button" htmlFor="csv-analysis-file">
                <FileUp size={16} /> Replace
              </label>
              <button
                className="csv-remove-button"
                type="button"
                onClick={removeFile}
                title="Remove selected file"
                aria-label="Remove selected file"
              >
                <X size={17} />
              </button>
            </div>
          ) : (
            <label className="csv-dropzone" htmlFor="csv-analysis-file">
              <span className="csv-upload-icon"><FileUp size={24} /></span>
              <strong>Select a CSV file</strong>
              <span>Choose a raw CIDDS-001 or pre-engineered CSV file</span>
              <span className="csv-browse-button">Browse files</span>
            </label>
          )}

          {(error || progressError) && (
            <div className="csv-error" role="alert">
              <AlertCircle size={18} />
              <span>{error || progressError}</span>
            </div>
          )}

          <div className="csv-submit-row">
            <span className="csv-endpoint-note">Results are separate from live capture and monitoring.</span>
            <button
              className="csv-primary-button"
              type="button"
              onClick={analyzeCsv}
              disabled={!csvFile || busy}
            >
              {busy ? <LoaderCircle className="csv-spinner" size={17} /> : <Database size={17} />}
              {busy ? "Analyzing CSV..." : "Analyze CSV"}
            </button>
          </div>
        </div>
      </section>

      <section className="panel csv-session-panel">
        <div className="panel-head">
          <div><Database /><b>Saved analysis sessions</b></div>
          <span>{analyses.length} retained</span>
        </div>
        {analyses.length ? (
          <div className="csv-session-list">
            {analyses.map(session => (
              <button
                type="button"
                key={session.analysis_id}
                className={session.analysis_id === selectedAnalysisId ? "csv-session active" : "csv-session"}
                onClick={() => selectAnalysis(session.analysis_id)}
              >
                <strong>{session.filename}</strong>
                <span>{session.format || "Format pending"} · {session.status}</span>
                <small>
                  {session.status === "completed"
                    ? `${Number(session.total_records).toLocaleString()} records · ${Number(session.attack_count).toLocaleString()} attacks`
                    : session.updated_at ? new Date(session.updated_at).toLocaleString() : "Processing"}
                </small>
              </button>
            ))}
          </div>
        ) : <p className="csv-empty-state">Completed analyses will be saved here.</p>}
      </section>

      {(busy || ["queued", "running"].includes(selectedSession?.status)) && visibleProgress && (
        <section className="panel csv-progress-panel" aria-live="polite">
          <div className="panel-head">
            <div><LoaderCircle className="csv-spinner" /><b>CSV processing</b></div>
            <span className="csv-mode-label">{visibleProgress.phase?.replaceAll("_", " ") || selectedSession.status}</span>
          </div>
          <div className="csv-progress-body">
            <div className="csv-progress-summary">
              <span>Detected format</span>
              <strong>{visibleProgress.detected_format || selectedSession?.format || "Inspecting header..."}</strong>
              <span>Original rows read</span>
              <strong>{(visibleProgress.original_row_count ?? 0).toLocaleString()}</strong>
            </div>
            <label>
              <span>Feature engineering / validation</span>
              <progress
                max={progressTotal || 1}
                value={progressTotal ? Math.min(featureProgress?.processed || 0, progressTotal) : undefined}
              />
              <small>
                {(featureProgress?.processed ?? 0).toLocaleString()}
                {progressTotal ? ` / ${progressTotal.toLocaleString()}` : " records processed"} ·
                {" "}{(featureProgress?.engineered_records ?? 0).toLocaleString()} engineered ·
                {" "}{(featureProgress?.rejected_records ?? 0).toLocaleString()} rejected ·
                {" "}{(featureProgress?.invalid_records ?? 0).toLocaleString()} invalid
              </small>
            </label>
            <label>
              <span>Predictions</span>
              <progress
                max={predictionProgress?.total || 1}
                value={predictionProgress?.total
                  ? Math.min(predictionProgress?.processed || 0, predictionProgress.total)
                  : undefined}
              />
              <small>
                {(predictionProgress?.processed ?? 0).toLocaleString()}
                {predictionProgress?.total
                  ? ` / ${predictionProgress.total.toLocaleString()}`
                  : " predictions"} ·
                {" "}{(predictionProgress?.normal_count ?? 0).toLocaleString()} normal ·
                {" "}{(predictionProgress?.attack_count ?? 0).toLocaleString()} attack
              </small>
            </label>
          </div>
        </section>
      )}

      {result && (
        <section className="panel csv-results-panel">
          <div className="panel-head">
            <div>
              <CheckCircle2 />
              <b>Analysis results</b>
            </div>
            <span className="live"><i style={{ background: "#20df9a" }} /> Complete</span>
          </div>

          <div className="csv-results-body">
            <p className="csv-result-file">Processed file: <strong>{result.filename}</strong></p>
            <div className="csv-result-metrics">
              <div className="capture-stat"><small>Detected format</small><strong>{result.format}</strong></div>
              <div className="capture-stat"><small>Original rows</small><strong>{(result.original_row_count ?? 0).toLocaleString()}</strong></div>
              <div className="capture-stat"><small>Engineered records</small><strong>{(result.engineered_records ?? 0).toLocaleString()}</strong></div>
              <div className="capture-stat"><small>Rejected / invalid</small><strong>{(result.rejected_records ?? 0).toLocaleString()} / {(result.invalid_records ?? 0).toLocaleString()}</strong></div>
              <div className="capture-stat"><small>Predicted records</small><strong>{(result.total_rows ?? 0).toLocaleString()}</strong></div>
              <div className="capture-stat"><small>Attack predictions</small><strong className="csv-attack-value">{(result.attack_count ?? 0).toLocaleString()}</strong></div>
              <div className="capture-stat"><small>Normal predictions</small><strong className="csv-normal-value">{(result.normal_count ?? 0).toLocaleString()}</strong></div>
              <div className="capture-stat"><small>Attack rate</small><strong className="csv-rate-value">{result.attack_percentage ?? 0}%</strong></div>
            </div>

            {(result.warnings?.length > 0
              || Object.keys(result.rejection_reasons || {}).length > 0
              || Object.keys(result.invalid_reasons || {}).length > 0
              || Object.keys(result.invalid_feature_reasons || {}).length > 0) && (
              <div className="csv-processing-notes">
                {result.warnings?.map(warning => <p key={warning}>{warning}</p>)}
                {Object.keys(result.rejection_reasons || {}).length > 0 && (
                  <p>Rejected by reason: {Object.entries(result.rejection_reasons).map(([reason, count]) => `${reason}: ${Number(count).toLocaleString()}`).join(" · ")}</p>
                )}
                {Object.keys(result.invalid_reasons || {}).length > 0 && (
                  <p>Invalid/missing values by column: {Object.entries(result.invalid_reasons).map(([column, count]) => `${column}: ${Number(count).toLocaleString()}`).join(" · ")}</p>
                )}
                {Object.keys(result.invalid_feature_reasons || {}).length > 0 && (
                  <p>Missing engineered features: {Object.entries(result.invalid_feature_reasons).map(([column, count]) => `${column}: ${Number(count).toLocaleString()}`).join(" · ")}</p>
                )}
              </div>
            )}

            <div className="csv-results-grid">
              <div className="csv-result-section">
                <h2>Attack family distribution</h2>
                {familyDistribution.length ? familyDistribution.map(([family, count]) => (
                  <div className="csv-family-row" key={family}>
                    <span>{family}</span><strong>{Number(count).toLocaleString()}</strong>
                  </div>
                )) : <p className="csv-empty-state">No attack families were returned.</p>}
              </div>

              <div className="csv-result-section csv-samples">
                <h2>Sample predictions</h2>
                <div className="table-wrap">
                  <table>
                    <thead>
                      <tr><th>Row</th><th>Classification</th><th>Attack family</th><th>Confidence</th></tr>
                    </thead>
                    <tbody>
                      {samplePredictions.map((item, index) => (
                        <tr key={`${item.row}-${index}`}>
                          <td>{item.row}</td>
                          <td className={item.classification === "Attack" ? "red" : "green"}>{item.classification}</td>
                          <td>{item.attack_family || "—"}</td>
                          <td>{formatConfidence(item)}</td>
                        </tr>
                      ))}
                      {!samplePredictions.length && (
                        <tr><td colSpan="4">No sample predictions returned.</td></tr>
                      )}
                    </tbody>
                  </table>
                </div>
                <p className="csv-batch-note">
                  Processed in batches of {(result.batch_size ?? 0).toLocaleString()} rows in {result.processing_seconds ?? 0}s; showing {samplePredictions.length} sample predictions.
                </p>
              </div>
            </div>
          </div>
        </section>
      )}
    </div>
  );
}