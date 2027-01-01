import { useEffect, useState } from "react";
import {
  AlertCircle,
  BrainCircuit,
  Database,
  ShieldCheck
} from "lucide-react";
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  ReferenceLine,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis
} from "recharts";
import { useAnalysisContext } from "../AnalysisContext.jsx";

const EXPLAINABILITY_URL = "http://127.0.0.1:8000/api/explainability";
const FEATURE_DESCRIPTIONS = {
  "Flags_.A....": "A one-hot encoded TCP flag pattern from the flow's Flags value. This pattern represents the ACK flag being set without the other encoded TCP flags. Flag combinations can help distinguish connection setup, established traffic, and resets.",
  Duration: "The observed lifetime of a network flow, in seconds. Unusually short or long flow durations can occur in scans, floods, and persistent sessions, but duration alone does not establish malicious intent.",
  Tos: "The flow's IP Type of Service value as recorded in the source data. It carries traffic-service or priority markings; unusual values may provide context, but are not independently proof of an attack.",
  Dst_FlowCount: "The number of flows observed for this destination within the same 60-second behavioral window, including the current flow. A high count can indicate concentrated activity such as a flood or a busy legitimate service.",
  BytesPerPacket: "Total flow bytes divided by packet count. This approximates average bytes per packet and can help distinguish traffic with different transfer patterns.",
  Src_PortScanRatio: "Unique destination ports contacted by the source divided by its flow count in the same 60-second window. A high ratio can indicate broad port probing.",
  "Dst Pt": "The destination transport-layer port for the flow. It identifies the contacted service endpoint and can provide context for scans or unusual service access.",
  Bytes: "The total number of bytes recorded for the flow. Large or atypical transfers can be relevant to floods or data movement, depending on context.",
  Flag_SYN: "A binary indicator that the TCP SYN flag is present. SYN activity is part of normal connection setup, but unusual rates or patterns can be associated with scanning or SYN floods.",
  "Src Pt": "The source transport-layer port for the flow. It is often an ephemeral client port, though unexpected patterns can add context to scans or service behavior.",
  Src_UniqueDstIP: "The count of distinct destination IP addresses contacted by this source within the same 60-second behavioral window. A high count can be consistent with broad host scanning.",
  Src_PortCategory: "A numeric category derived from the source port: well-known, registered, or dynamic range. It summarizes port-range context rather than identifying a particular service.",
  "Flags_.A...F": "A one-hot encoded TCP flag pattern representing ACK and FIN set in the source flow's Flags field. FIN commonly marks connection teardown; the combination is interpreted with other flow context.",
  "Flags_.A.R..": "A one-hot encoded TCP flag pattern representing ACK and RST set in the source flow's Flags field. Reset patterns can indicate rejected or interrupted connections, but are not conclusive by themselves.",
  Dst_UniqueSrcIP: "The count of distinct source IP addresses communicating with this destination within the same 60-second behavioral window. A high count may reflect concentrated inbound activity or a popular service."
};

function formatNumber(value) {
  return Number(value).toLocaleString();
}

export default function AiExplainability() {
  const { dataSource, selectedAnalysis } = useAnalysisContext();
  const [run, setRun] = useState(null);
  const [selectedFeature, setSelectedFeature] = useState("");
  const [range, setRange] = useState("15");
  const [busy, setBusy] = useState(true);
  const [error, setError] = useState("");

  useEffect(() => {
    let active = true;

    async function loadExperiment() {
      setBusy(true);
      setError("");

      try {
        const response = await fetch(EXPLAINABILITY_URL);
        const payload = await response.json().catch(() => ({}));
        if (!response.ok) {
          const detail = payload.detail;
          throw new Error(typeof detail === "string" ? detail : "Explainability results are unavailable.");
        }

        if (active) {
          setRun(payload);
          setSelectedFeature(payload.features?.[0]?.feature || "");
        }
      } catch (requestError) {
        if (active) setError(requestError.message || "Unable to load explainability results.");
      } finally {
        if (active) setBusy(false);
      }
    }

    loadExperiment();
    return () => { active = false; };
  }, []);

  const features = run?.features || [];
  const displayedFeatures = range === "all"
    ? features
    : features.slice(0, Number(range));
  const selected = features.find(item => item.feature === selectedFeature) || features[0];
  const rankByName = Object.fromEntries(features.map(item => [item.feature, item.rank]));
  const dataset = run?.dataset;

  return (
    <div className="xai-page">
      <div className="heading xai-heading">
        <div className="globe-icon"><BrainCircuit size={37} /></div>
        <div>
          <h1>AI Explainability</h1>
          <p>Model behavior on the available CIDDS-001 processed dataset.</p>
        </div>
        <span className="xai-run-badge"><i /> NEW EXPERIMENT</span>
      </div>

      {selectedAnalysis && dataSource !== "Live Monitoring" && (
        <section className="panel xai-selected-analysis">
          <div className="panel-head">
            <div><Database /><b>Selected CSV analysis context</b></div>
            <span className="live"><i /> {dataSource}</span>
          </div>
          <p>
            {selectedAnalysis.filename} · {selectedAnalysis.format || "CSV"} ·
            {" "}{selectedAnalysis.status}
          </p>
          <div className="xai-meta-grid">
            <div className="xai-meta-item"><small>Processed records</small><strong>{formatNumber(selectedAnalysis.total_records || 0)}</strong><span>From this saved analysis session</span></div>
            <div className="xai-meta-item"><small>Attack predictions</small><strong>{formatNumber(selectedAnalysis.attack_count || 0)}</strong><span>{selectedAnalysis.attack_percentage || 0}% of processed rows</span></div>
            <div className="xai-meta-item"><small>Normal predictions</small><strong>{formatNumber(selectedAnalysis.normal_count || 0)}</strong><span>Kept separate from live capture</span></div>
            <div className="xai-meta-item"><small>Attack families</small><strong>{Object.keys(selectedAnalysis.attack_family_distribution || {}).length}</strong><span>{Object.entries(selectedAnalysis.attack_family_distribution || {}).slice(0, 3).map(([name, count]) => `${name}: ${formatNumber(count)}`).join(" · ") || "No attack families"}</span></div>
          </div>
          <p className="xai-method-note">
            The feature-importance and SHAP results below describe the fitted model experiment; they are not recomputed from this uploaded CSV.
          </p>
        </section>
      )}

      <div className="xai-run-title">{run?.experiment || "New Explainability Run – Recalculated on Available Dataset"}</div>

      {error && (
        <div className="xai-error" role="alert">
          <AlertCircle size={19} />
          <div><strong>Explainability data unavailable</strong><span>{error}</span></div>
        </div>
      )}

      {busy && !run && <div className="panel xai-loading">Preparing cached model explanations…</div>}

      {run && (
        <>
          <div className="xai-meta-grid">
            <div className="xai-meta-item"><small>Dataset</small><strong>CIDDS-001 processed Parquets</strong><span>{dataset.files.join(" · ")}</span></div>
            <div className="xai-meta-item"><small>Processed records</small><strong>{formatNumber(dataset.processed_records)}</strong><span>{formatNumber(dataset.test_records)} holdout records</span></div>
            <div className="xai-meta-item"><small>Model</small><strong>{run.model.binary_classifier}</strong><span>{run.model.feature_selection} · {run.model.processed_feature_count} transformed features</span></div>
            <div className="xai-meta-item"><small>Experiment date</small><strong>{run.experiment_date}</strong><span>{formatNumber(dataset.permutation_and_shap_sample_records)} seeded explanation samples</span></div>
          </div>

          <div className="xai-transparency">
            <ShieldCheck size={18} />
            <span>{run.original_notebook_note}</span>
          </div>

          <section className="panel xai-importance-panel">
            <div className="panel-head">
              <div><Database /><b>Permutation Feature Importance</b></div>
              <span className="live"><i style={{ background: "#20df9a" }} /> Real model output</span>
            </div>

            <div className="xai-controls">
              <div className="xai-range-control" role="group" aria-label="Number of features shown">
                {[ ["5", "Top 5"], ["10", "Top 10"], ["15", "Top 15"], ["all", "All features"] ].map(([value, label]) => (
                  <button
                    type="button"
                    key={value}
                    className={range === value ? "xai-range-button active" : "xai-range-button"}
                    aria-pressed={range === value}
                    onClick={() => setRange(value)}
                  >
                    {label}
                  </button>
                ))}
              </div>

              <label className="xai-feature-select">
                <span>Selected feature</span>
                <select
                  value={selected?.feature || ""}
                  onChange={event => setSelectedFeature(event.target.value)}
                  disabled={!features.length}
                >
                  {features.map(item => <option key={item.feature} value={item.feature}>{item.rank}. {item.feature}</option>)}
                </select>
              </label>
            </div>

            <div className="xai-chart-layout">
              <div className="xai-chart-wrap" role="img" aria-label={`Horizontal permutation importance chart showing ${displayedFeatures.length} features`}>
                <ResponsiveContainer width="100%" height={Math.max(300, displayedFeatures.length * 38)}>
                  <BarChart data={displayedFeatures} layout="vertical" margin={{ top: 8, right: 28, bottom: 8, left: 0 }}>
                    <CartesianGrid stroke="#173753" strokeDasharray="3 3" horizontal={false} />
                    <XAxis
                      type="number"
                      stroke="#7594b2"
                      tick={{ fill: "#91abc8", fontSize: 10 }}
                      tickFormatter={value => Number(value).toFixed(3)}
                    />
                    <YAxis
                      type="category"
                      dataKey="feature"
                      width={190}
                      stroke="#7594b2"
                      tick={{ fill: "#c2d6e9", fontSize: 10 }}
                      tickFormatter={value => `${rankByName[value]}. ${value}`}
                    />
                    <Tooltip
                      cursor={{ fill: "#0b2943" }}
                      contentStyle={{ background: "#03172a", border: "1px solid #1b5b83", borderRadius: 6, color: "#e7f2ff" }}
                      formatter={value => [Number(value).toFixed(8), "Mean macro-F1 drop"]}
                      labelFormatter={label => `${rankByName[label]}. ${label}`}
                    />
                    <ReferenceLine x={0} stroke="#95acc2" />
                    <Bar dataKey="importance_mean" name="Mean importance" radius={[0, 3, 3, 0]}>
                      {displayedFeatures.map(item => (
                        <Cell
                          key={item.feature}
                          fill={item.feature === selected?.feature ? "#55e6c1" : item.importance_mean >= 0 ? "#12a9e8" : "#fb923c"}
                          onClick={() => setSelectedFeature(item.feature)}
                          cursor="pointer"
                        />
                      ))}
                    </Bar>
                  </BarChart>
                </ResponsiveContainer>
              </div>

              {selected && (
                <aside className="xai-feature-detail">
                  <div className="xai-detail-kicker">FEATURE {selected.rank} OF {features.length}</div>
                  <h2>{selected.feature}</h2>
                  <p>{FEATURE_DESCRIPTIONS[selected.feature] || "A transformed network-flow feature used by the fitted CIDDS-001 classifier. Its permutation score measures the model's performance change when this processed feature is disrupted."}</p>
                  <div className="xai-score"><small>Mean importance</small><strong>{selected.importance_mean.toFixed(8)}</strong></div>
                  <div className="xai-score"><small>Standard deviation</small><strong>{selected.importance_std.toFixed(8)}</strong></div>
                  <div className="xai-score-note">Macro-F1 decrease across 3 permutations. A negative value means performance improved slightly when the feature was shuffled in this sample.</div>
                </aside>
              )}
            </div>

            <div className="xai-method-note">
              Scoring: macro F1 · 3 repeats · seed 42 · {formatNumber(dataset.permutation_and_shap_sample_records)} holdout rows · {formatNumber(dataset.processed_records)} rows after sampling and deduplication.
            </div>
          </section>

          <section className="panel xai-shap-panel">
            <div className="panel-head">
              <div><BrainCircuit /><b>SHAP Summary</b></div>
              <span className="live"><i style={{ background: "#20df9a" }} /> TreeExplainer · LightGBM</span>
            </div>
            <div className="xai-shap-body">
              <p>Each point is a processed test sample. Position shows its SHAP contribution; color shows the transformed feature value.</p>
              <div className="xai-shap-image-wrap">
                <img src={run.shap_summary_png} alt="Genuine SHAP summary plot from the selected LightGBM binary classifier" />
              </div>
            </div>
          </section>

          <div className="xai-run-details">
            <span><strong>Source rows:</strong> {formatNumber(dataset.source_records)}</span>
            <span><strong>Sampled rows:</strong> {formatNumber(dataset.sampled_records)}</span>
            <span><strong>Duplicates removed:</strong> {formatNumber(dataset.duplicate_records_removed)}</span>
            <span><strong>Training holdout procedure:</strong> stratified 75/25 split by attack family</span>
          </div>
        </>
      )}
    </div>
  );
}