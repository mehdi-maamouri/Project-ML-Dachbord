import { useEffect, useMemo, useState } from "react";
import {
  AlertCircle,
  BarChart3,
  Database,
  RefreshCw,
  ShieldCheck,
  Target
} from "lucide-react";
import {
  BarChart,
  Bar,
  CartesianGrid,
  Legend,
  LineChart,
  Line,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis
} from "recharts";

const API_BASE = "http://127.0.0.1:8000";

function percent(value, digits = 2) {
  return value === null || value === undefined ? "—" : `${(Number(value) * 100).toFixed(digits)}%`;
}

function ConfusionMatrix({ labels, matrix, title }) {
  if (!Array.isArray(matrix) || !matrix.length) {
    return <div className="model-empty">Confusion matrix unavailable.</div>;
  }

  const maxValue = Math.max(...matrix.flat(), 1);

  return (
    <div className="model-confusion-wrap">
      <h3>{title}</h3>
      <div className="model-confusion" style={{ "--model-class-count": labels.length }}>
        <div />
        {labels.map(label => <strong key={`pred-${label}`} title="Predicted">{label}</strong>)}
        {matrix.map((row, rowIndex) => (
          <div className="model-confusion-row" key={`row-${labels[rowIndex]}`}>
            <strong title="Actual" className="model-confusion-label">{labels[rowIndex]}</strong>
            {row.map((value, columnIndex) => {
              const intensity = 0.08 + (value / maxValue) * 0.72;
              const diagonal = rowIndex === columnIndex;
              return (
                <div
                  key={`${rowIndex}-${columnIndex}`}
                  className={diagonal ? "model-confusion-cell diagonal" : "model-confusion-cell"}
                  style={{ backgroundColor: diagonal ? `rgba(32,223,154,${intensity})` : `rgba(239,68,68,${intensity})` }}
                  title={`Actual ${labels[rowIndex]}, Predicted ${labels[columnIndex]}: ${value}`}
                >
                  {value.toLocaleString()}
                </div>
              );
            })}
          </div>
        ))}
      </div>
      <div className="model-axis-caption"><span>Actual</span><span>Predicted</span></div>
    </div>
  );
}

export default function ModelPerformance() {
  const [result, setResult] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");

  async function loadPerformance() {
    setLoading(true);
    try {
      const response = await fetch(`${API_BASE}/api/model-performance`);
      const data = await response.json().catch(() => ({}));
      if (!response.ok) throw new Error(data.detail || data.message || `HTTP ${response.status}`);
      setResult(data);
      setError("");
    } catch (requestError) {
      setError(requestError.message || "Unable to load model performance.");
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    loadPerformance();
  }, []);

  const perClassData = useMemo(() => {
    if (!result?.multiclass?.per_class) return [];
    return result.multiclass.per_class.map(item => ({
      name: item.class_name,
      precision: Number((item.precision ?? 0) * 100),
      recall: Number((item.recall ?? 0) * 100),
      f1: Number((item.f1_score ?? 0) * 100)
    }));
  }, [result]);

  const rocData = useMemo(() => {
    const roc = result?.binary?.roc_curve;
    if (!roc) return [];
    return roc.false_positive_rate.map((fpr, index) => ({
      falsePositiveRate: Number(fpr),
      truePositiveRate: Number(roc.true_positive_rate[index] ?? 0)
    }));
  }, [result]);

  if (loading && !result) {
    return <div className="model-loading"><RefreshCw className="model-spinner" size={20} /> Loading model evaluation...</div>;
  }

  if (error) {
    return (
      <div className="model-page">
        <div className="heading model-heading"><div className="globe-icon"><BarChart3 size={38} /></div><div><h1>Model Performance</h1><p>Real evaluation metrics from the saved CyberShield models.</p></div></div>
        <div className="model-error"><AlertCircle size={18} /><span>{error}</span></div>
      </div>
    );
  }

  const binary = result?.binary || {};
  const multiclass = result?.multiclass || {};

  return (
    <div className="model-page">
      <div className="heading model-heading">
        <div className="globe-icon"><BarChart3 size={38} /></div>
        <div><h1>Model Performance</h1><p>Real evaluation metrics from the saved CyberShield models.</p></div>
        <button type="button" className="range" onClick={loadPerformance} disabled={loading}><RefreshCw size={15} className={loading ? "model-spinner" : ""} /> Refresh</button>
      </div>

      <div className="model-transparency">
        <AlertCircle size={18} />
        <div>
          <strong>New Evaluation Experiment</strong>
          <span>{result.experiment_description}</span>
        </div>
      </div>

      {result.limitations?.original_holdout_available === false && (
        <div className="model-limitation">
          <b>Original holdout artifacts unavailable</b>
          <span>{result.limitations.message}</span>
        </div>
      )}

      <section className="panel model-meta-panel">
        <div className="panel-head"><div><Database /><b>Model and evaluation information</b></div><span className="live"><i /> Evaluation metadata</span></div>
        <div className="model-meta-grid">
          <div><small>Binary model</small><strong>{result.models.binary.name}</strong><span>{result.models.binary.algorithm}</span></div>
          <div><small>Multiclass model</small><strong>{result.models.multiclass.name}</strong><span>{result.models.multiclass.algorithm}</span></div>
          <div><small>Input features</small><strong>{result.models.binary.input_features}</strong><span>33 original model columns</span></div>
          <div><small>Feature selection</small><strong>{result.models.binary.feature_selection}</strong><span>{result.methodology?.selection_method || "Saved pipeline selector"}</span></div>
          <div><small>Artifact</small><strong>{result.models.artifact}</strong><span>Saved CyberShield bundle</span></div>
          <div><small>Evaluation dataset</small><strong>{result.dataset.name}</strong><span>{result.dataset.records.toLocaleString()} labeled rows</span></div>
        </div>
      </section>

      <section className="model-section">
        <div className="model-section-title"><div><ShieldCheck /><h2>Binary Classification</h2></div><span>Positive class: Attack · Threshold: 0.50 · Binary averaging</span></div>
        <div className="model-metrics">
          <div className="capture-stat"><small>Accuracy</small><strong>{percent(binary.accuracy)}</strong></div>
          <div className="capture-stat"><small>Precision</small><strong>{percent(binary.precision)}</strong></div>
          <div className="capture-stat"><small>Recall</small><strong>{percent(binary.recall)}</strong></div>
          <div className="capture-stat"><small>F1-score</small><strong>{percent(binary.f1_score)}</strong></div>
          <div className="capture-stat"><small>ROC AUC</small><strong>{percent(binary.roc_auc)}</strong></div>
        </div>

        <div className="model-binary-grid">
          <section className="panel"><div className="panel-head"><div><Target /><b>Confusion matrix</b></div></div><div className="model-confusion-body"><ConfusionMatrix title="Labels: Normal / Attack" labels={binary.confusion_matrix_labels || ["Normal", "Attack"]} matrix={binary.confusion_matrix} /></div></section>
          <section className="panel"><div className="panel-head"><div><BarChart3 /><b>ROC curve</b></div><span className="live">AUC {percent(binary.roc_auc)}</span></div><div className="model-chart-body">{rocData.length ? <ResponsiveContainer width="100%" height="100%"><LineChart data={rocData} margin={{ top: 10, right: 12, bottom: 8, left: 0 }}><CartesianGrid stroke="#123653" strokeDasharray="3 3"/><XAxis type="number" dataKey="falsePositiveRate" domain={[0, 1]} stroke="#9bb7d2"/><YAxis domain={[0, 1]} stroke="#9bb7d2"/><Tooltip contentStyle={{ background:"#041528", border:"1px solid #15527e" }} formatter={(value) => Number(value).toFixed(4)}/><Legend/><Line type="monotone" dataKey="truePositiveRate" name="True positive rate" stroke="#20df9a" dot={false} strokeWidth={2}/></LineChart></ResponsiveContainer> : <div className="model-empty">ROC curve unavailable.</div>}</div></section>
        </div>
      </section>

      <section className="model-section">
        <div className="model-section-title"><div><Target /><h2>Multiclass Classification</h2></div><span>End-to-end attack-family evaluation · Classes: {result.methodology.multiclass_class_order.join(" · ")}</span></div>
        <div className="model-metrics model-multiclass-metrics">
          <div className="capture-stat"><small>Accuracy</small><strong>{percent(multiclass.accuracy)}</strong></div>
          <div className="capture-stat"><small>Macro precision</small><strong>{percent(multiclass.macro_precision)}</strong></div>
          <div className="capture-stat"><small>Macro recall</small><strong>{percent(multiclass.macro_recall)}</strong></div>
          <div className="capture-stat"><small>Macro F1</small><strong>{percent(multiclass.macro_f1)}</strong></div>
          <div className="capture-stat"><small>Weighted precision</small><strong>{percent(multiclass.weighted_precision)}</strong></div>
          <div className="capture-stat"><small>Weighted recall</small><strong>{percent(multiclass.weighted_recall)}</strong></div>
          <div className="capture-stat"><small>Weighted F1</small><strong>{percent(multiclass.weighted_f1)}</strong></div>
        </div>

        <div className="model-multiclass-grid">
          <section className="panel"><div className="panel-head"><div><Target /><b>Confusion matrix</b></div></div><div className="model-confusion-body model-large-confusion"><ConfusionMatrix title="Rows: actual · Columns: predicted" labels={multiclass.confusion_matrix_labels || []} matrix={multiclass.confusion_matrix} /></div></section>
          <section className="panel"><div className="panel-head"><div><BarChart3 /><b>Precision / recall / F1 by class</b></div></div><div className="model-chart-body">{perClassData.length ? <ResponsiveContainer width="100%" height="100%"><BarChart data={perClassData} margin={{ top: 10, right: 12, bottom: 8, left: 0 }}><CartesianGrid stroke="#123653" strokeDasharray="3 3"/><XAxis dataKey="name" stroke="#9bb7d2"/><YAxis domain={[0, 100]} stroke="#9bb7d2"/><Tooltip contentStyle={{ background:"#041528", border:"1px solid #15527e" }} formatter={(value) => `${Number(value).toFixed(2)}%`}/><Legend/><Bar dataKey="precision" name="Precision" fill="#2499ff"/><Bar dataKey="recall" name="Recall" fill="#20df9a"/><Bar dataKey="f1" name="F1" fill="#f59e0b"/></BarChart></ResponsiveContainer> : <div className="model-empty">Per-class metrics unavailable.</div>}</div></section>
        </div>

        <section className="panel model-class-report"><div className="panel-head"><div><BarChart3 /><b>Per-class performance</b></div></div><div className="table-wrap"><table><thead><tr><th>Class</th><th>Precision</th><th>Recall</th><th>F1-score</th><th>Support</th></tr></thead><tbody>{multiclass.per_class?.map(item => <tr key={item.class_name}><td>{item.class_name}</td><td>{percent(item.precision)}</td><td>{percent(item.recall)}</td><td>{percent(item.f1_score)}</td><td>{item.support.toLocaleString()}</td></tr>)}</tbody></table></div></section>
      </section>

      <div className="model-source-note">Dataset: {result.dataset.path} · Model artifact: {result.models.artifact} · CSV digest: {result.dataset.csv_sha256_prefix} · Model digest: {result.dataset.model_sha256_prefix}</div>
    </div>
  );
}
