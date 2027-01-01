import { useEffect, useState } from "react";
import {
  AlertCircle,
  CheckCircle2,
  Globe2,
  RefreshCw,
  Settings as SettingsIcon,
  ShieldCheck,
  SlidersHorizontal
} from "lucide-react";

const API_BASE = "http://127.0.0.1:8000";

function displayValue(value) {
  return value === null || value === undefined || value === "" ? "—" : String(value);
}

function formatCacheDuration(seconds) {
  if (!seconds) return "—";
  if (seconds % 86400 === 0) return `${seconds / 86400} day${seconds === 86400 ? "" : "s"}`;
  if (seconds % 3600 === 0) return `${seconds / 3600} hours`;
  return `${seconds} seconds`;
}

export default function Settings({ interfaceId, onInterfaceChange, refreshInterval, onRefreshIntervalChange }) {
  const [settings, setSettings] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [success, setSuccess] = useState("");

  async function loadSettings() {
    setLoading(true);
    setError("");
    try {
      const response = await fetch(`${API_BASE}/api/settings`);
      const data = await response.json().catch(() => ({}));
      if (!response.ok) throw new Error(data.detail || data.message || `HTTP ${response.status}`);
      setSettings(data);
    } catch (requestError) {
      setError(requestError.message || "Unable to load settings.");
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    loadSettings();
  }, []);

  function saveInterface(value) {
    const trimmed = String(value).trim();
    if (!/^\d+$/.test(trimmed) || Number(trimmed) < 1) {
      setSuccess("");
      setError("Enter a positive network interface ID.");
      return;
    }

    localStorage.setItem("cybershield-default-interface", trimmed);
    onInterfaceChange(trimmed);
    setError("");
    setSuccess("Default network interface saved in this browser.");
  }

  function saveRefreshInterval(value) {
    const milliseconds = Number(value);
    if (![1000, 2000, 5000, 10000, 30000].includes(milliseconds)) {
      setSuccess("");
      setError("Choose a supported dashboard refresh interval.");
      return;
    }

    localStorage.setItem("cybershield-refresh-interval", String(milliseconds));
    onRefreshIntervalChange(milliseconds);
    setError("");
    setSuccess("Dashboard refresh interval saved in this browser.");
  }

  if (loading && !settings) {
    return <div className="settings-loading"><RefreshCw className="settings-spinner" size={20}/> Loading CyberShield settings...</div>;
  }

  const application = settings?.application || {};
  const api = settings?.api || {};
  const live = settings?.live_monitoring || {};
  const detection = settings?.detection || {};
  const geolocation = settings?.geolocation || {};

  return (
    <div className="settings-page">
      <div className="heading settings-heading">
        <div className="globe-icon"><SettingsIcon size={38}/></div>
        <div><h1>Settings</h1><p>Application configuration and system information.</p></div>
        <button type="button" className="range" onClick={loadSettings} disabled={loading}><RefreshCw size={15} className={loading ? "settings-spinner" : ""}/> Refresh</button>
      </div>

      {error && <div className="settings-message error" role="alert"><AlertCircle size={18}/><span>{error}</span></div>}
      {success && <div className="settings-message success" role="status"><CheckCircle2 size={18}/><span>{success}</span></div>}

      <div className="settings-grid">
        <section className="panel settings-section">
          <div className="panel-head"><div><SlidersHorizontal/><b>Application settings</b></div></div>
          <div className="settings-fields">
            <div><small>Application name</small><strong>{application.name || "CyberShield SOC"}</strong></div>
            <div><small>Frontend version</small><strong>{application.frontend_version || "—"}</strong></div>
            <div><small>Backend version</small><strong>{application.backend_version || "—"}</strong></div>
            <div><small>Configured API URL</small><strong>{api.url || "—"}</strong></div>
            <div><small>Backend connection</small><strong className={api.backend_available ? "settings-online" : "settings-offline"}>{api.backend_available ? "ONLINE" : "OFFLINE"}</strong></div>
            <label>
              <span>Dashboard refresh interval</span>
              <select value={refreshInterval} onChange={event => saveRefreshInterval(event.target.value)}>
                <option value="1000">1 second</option>
                <option value="2000">2 seconds</option>
                <option value="5000">5 seconds</option>
                <option value="10000">10 seconds</option>
                <option value="30000">30 seconds</option>
              </select>
              <small>Saved locally in this browser.</small>
            </label>
          </div>
        </section>

        <section className="panel settings-section">
          <div className="panel-head"><div><RefreshCw/><b>Live monitoring settings</b></div></div>
          <div className="settings-fields">
            <label>
              <span>Default network interface</span>
              <input type="number" min="1" value={interfaceId} onChange={event => onInterfaceChange(event.target.value)} onBlur={event => saveInterface(event.target.value)} />
              <small>Saved locally. Interface IDs differ between computers and are not auto-applied to active capture.</small>
            </label>
            <div><small>Current monitoring status</small><strong className={live.running ? "settings-online" : "settings-warning"}>{live.running ? "RUNNING" : "STOPPED"}</strong></div>
            <div><small>Active interface</small><strong>{displayValue(live.interface)}</strong></div>
            <div><small>Capture error</small><strong>{displayValue(live.capture_error)}</strong></div>
          </div>
        </section>

        <section className="panel settings-section">
          <div className="panel-head"><div><ShieldCheck/><b>Detection settings</b></div></div>
          <div className="settings-fields">
            <div><small>Binary model</small><strong>{displayValue(detection.binary_model)}</strong><span>{displayValue(detection.binary_algorithm)}</span></div>
            <div><small>Multiclass model</small><strong>{displayValue(detection.multiclass_model)}</strong><span>{displayValue(detection.multiclass_algorithm)}</span></div>
            <div><small>Input features</small><strong>{displayValue(detection.feature_count)}</strong></div>
            <div><small>Feature selection</small><strong>{displayValue(detection.selection)}</strong></div>
            <div><small>Binary detection threshold</small><strong>{detection.threshold === null || detection.threshold === undefined ? "—" : Number(detection.threshold).toFixed(2)}</strong><span>Read-only; backend mutation is not supported</span></div>
          </div>
        </section>

        <section className="panel settings-section">
          <div className="panel-head"><div><Globe2/><b>Geolocation settings</b></div></div>
          <div className="settings-fields">
            <div><small>Configured provider</small><strong>{displayValue(geolocation.provider)}</strong></div>
            <div><small>Provider documentation</small><strong>{displayValue(geolocation.provider_docs)}</strong></div>
            <div><small>Cache duration</small><strong>{formatCacheDuration(geolocation.cache_duration_seconds)}</strong></div>
            <div className="settings-notice"><small>Accuracy notice</small><strong>{displayValue(geolocation.accuracy_notice)}</strong></div>
          </div>
        </section>

        <section className="panel settings-section settings-wide">
          <div className="panel-head"><div><ShieldCheck/><b>System information</b></div></div>
          <div className="settings-system-grid">
            <div><small>Backend availability</small><strong className={api.backend_available ? "settings-online" : "settings-offline"}>{api.backend_available ? "AVAILABLE" : "UNAVAILABLE"}</strong></div>
            <div><small>Model availability</small><strong className={api.model_file_present && api.models_loaded ? "settings-online" : "settings-warning"}>{api.model_file_present ? (api.models_loaded ? "LOADED" : "MODEL FILE PRESENT") : "MISSING"}</strong></div>
            <div><small>Live capture</small><strong className={live.running ? "settings-online" : "settings-warning"}>{live.running ? "RUNNING" : "STOPPED"}</strong></div>
            <div><small>Application version</small><strong>{application.frontend_version || "—"}</strong></div>
          </div>
        </section>
      </div>
    </div>
  );
}
