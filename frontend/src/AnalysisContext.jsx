import { createContext, useCallback, useContext, useEffect, useMemo, useState } from "react";

const API_BASE = "http://127.0.0.1:8000";
const STORAGE_ANALYSIS_KEY = "cybershield-selected-analysis";
const STORAGE_SOURCE_KEY = "cybershield-data-source";
const SOURCES = ["Live Monitoring", "CSV Analysis", "Combined"];

const AnalysisContext = createContext(null);

export function AnalysisProvider({ children }) {
  const [analyses, setAnalyses] = useState([]);
  const [selectedAnalysisId, setSelectedAnalysisId] = useState(
    () => localStorage.getItem(STORAGE_ANALYSIS_KEY) || ""
  );
  const [dataSource, setDataSourceState] = useState(() => {
    const saved = localStorage.getItem(STORAGE_SOURCE_KEY);
    return SOURCES.includes(saved) ? saved : "Live Monitoring";
  });
  const [selectedAnalysis, setSelectedAnalysis] = useState(null);

  const refreshAnalyses = useCallback(async () => {
    const response = await fetch(`${API_BASE}/api/csv/analyses?limit=500`);
    const payload = await response.json().catch(() => ({}));
    if (!response.ok) {
      throw new Error(payload.detail || `HTTP ${response.status}`);
    }

    const items = Array.isArray(payload.analyses) ? payload.analyses : [];
    setAnalyses(items);
    setSelectedAnalysisId(current => {
      if (current) return current;
      const latest = items.find(item => item.status === "completed");
      return latest?.analysis_id || "";
    });
  }, []);

  const selectAnalysis = useCallback(analysisId => {
    setSelectedAnalysisId(analysisId || "");
    setDataSourceState("CSV Analysis");
  }, []);

  const setDataSource = useCallback(source => {
    if (!SOURCES.includes(source)) return;
    setDataSourceState(source);
  }, []);

  useEffect(() => {
    refreshAnalyses().catch(error => {
      console.error("Unable to load CSV analysis sessions:", error);
    });
    const timer = setInterval(() => {
      refreshAnalyses().catch(error => {
        console.error("Unable to refresh CSV analysis sessions:", error);
      });
    }, 3000);
    return () => clearInterval(timer);
  }, [refreshAnalyses]);

  useEffect(() => {
    localStorage.setItem(STORAGE_ANALYSIS_KEY, selectedAnalysisId);
  }, [selectedAnalysisId]);

  useEffect(() => {
    localStorage.setItem(STORAGE_SOURCE_KEY, dataSource);
  }, [dataSource]);

  useEffect(() => {
    if (!selectedAnalysisId) {
      setSelectedAnalysis(null);
      return;
    }
    let active = true;
    fetch(`${API_BASE}/api/csv/analyses/${encodeURIComponent(selectedAnalysisId)}`)
      .then(async response => {
        const payload = await response.json().catch(() => ({}));
        if (!response.ok) {
          const error = new Error(payload.detail || `HTTP ${response.status}`);
          error.status = response.status;
          throw error;
        }
        return payload;
      })
      .then(payload => {
        if (active) setSelectedAnalysis(payload);
      })
      .catch(error => {
        if (active) {
          setSelectedAnalysis(null);
          if (error.status === 404) {
            setSelectedAnalysisId(current => (
              current === selectedAnalysisId ? "" : current
            ));
          }
          console.error("Unable to load selected CSV analysis:", error);
        }
      });
    return () => { active = false; };
  }, [selectedAnalysisId, analyses]);

  const value = useMemo(() => ({
    analyses,
    selectedAnalysis,
    selectedAnalysisId,
    dataSource,
    setDataSource,
    selectAnalysis,
    refreshAnalyses,
  }), [
    analyses,
    selectedAnalysis,
    selectedAnalysisId,
    dataSource,
    setDataSource,
    selectAnalysis,
    refreshAnalyses,
  ]);

  return (
    <AnalysisContext.Provider value={value}>
      {children}
    </AnalysisContext.Provider>
  );
}

export function useAnalysisContext() {
  const context = useContext(AnalysisContext);
  if (!context) {
    throw new Error("useAnalysisContext must be used within AnalysisProvider.");
  }
  return context;
}
