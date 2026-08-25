// frontend/src/App.jsx
import React, { useState, useEffect, useCallback } from 'react';
import Header from './components/Header';
import TimeBudgetSlider from './components/TimeBudgetSlider';
import FileUploadPanel from './components/FileUploadPanel';
import ResultsDashboard from './components/ResultsDashboard';
import BaselineComparison from './components/BaselineComparison';
import ExplainabilityPanel from './components/ExplainabilityPanel';
import VulnerabilityCatalog from './components/VulnerabilityCatalog';
import { 
  checkHealth, 
  getVulnerabilities, 
  optimizeRemediation,
  uploadAndOptimize
} from './services/apiClient';
import { AlertCircle } from 'lucide-react';

export default function App() {
  const [timeBudget, setTimeBudget] = useState(15.0);
  const [isLoading, setIsLoading] = useState(false);
  const [isUploading, setIsUploading] = useState(false);
  const [apiHealthy, setApiHealthy] = useState(false);
  const [error, setError] = useState(null);
  const [activeNav, setActiveNav] = useState('plan'); // 'plan' | 'benchmark' | 'explainability' | 'catalog'
  
  // Data source mode: 'demo' | 'upload'
  const [dataSourceMode, setDataSourceMode] = useState('demo');

  // Completely isolated state for Demo Dataset (50 CVEs)
  const [demoOptimizeData, setDemoOptimizeData] = useState(null);
  const [demoVulnerabilities, setDemoVulnerabilities] = useState([]);

  // Completely isolated state for Uploaded Scanner File
  const [activeFile, setActiveFile] = useState(null);
  const [fileStats, setFileStats] = useState(null);
  const [uploadOptimizeData, setUploadOptimizeData] = useState(null);
  const [uploadVulnerabilities, setUploadVulnerabilities] = useState([]);

  // Load demo dataset and run initial knapsack optimization
  const loadDemoData = useCallback(async (targetBudget = timeBudget) => {
    try {
      setIsLoading(true);
      setError(null);

      // Verify health probe
      try {
        await checkHealth();
        setApiHealthy(true);
      } catch (hErr) {
        setApiHealthy(false);
        console.warn('Backend currently offline or unreachable:', hErr);
      }

      // Fetch 50 demo vulnerabilities
      const vulnsRes = await getVulnerabilities();
      setDemoVulnerabilities(vulnsRes.vulnerabilities || []);

      // Run knapsack optimization on demo dataset
      const optRes = await optimizeRemediation(targetBudget);
      setDemoOptimizeData(optRes);
    } catch (err) {
      setError(err.message || 'Failed to initialize demo dataset.');
    } finally {
      setIsLoading(false);
    }
  }, [timeBudget]);

  useEffect(() => {
    loadDemoData();
  }, []);

  // Handle switching between Demo Mode and File Upload Mode
  const handleSwitchMode = (newMode) => {
    setDataSourceMode(newMode);
    setError(null);

    if (newMode === 'demo') {
      // Restore / verify demo dataset state
      if (!demoOptimizeData || demoVulnerabilities.length === 0) {
        loadDemoData(timeBudget);
      }
    }
  };

  // Re-run optimization when slider budget changes or "Solve Knapsack" is clicked
  const handleOptimize = async (customBudget = null) => {
    const targetBudget = customBudget !== null ? customBudget : timeBudget;
    try {
      setIsLoading(true);
      setError(null);

      if (dataSourceMode === 'upload') {
        if (!activeFile) {
          setIsLoading(false);
          return;
        }
        // Run optimization against uploaded file
        const res = await uploadAndOptimize(activeFile, targetBudget);
        setUploadOptimizeData(res);
        if (res.file_stats) {
          setFileStats(res.file_stats);
        }
        const combined = [
          ...(res.selected_vulnerabilities || []),
          ...(res.skipped_vulnerabilities || [])
        ];
        if (combined.length > 0) {
          setUploadVulnerabilities(combined);
        }
      } else {
        // Run optimization against demo dataset
        const res = await optimizeRemediation(targetBudget);
        setDemoOptimizeData(res);
      }
      setApiHealthy(true);
    } catch (err) {
      setError(err.message || 'Optimization failed.');
    } finally {
      setIsLoading(false);
    }
  };

  // Upload handler for user-selected scanner files (CSV or JSON)
  const handleFileUpload = async (file) => {
    try {
      setIsUploading(true);
      setIsLoading(true);
      setError(null);

      const res = await uploadAndOptimize(file, timeBudget);
      setActiveFile(file);
      setFileStats(res.file_stats || null);
      setUploadOptimizeData(res);
      setDataSourceMode('upload');

      const combined = [
        ...(res.selected_vulnerabilities || []),
        ...(res.skipped_vulnerabilities || [])
      ];
      setUploadVulnerabilities(combined);
      setApiHealthy(true);
    } catch (err) {
      setError(`File processing error: ${err.message}`);
    } finally {
      setIsUploading(false);
      setIsLoading(false);
    }
  };

  // Reset upload state and restore demo dataset
  const handleResetToDemo = () => {
    setActiveFile(null);
    setFileStats(null);
    setUploadOptimizeData(null);
    setUploadVulnerabilities([]);
    setDataSourceMode('demo');
    if (!demoOptimizeData || demoVulnerabilities.length === 0) {
      loadDemoData(timeBudget);
    }
  };

  // Budget slider change
  const handleBudgetChange = (newBudget) => {
    setTimeBudget(newBudget);
  };

  // Determine active context based strictly on current mode
  const isDemo = dataSourceMode === 'demo';
  const currentOptimizeData = isDemo ? demoOptimizeData : uploadOptimizeData;
  const currentVulnerabilities = isDemo ? demoVulnerabilities : uploadVulnerabilities;
  const hasActiveResults = isDemo ? !!demoOptimizeData : (!!activeFile && !!uploadOptimizeData);

  return (
    <div className="min-h-screen bg-[#0B0F19] text-slate-100 flex flex-col font-sans">
      <Header
        activeNav={activeNav}
        setActiveNav={setActiveNav}
        apiHealthy={apiHealthy}
        totalCount={currentVulnerabilities.length}
      />

      <main className="flex-1 max-w-7xl w-full mx-auto px-4 sm:px-6 lg:px-8 py-8 space-y-8">
        {/* Error Alert */}
        {error && (
          <div className="p-4 rounded-xl bg-rose-500/10 border border-rose-500/40 text-rose-300 text-xs flex items-center justify-between">
            <div className="flex items-center gap-2">
              <AlertCircle className="w-5 h-5 flex-shrink-0 text-rose-400" />
              <span>{error}</span>
            </div>
            <button
              onClick={() => handleOptimize()}
              className="px-3 py-1 bg-rose-500/20 hover:bg-rose-500/30 rounded text-rose-200 font-semibold transition-all"
            >
              Retry
            </button>
          </div>
        )}

        {/* Data Source Mode Switcher & Ingestion Panel */}
        <FileUploadPanel
          onFileUpload={handleFileUpload}
          activeFile={activeFile}
          fileStats={fileStats}
          onResetToDemo={handleResetToDemo}
          isUploading={isUploading}
          dataSourceMode={dataSourceMode}
          onSwitchMode={handleSwitchMode}
        />

        {/* Time Budget Slider: Rendered in Demo Mode OR when an Uploaded File is Active */}
        {hasActiveResults && (
          <TimeBudgetSlider
            timeBudget={timeBudget}
            setTimeBudget={handleBudgetChange}
            onOptimize={() => handleOptimize(timeBudget)}
            isLoading={isLoading || isUploading}
            timeConsumed={currentOptimizeData?.time_consumed_hours || 0}
            timeRemaining={currentOptimizeData?.time_remaining_hours || 0}
            totalAvailableMax={120}
          />
        )}

        {/* View Switcher based on Active Nav Tab */}
        {activeNav === 'plan' && (
          <ResultsDashboard
            optimizeData={currentOptimizeData}
            timeBudget={timeBudget}
            isLoading={isLoading || isUploading}
            dataSourceMode={dataSourceMode}
            hasActiveFile={!!activeFile}
          />
        )}

        {activeNav === 'benchmark' && (
          <BaselineComparison
            optimizeData={currentOptimizeData}
            timeBudget={timeBudget}
          />
        )}

        {activeNav === 'explainability' && (
          <ExplainabilityPanel
            optimizeData={currentOptimizeData}
            timeBudget={timeBudget}
          />
        )}

        {activeNav === 'catalog' && (
          <VulnerabilityCatalog
            vulnerabilities={currentVulnerabilities}
          />
        )}
      </main>

      {/* Footer */}
      <footer className="border-t border-slate-800/80 bg-slate-950 py-6 text-center text-xs text-slate-500">
        <div className="max-w-7xl mx-auto px-4 flex flex-col sm:flex-row items-center justify-between gap-2">
          <span>Cyber-ROI Optimizer &copy; 2026. Enterprise Risk-Remediation Optimization Platform.</span>
          <span className="font-mono text-slate-400">NVD &bull; FIRST EPSS &bull; CISA KEV &bull; 0/1 Knapsack Solver</span>
        </div>
      </footer>
    </div>
  );
}
