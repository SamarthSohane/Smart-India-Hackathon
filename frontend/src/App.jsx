// frontend/src/App.jsx
import React, { useState, useEffect, useCallback } from 'react';
import Header from './components/Header';
import TimeBudgetSlider from './components/TimeBudgetSlider';
import ResultsDashboard from './components/ResultsDashboard';
import BaselineComparison from './components/BaselineComparison';
import ExplainabilityPanel from './components/ExplainabilityPanel';
import VulnerabilityCatalog from './components/VulnerabilityCatalog';
import { 
  checkHealth, 
  getVulnerabilities, 
  optimizeRemediation 
} from './services/apiClient';
import { AlertCircle, RefreshCw } from 'lucide-react';

export default function App() {
  const [timeBudget, setTimeBudget] = useState(15.0);
  const [optimizeData, setOptimizeData] = useState(null);
  const [allVulnerabilities, setAllVulnerabilities] = useState([]);
  const [isLoading, setIsLoading] = useState(false);
  const [apiHealthy, setApiHealthy] = useState(false);
  const [error, setError] = useState(null);
  const [activeNav, setActiveNav] = useState('plan'); // 'plan' | 'benchmark' | 'explainability' | 'catalog'

  // Fetch initial system data & run default optimization
  const loadInitialData = useCallback(async () => {
    try {
      setIsLoading(true);
      setError(null);

      // Check health
      try {
        await checkHealth();
        setApiHealthy(true);
      } catch (hErr) {
        setApiHealthy(false);
        console.warn('Backend currently offline or unreachable:', hErr);
      }

      // Fetch all vulnerabilities
      const vulnsRes = await getVulnerabilities();
      setAllVulnerabilities(vulnsRes.vulnerabilities || []);

      // Run initial optimization
      const optRes = await optimizeRemediation(timeBudget);
      setOptimizeData(optRes);
    } catch (err) {
      setError(err.message || 'Failed to initialize platform data.');
    } finally {
      setIsLoading(false);
    }
  }, [timeBudget]);

  useEffect(() => {
    loadInitialData();
  }, []);

  // Handler to run optimization with updated budget
  const handleOptimize = async (customBudget = null) => {
    const targetBudget = customBudget !== null ? customBudget : timeBudget;
    try {
      setIsLoading(true);
      setError(null);
      const res = await optimizeRemediation(targetBudget);
      setOptimizeData(res);
      setApiHealthy(true);
    } catch (err) {
      setError(err.message || 'Optimization failed.');
    } finally {
      setIsLoading(false);
    }
  };

  // Re-run optimization when slider stops / changes
  const handleBudgetChange = (newBudget) => {
    setTimeBudget(newBudget);
  };

  return (
    <div className="min-h-screen bg-[#0B0F19] text-slate-100 flex flex-col font-sans">
      <Header
        activeNav={activeNav}
        setActiveNav={setActiveNav}
        apiHealthy={apiHealthy}
        totalCount={allVulnerabilities.length}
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

        {/* Global Dynamic Time Budget Slider Control */}
        <TimeBudgetSlider
          timeBudget={timeBudget}
          setTimeBudget={handleBudgetChange}
          onOptimize={() => handleOptimize(timeBudget)}
          isLoading={isLoading}
          timeConsumed={optimizeData?.time_consumed_hours || 0}
          timeRemaining={optimizeData?.time_remaining_hours || 0}
          totalAvailableMax={120}
        />

        {/* View Switcher based on Active Nav Tab */}
        {activeNav === 'plan' && (
          <ResultsDashboard
            optimizeData={optimizeData}
            timeBudget={timeBudget}
            isLoading={isLoading}
          />
        )}

        {activeNav === 'benchmark' && (
          <BaselineComparison
            optimizeData={optimizeData}
            timeBudget={timeBudget}
          />
        )}

        {activeNav === 'explainability' && (
          <ExplainabilityPanel
            optimizeData={optimizeData}
            timeBudget={timeBudget}
          />
        )}

        {activeNav === 'catalog' && (
          <VulnerabilityCatalog
            vulnerabilities={allVulnerabilities}
          />
        )}
      </main>

      {/* Footer */}
      <footer className="border-t border-slate-800/80 bg-slate-950 py-6 text-center text-xs text-slate-500">
        <div className="max-w-7xl mx-auto px-4 flex flex-col sm:flex-row items-center justify-between gap-2">
          <span>Cyber-ROI Optimizer &copy; 2026. Enterprise Risk-Remediation Optimization Platform.</span>
          <span className="font-mono text-slate-400">0/1 Knapsack DP + CVSS/EPSS/KEV Composite Model</span>
        </div>
      </footer>
    </div>
  );
}
