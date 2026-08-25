// frontend/src/components/ResultsDashboard.jsx
import React, { useState } from 'react';
import { 
  ShieldCheck, 
  ShieldAlert, 
  Clock, 
  TrendingUp, 
  Download, 
  Search, 
  Filter, 
  ChevronDown, 
  ChevronUp, 
  Flame, 
  Info, 
  Layers, 
  CheckCircle2, 
  XCircle, 
  FileText, 
  Server,
  UploadCloud
} from 'lucide-react';

export default function ResultsDashboard({
  optimizeData,
  timeBudget,
  isLoading,
  dataSourceMode = 'demo',
  hasActiveFile = false
}) {
  const [activeTab, setActiveTab] = useState('selected'); // 'selected' | 'skipped'
  const [searchTerm, setSearchTerm] = useState('');
  const [severityFilter, setSeverityFilter] = useState('ALL');
  const [expandedCve, setExpandedCve] = useState(null);

  if (!optimizeData) {
    if (dataSourceMode === 'upload' && !hasActiveFile) {
      return (
        <div className="glass-panel rounded-xl p-12 text-center border border-slate-800 space-y-4">
          <div className="p-3.5 rounded-full bg-cyan-500/10 text-cyan-400 border border-cyan-500/20 w-fit mx-auto">
            <UploadCloud className="w-8 h-8" />
          </div>
          <div className="space-y-1">
            <h3 className="text-lg font-bold text-white">No Scanner Report Uploaded Yet</h3>
            <p className="text-xs text-slate-400 max-w-md mx-auto">
              Please upload a vulnerability report (CSV or JSON) above or select a sample scan to view threat intelligence enrichment, composite risk scores, and the 0/1 Knapsack optimal plan.
            </p>
          </div>
        </div>
      );
    }

    return (
      <div className="glass-panel rounded-xl p-12 text-center border border-slate-800">
        <ShieldCheck className="w-12 h-12 text-slate-600 mx-auto mb-3" />
        <h3 className="text-lg font-semibold text-slate-300">Ready to Optimize</h3>
        <p className="text-sm text-slate-500 max-w-md mx-auto mt-1">
          Adjust the time budget slider above and click "Solve 0/1 Knapsack" to generate the optimal remediation schedule.
        </p>
      </div>
    );
  }

  const selected = optimizeData.selected_vulnerabilities || [];
  const skipped = optimizeData.skipped_vulnerabilities || [];
  const totalRisk = optimizeData.total_risk_reduced || 0;
  const timeConsumed = optimizeData.time_consumed_hours || 0;
  const timeRemaining = optimizeData.time_remaining_hours || 0;
  const fileStats = optimizeData.file_stats;

  // Calculate average ROI of selected set
  const avgRoi = selected.length > 0 && timeConsumed > 0 
    ? (totalRisk / timeConsumed).toFixed(2) 
    : '0.00';

  const currentList = activeTab === 'selected' ? selected : skipped;

  const filteredList = currentList.filter((item) => {
    const matchesSearch = 
      item.cve_id.toLowerCase().includes(searchTerm.toLowerCase()) ||
      (item.title && item.title.toLowerCase().includes(searchTerm.toLowerCase())) ||
      (item.asset_name && item.asset_name.toLowerCase().includes(searchTerm.toLowerCase()));
    
    if (severityFilter === 'ALL') return matchesSearch;
    if (severityFilter === 'CRITICAL') return matchesSearch && item.cvss_score >= 9.0;
    if (severityFilter === 'HIGH') return matchesSearch && item.cvss_score >= 7.0 && item.cvss_score < 9.0;
    if (severityFilter === 'MEDIUM') return matchesSearch && item.cvss_score >= 4.0 && item.cvss_score < 7.0;
    if (severityFilter === 'LOW') return matchesSearch && item.cvss_score < 4.0;
    if (severityFilter === 'KEV') return matchesSearch && item.kev_status;
    return matchesSearch;
  });

  const getCvssBadge = (score) => {
    if (score >= 9.0) return 'bg-rose-500/20 text-rose-400 border-rose-500/40';
    if (score >= 7.0) return 'bg-amber-500/20 text-amber-400 border-amber-500/40';
    if (score >= 4.0) return 'bg-yellow-500/20 text-yellow-400 border-yellow-500/40';
    return 'bg-emerald-500/20 text-emerald-400 border-emerald-500/40';
  };

  const getCriticalityBadge = (crit) => {
    switch ((crit || '').toLowerCase()) {
      case 'critical':
        return 'bg-purple-500/20 text-purple-300 border-purple-500/40';
      case 'high':
        return 'bg-blue-500/20 text-blue-300 border-blue-500/40';
      case 'medium':
        return 'bg-slate-700/50 text-slate-300 border-slate-600';
      default:
        return 'bg-slate-800 text-slate-400 border-slate-700';
    }
  };

  const getEnrichmentBadge = (status) => {
    switch ((status || '').toUpperCase()) {
      case 'FULL':
        return <span className="text-[9px] px-1.5 py-0.5 rounded bg-emerald-950 text-emerald-400 border border-emerald-800 font-mono">NVD+EPSS</span>;
      case 'PARTIAL':
        return <span className="text-[9px] px-1.5 py-0.5 rounded bg-blue-950 text-blue-400 border border-blue-800 font-mono">PARTIAL</span>;
      default:
        return <span className="text-[9px] px-1.5 py-0.5 rounded bg-slate-800 text-slate-400 border border-slate-700 font-mono">FALLBACK</span>;
    }
  };

  const exportCsv = () => {
    if (selected.length === 0) return;
    const headers = ['Priority Rank', 'CVE ID', 'Title', 'Asset/Host', 'CVSS', 'EPSS', 'KEV Listed', 'Asset Criticality', 'Remediation Hours', 'Composite Risk Score', 'ROI (Risk/Hr)', 'Rationale'];
    const rows = selected.map((v, idx) => [
      idx + 1,
      v.cve_id,
      `"${(v.title || '').replace(/"/g, '""')}"`,
      `"${(v.asset_name || '').replace(/"/g, '""')}"`,
      v.cvss_score,
      v.epss_score,
      v.kev_status ? 'YES' : 'NO',
      v.asset_criticality || 'Medium',
      v.remediation_time_hours,
      v.risk_score || '',
      v.roi || '',
      `"${(optimizeData.explanations?.[v.cve_id] || v.explanation || '').replace(/"/g, '""')}"`
    ]);

    const csvContent = 'data:text/csv;charset=utf-8,' + [headers.join(','), ...rows.map(e => e.join(','))].join('\n');
    const encodedUri = encodeURI(csvContent);
    const link = document.createElement('a');
    link.setAttribute('href', encodedUri);
    link.setAttribute('download', `remediation_plan_${timeBudget}h.csv`);
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
  };

  return (
    <div className="space-y-6">
      {/* File Ingestion Banner if Active */}
      {fileStats && (
        <div className="glass-panel rounded-xl p-4 border border-cyan-500/30 bg-gradient-to-r from-slate-900 via-slate-900 to-cyan-950/30 flex items-center justify-between text-xs">
          <div className="flex items-center gap-3">
            <FileText className="w-5 h-5 text-cyan-400" />
            <div>
              <span className="font-bold text-white font-mono">{fileStats.filename}</span>
              <span className="text-slate-400 ml-2">
                ({fileStats.cves_extracted} CVEs parsed, {fileStats.nvd_enriched_count} NVD CVSS, {fileStats.epss_enriched_count} FIRST EPSS, {fileStats.kev_matches_count} CISA KEV matches)
              </span>
            </div>
          </div>
          <span className="text-[11px] px-2.5 py-0.5 rounded-full bg-cyan-500/20 text-cyan-300 font-mono font-semibold border border-cyan-500/40">
            Active Scan Dataset
          </span>
        </div>
      )}

      {/* KPI Cards Row */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        {/* Total Risk Reduced */}
        <div className="glass-panel rounded-xl p-5 border border-slate-800 glow-emerald">
          <div className="flex items-center justify-between text-slate-400 mb-2">
            <span className="text-xs font-semibold uppercase tracking-wider">Total Risk Reduced</span>
            <ShieldCheck className="w-5 h-5 text-emerald-400" />
          </div>
          <div className="flex items-baseline gap-2">
            <span className="text-3xl font-extrabold text-white font-mono">{totalRisk.toFixed(2)}</span>
            <span className="text-xs text-emerald-400 font-semibold">points</span>
          </div>
          <p className="text-[11px] text-slate-400 mt-1.5">
            Maximized via 0/1 Knapsack solver
          </p>
        </div>

        {/* Remediated Count */}
        <div className="glass-panel rounded-xl p-5 border border-slate-800">
          <div className="flex items-center justify-between text-slate-400 mb-2">
            <span className="text-xs font-semibold uppercase tracking-wider">Remediated Vulns</span>
            <Layers className="w-5 h-5 text-cyan-400" />
          </div>
          <div className="flex items-baseline gap-2">
            <span className="text-3xl font-extrabold text-cyan-400 font-mono">{selected.length}</span>
            <span className="text-xs text-slate-400 font-mono">/ {selected.length + skipped.length} total</span>
          </div>
          <p className="text-[11px] text-slate-400 mt-1.5">
            {skipped.length} skipped due to budget constraint
          </p>
        </div>

        {/* Time Budget Consumed */}
        <div className="glass-panel rounded-xl p-5 border border-slate-800">
          <div className="flex items-center justify-between text-slate-400 mb-2">
            <span className="text-xs font-semibold uppercase tracking-wider">Time Consumed</span>
            <Clock className="w-5 h-5 text-blue-400" />
          </div>
          <div className="flex items-baseline gap-2">
            <span className="text-3xl font-extrabold text-white font-mono">{timeConsumed.toFixed(1)}h</span>
            <span className="text-xs text-slate-400 font-mono">/ {timeBudget.toFixed(1)}h</span>
          </div>
          <p className="text-[11px] text-slate-400 mt-1.5">
            Buffer remaining: <strong className="text-slate-200">{timeRemaining.toFixed(1)}h</strong>
          </p>
        </div>

        {/* Average ROI Efficiency */}
        <div className="glass-panel rounded-xl p-5 border border-slate-800">
          <div className="flex items-center justify-between text-slate-400 mb-2">
            <span className="text-xs font-semibold uppercase tracking-wider">Plan ROI Efficiency</span>
            <TrendingUp className="w-5 h-5 text-purple-400" />
          </div>
          <div className="flex items-baseline gap-2">
            <span className="text-3xl font-extrabold text-purple-300 font-mono">{avgRoi}</span>
            <span className="text-xs text-purple-400 font-semibold">risk/hr</span>
          </div>
          <p className="text-[11px] text-slate-400 mt-1.5">
            Optimal risk points reduced per hour
          </p>
        </div>
      </div>

      {/* Main Table Container */}
      <div className="glass-panel rounded-xl border border-slate-800 overflow-hidden">
        {/* Table Controls Header */}
        <div className="p-5 border-b border-slate-800 flex flex-col md:flex-row md:items-center justify-between gap-4">
          {/* Tabs: Selected vs Skipped */}
          <div className="flex items-center gap-2 bg-slate-900/80 p-1 rounded-lg border border-slate-800 w-fit">
            <button
              onClick={() => setActiveTab('selected')}
              className={`flex items-center gap-2 px-4 py-2 rounded-md text-xs font-semibold transition-all ${
                activeTab === 'selected'
                  ? 'bg-cyan-500 text-black shadow-md'
                  : 'text-slate-400 hover:text-white'
              }`}
            >
              <CheckCircle2 className="w-4 h-4" />
              <span>Selected for Remediation ({selected.length})</span>
            </button>
            <button
              onClick={() => setActiveTab('skipped')}
              className={`flex items-center gap-2 px-4 py-2 rounded-md text-xs font-semibold transition-all ${
                activeTab === 'skipped'
                  ? 'bg-slate-700 text-white shadow-md'
                  : 'text-slate-400 hover:text-white'
              }`}
            >
              <XCircle className="w-4 h-4" />
              <span>Skipped Vulnerabilities ({skipped.length})</span>
            </button>
          </div>

          {/* Search, Filter & Export */}
          <div className="flex flex-wrap items-center gap-3">
            {/* Search Input */}
            <div className="relative">
              <Search className="w-4 h-4 absolute left-3 top-1/2 -translate-y-1/2 text-slate-500" />
              <input
                type="text"
                placeholder="Search CVE, asset, or title..."
                value={searchTerm}
                onChange={(e) => setSearchTerm(e.target.value)}
                className="bg-slate-900 border border-slate-700 rounded-lg pl-9 pr-3 py-1.5 text-xs text-slate-200 placeholder-slate-500 focus:outline-none focus:border-cyan-500 w-48 sm:w-60"
              />
            </div>

            {/* Severity Filter */}
            <div className="relative flex items-center">
              <select
                value={severityFilter}
                onChange={(e) => setSeverityFilter(e.target.value)}
                className="bg-slate-900 border border-slate-700 rounded-lg px-3 py-1.5 text-xs text-slate-200 focus:outline-none focus:border-cyan-500 cursor-pointer appearance-none pr-8"
              >
                <option value="ALL">All Severities</option>
                <option value="CRITICAL">Critical (9.0+)</option>
                <option value="HIGH">High (7.0 - 8.9)</option>
                <option value="MEDIUM">Medium (4.0 - 6.9)</option>
                <option value="LOW">Low (&lt;4.0)</option>
                <option value="KEV">Active KEV Only</option>
              </select>
              <Filter className="w-3.5 h-3.5 absolute right-2.5 top-1/2 -translate-y-1/2 text-slate-500 pointer-events-none" />
            </div>

            {/* Export CSV Button */}
            {activeTab === 'selected' && selected.length > 0 && (
              <button
                onClick={exportCsv}
                className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-750 text-xs font-semibold text-slate-200 border border-slate-700 transition-all active:scale-95"
                title="Export remediation plan as CSV"
              >
                <Download className="w-3.5 h-3.5 text-cyan-400" />
                <span>Export CSV</span>
              </button>
            )}
          </div>
        </div>

        {/* Table Content */}
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="bg-slate-900/60 text-slate-400 uppercase font-mono tracking-wider text-[11px] border-b border-slate-800">
              <tr>
                <th className="py-3 px-4 w-12 text-center">#</th>
                <th className="py-3 px-4">Vulnerability & Asset</th>
                <th className="py-3 px-3 text-center">CVSS</th>
                <th className="py-3 px-3 text-center">EPSS</th>
                <th className="py-3 px-3 text-center">KEV</th>
                <th className="py-3 px-3 text-center">Criticality</th>
                <th className="py-3 px-3 text-right">Effort</th>
                <th className="py-3 px-3 text-right">Risk Score</th>
                <th className="py-3 px-3 text-right">ROI (Risk/h)</th>
                <th className="py-3 px-4 text-center">Action / Reason</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60 font-sans">
              {filteredList.length === 0 ? (
                <tr>
                  <td colSpan="10" className="py-10 text-center text-slate-500">
                    No vulnerabilities matching current filters.
                  </td>
                </tr>
              ) : (
                filteredList.map((vuln, idx) => {
                  const isExpanded = expandedCve === vuln.cve_id;
                  const explanation = optimizeData.explanations?.[vuln.cve_id] || vuln.explanation;
                  
                  return (
                    <React.Fragment key={vuln.cve_id}>
                      <tr className={`hover:bg-slate-850/50 transition-colors ${isExpanded ? 'bg-slate-850/40' : ''}`}>
                        <td className="py-3 px-4 text-center font-mono text-slate-500">
                          {idx + 1}
                        </td>
                        <td className="py-3 px-4 max-w-xs">
                          <div className="flex items-center gap-2">
                            <span 
                              className="font-bold text-white font-mono hover:text-cyan-400 transition-colors cursor-pointer"
                              onClick={() => setExpandedCve(isExpanded ? null : vuln.cve_id)}
                            >
                              {vuln.cve_id}
                            </span>
                            {vuln.enrichment_status && getEnrichmentBadge(vuln.enrichment_status)}
                          </div>
                          <div className="text-[11px] text-slate-300 truncate mt-0.5" title={vuln.title}>
                            {vuln.title || vuln.description}
                          </div>
                          {vuln.asset_name && (
                            <div className="text-[10px] text-cyan-400/80 font-mono flex items-center gap-1 mt-0.5 truncate">
                              <Server className="w-3 h-3" />
                              <span>{vuln.asset_name}</span>
                            </div>
                          )}
                        </td>
                        <td className="py-3 px-3 text-center">
                          <span className={`inline-block px-2 py-0.5 rounded font-mono font-bold border text-[11px] ${getCvssBadge(vuln.cvss_score)}`}>
                            {vuln.cvss_score.toFixed(1)}
                          </span>
                        </td>
                        <td className="py-3 px-3 text-center">
                          <div className="flex flex-col items-center">
                            <span className="font-mono text-slate-200 text-[11px]">
                              {(vuln.epss_score * 100).toFixed(0)}%
                            </span>
                            <div className="w-12 h-1.5 bg-slate-800 rounded-full overflow-hidden mt-1">
                              <div
                                style={{ width: `${vuln.epss_score * 100}%` }}
                                className={`h-full ${
                                  vuln.epss_score > 0.8 ? 'bg-rose-500' : vuln.epss_score > 0.5 ? 'bg-amber-500' : 'bg-cyan-500'
                                }`}
                              />
                            </div>
                          </div>
                        </td>
                        <td className="py-3 px-3 text-center">
                          {vuln.kev_status ? (
                            <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full bg-rose-500/20 text-rose-400 border border-rose-500/40 text-[10px] font-bold">
                              <Flame className="w-3 h-3 fill-rose-500/30" />
                              KEV
                            </span>
                          ) : (
                            <span className="text-slate-600 font-mono text-[11px]">-</span>
                          )}
                        </td>
                        <td className="py-3 px-3 text-center">
                          <span className={`inline-block px-2 py-0.5 rounded border text-[10px] font-semibold ${getCriticalityBadge(vuln.asset_criticality)}`}>
                            {vuln.asset_criticality || 'Medium'}
                          </span>
                        </td>
                        <td className="py-3 px-3 text-right font-mono text-slate-200">
                          {vuln.remediation_time_hours.toFixed(1)}h
                        </td>
                        <td className="py-3 px-3 text-right font-mono font-bold text-white">
                          {(vuln.risk_score || 0).toFixed(2)}
                        </td>
                        <td className="py-3 px-3 text-right font-mono font-bold text-cyan-400">
                          {(vuln.roi || 0).toFixed(2)}
                        </td>
                        <td className="py-3 px-4 text-center">
                          <button
                            onClick={() => setExpandedCve(isExpanded ? null : vuln.cve_id)}
                            className="inline-flex items-center gap-1 text-[11px] text-cyan-400 hover:text-cyan-300 font-medium py-1 px-2 rounded hover:bg-cyan-500/10 transition-all"
                          >
                            <span>Reasoning</span>
                            {isExpanded ? <ChevronUp className="w-3.5 h-3.5" /> : <ChevronDown className="w-3.5 h-3.5" />}
                          </button>
                        </td>
                      </tr>

                      {/* Expandable Explanation Panel */}
                      {isExpanded && (
                        <tr className="bg-slate-900/90 border-b border-cyan-900/30">
                          <td colSpan="10" className="p-4 pl-12 text-slate-300">
                            <div className="flex items-start gap-3 bg-slate-950/80 p-3.5 rounded-lg border border-slate-800">
                              <Info className="w-4 h-4 text-cyan-400 flex-shrink-0 mt-0.5" />
                              <div className="space-y-1 text-xs">
                                <div className="font-semibold text-cyan-300">
                                  Optimization & Prioritization Rationale:
                                </div>
                                <p className="text-slate-300 leading-relaxed font-sans">
                                  {explanation}
                                </p>
                                <p className="text-[11px] text-slate-400 font-mono pt-1">
                                  Detailed Impact: {vuln.description}
                                </p>
                              </div>
                            </div>
                          </td>
                        </tr>
                      )}
                    </React.Fragment>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
