// frontend/src/components/ExplainabilityPanel.jsx
import React from 'react';
import { 
  HelpCircle, 
  Cpu, 
  Flame, 
  Clock, 
  CheckCircle2, 
  XCircle, 
  Calculator, 
  Lightbulb, 
  ArrowRight, 
  ShieldAlert 
} from 'lucide-react';

export default function ExplainabilityPanel({ optimizeData, timeBudget }) {
  if (!optimizeData || optimizeData.selected_vulnerabilities?.length === 0) {
    return (
      <div className="glass-panel rounded-xl p-12 text-center border border-slate-800 space-y-4">
        <div className="p-3.5 rounded-full bg-purple-500/10 text-purple-400 border border-purple-500/20 w-fit mx-auto">
          <Cpu className="w-8 h-8" />
        </div>
        <div className="space-y-1">
          <h3 className="text-lg font-bold text-white">Decision Reasoning Awaiting Data</h3>
          <p className="text-xs text-slate-400 max-w-md mx-auto">
            Upload a scanner report or switch to Demo Dataset mode to view AI decision reasoning, prioritization rationale, and mathematical formula breakdowns.
          </p>
        </div>
      </div>
    );
  }

  const selected = optimizeData.selected_vulnerabilities || [];
  const skipped = optimizeData.skipped_vulnerabilities || [];

  // Find interesting examples for explainability
  // 1. High CVSS skipped (CVSS >= 8.5 but skipped)
  const highCvssSkipped = skipped.filter(v => v.cvss_score >= 8.5).slice(0, 3);

  // 2. High ROI selected (ROI >= 15.0 or moderate CVSS but active KEV / fast fix)
  const highRoiSelected = selected.slice(0, 3);

  return (
    <div className="space-y-6">
      {/* Explainability Overview Banner */}
      <div className="glass-panel rounded-xl p-6 border border-slate-800 bg-gradient-to-r from-slate-900 via-slate-900 to-purple-950/40">
        <div className="flex items-center gap-3 mb-2">
          <div className="p-2.5 rounded-lg bg-purple-500/20 text-purple-400 border border-purple-500/30">
            <Cpu className="w-6 h-6" />
          </div>
          <div>
            <h2 className="text-xl font-bold text-white">
              Mathematical Explainability & Decision Reasoning
            </h2>
            <p className="text-xs text-slate-400">
              Transparent justifications for every vulnerability selected or deferred by the optimization algorithm.
            </p>
          </div>
        </div>
      </div>

      {/* Decision Rationale Spotlights */}
      <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
        {/* Spotlight 1: Why High-ROI Items Were Selected */}
        <div className="glass-panel rounded-xl p-5 border border-cyan-500/30 space-y-4">
          <div className="flex items-center gap-2 text-cyan-400 font-bold text-sm">
            <CheckCircle2 className="w-5 h-5 text-emerald-400" />
            <span>Why Were These Selected? (High ROI Prioritization)</span>
          </div>
          <p className="text-xs text-slate-400">
            These vulnerabilities provide the highest security risk reduction per engineering hour spent.
          </p>

          <div className="space-y-3">
            {highRoiSelected.map((vuln) => (
              <div key={vuln.cve_id} className="bg-slate-900/90 p-3.5 rounded-lg border border-slate-800 text-xs space-y-1.5">
                <div className="flex items-center justify-between">
                  <span className="font-mono font-bold text-white">{vuln.cve_id}</span>
                  <span className="px-2 py-0.5 rounded bg-cyan-500/20 text-cyan-400 font-mono font-bold text-[10px]">
                    ROI: {(vuln.roi || 0).toFixed(2)} risk/h
                  </span>
                </div>
                <div className="text-[11px] text-slate-300">
                  {vuln.title}
                </div>
                <div className="text-[11px] text-emerald-400/90 leading-relaxed font-sans bg-emerald-950/30 p-2 rounded border border-emerald-900/40">
                  {optimizeData.explanations?.[vuln.cve_id] || vuln.explanation}
                </div>
              </div>
            ))}
          </div>
        </div>

        {/* Spotlight 2: Why Certain High-CVSS Items Were Skipped */}
        <div className="glass-panel rounded-xl p-5 border border-amber-500/30 space-y-4">
          <div className="flex items-center gap-2 text-amber-400 font-bold text-sm">
            <XCircle className="w-5 h-5 text-rose-400" />
            <span>Why Were Certain High-CVSS Items Skipped?</span>
          </div>
          <p className="text-xs text-slate-400">
            Traditional CVSS-only triage would blindly allocate hours here, despite poor ROI or low real-world exploit probability.
          </p>

          <div className="space-y-3">
            {highCvssSkipped.length === 0 ? (
              <p className="text-xs text-slate-500 italic p-3 bg-slate-900/60 rounded-lg">
                All critical items fit within the current budget allocation.
              </p>
            ) : (
              highCvssSkipped.map((vuln) => (
                <div key={vuln.cve_id} className="bg-slate-900/90 p-3.5 rounded-lg border border-slate-800 text-xs space-y-1.5">
                  <div className="flex items-center justify-between">
                    <span className="font-mono font-bold text-white">{vuln.cve_id}</span>
                    <span className="px-2 py-0.5 rounded bg-rose-500/20 text-rose-400 font-mono font-bold text-[10px]">
                      CVSS: {vuln.cvss_score.toFixed(1)} | Effort: {vuln.remediation_time_hours.toFixed(1)}h
                    </span>
                  </div>
                  <div className="text-[11px] text-slate-300">
                    {vuln.title}
                  </div>
                  <div className="text-[11px] text-amber-300/90 leading-relaxed font-sans bg-amber-950/30 p-2 rounded border border-amber-900/40">
                    {optimizeData.explanations?.[vuln.cve_id] || (
                      `Skipped because required time (${vuln.remediation_time_hours}h) yields lower composite risk reduction ROI (${(vuln.roi || 0).toFixed(2)} risk/h) compared to available alternatives.`
                    )}
                  </div>
                </div>
              ))
            )}
          </div>
        </div>
      </div>

      {/* Risk Scoring & ROI Formula Reference Card */}
      <div className="glass-panel rounded-xl p-6 border border-slate-800">
        <div className="flex items-center gap-2 text-white font-bold text-sm mb-4">
          <Calculator className="w-5 h-5 text-cyan-400" />
          <span>Composite Risk & ROI Mathematical Model</span>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-3 gap-4 text-xs font-mono">
          <div className="bg-slate-900/90 p-4 rounded-lg border border-slate-800 space-y-2">
            <div className="text-cyan-400 font-bold">1. Composite Risk Score</div>
            <div className="text-slate-200 bg-slate-950 p-2 rounded border border-slate-800/80 text-[11px]">
              Risk = CVSS × (1.0 + EPSS) × M_KEV × M_Crit
            </div>
            <p className="text-[11px] text-slate-400 font-sans">
              Combines intrinsic severity (CVSS), statistical exploit probability (EPSS), active in-the-wild exploitation (KEV = 1.5x), and asset criticality (0.85x - 1.30x).
            </p>
          </div>

          <div className="bg-slate-900/90 p-4 rounded-lg border border-slate-800 space-y-2">
            <div className="text-purple-400 font-bold">2. Remediation ROI</div>
            <div className="text-slate-200 bg-slate-950 p-2 rounded border border-slate-800/80 text-[11px]">
              ROI = Composite_Risk / Hours_Effort
            </div>
            <p className="text-[11px] text-slate-400 font-sans">
              Calculates marginal risk reduction per engineering work-hour, exposing high-value "quick fixes" vs. low-yield time sinks.
            </p>
          </div>

          <div className="bg-slate-900/90 p-4 rounded-lg border border-slate-800 space-y-2">
            <div className="text-emerald-400 font-bold">3. 0/1 Knapsack DP Solver</div>
            <div className="text-slate-200 bg-slate-950 p-2 rounded border border-slate-800/80 text-[11px]">
              Max ∑ x_i · Risk_i  s.t.  ∑ x_i · Time_i ≤ Budget
            </div>
            <p className="text-[11px] text-slate-400 font-sans">
              Guarantees mathematically optimal subset selection in discrete time, outperforming heuristic greedy sorting.
            </p>
          </div>
        </div>
      </div>
    </div>
  );
}
