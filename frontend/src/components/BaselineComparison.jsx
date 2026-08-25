// frontend/src/components/BaselineComparison.jsx
import React from 'react';
import { 
  BarChart2, 
  TrendingUp, 
  CheckCircle2, 
  AlertTriangle, 
  ArrowUpRight, 
  Clock, 
  Layers, 
  ShieldCheck,
  Zap
} from 'lucide-react';
import { 
  BarChart, 
  Bar, 
  XAxis, 
  YAxis, 
  CartesianGrid, 
  Tooltip, 
  ResponsiveContainer, 
  Legend,
  Cell
} from 'recharts';

export default function BaselineComparison({ optimizeData, timeBudget }) {
  if (!optimizeData || !optimizeData.baseline_comparison || optimizeData.selected_vulnerabilities?.length === 0) {
    return (
      <div className="glass-panel rounded-xl p-12 text-center border border-slate-800 space-y-4">
        <div className="p-3.5 rounded-full bg-slate-800 text-slate-400 border border-slate-700 w-fit mx-auto">
          <BarChart2 className="w-8 h-8" />
        </div>
        <div className="space-y-1">
          <h3 className="text-lg font-bold text-white">No Baseline Benchmark Available</h3>
          <p className="text-xs text-slate-400 max-w-md mx-auto">
            Upload a scanner report or switch to Demo Dataset mode to compare the 0/1 Knapsack Optimizer against the traditional CVSS Severity-First heuristic.
          </p>
        </div>
      </div>
    );
  }

  const comp = optimizeData.baseline_comparison;
  const optRisk = optimizeData.total_risk_reduced || 0;
  const baseRisk = comp.baseline_risk_reduced || 0;
  const optCount = optimizeData.selected_vulnerabilities?.length || 0;
  const baseCount = comp.baseline_selected_count || 0;
  const optTime = optimizeData.time_consumed_hours || 0;
  const baseTime = comp.baseline_time_consumed_hours || 0;
  const improvementPct = comp.risk_improvement_percentage || 0;

  // Chart Data for Risk Comparison
  const riskChartData = [
    {
      category: 'Total Risk Reduced',
      'Cyber-ROI Optimizer (Knapsack)': optRisk,
      'CVSS Severity-First (Baseline)': baseRisk,
    },
  ];

  return (
    <div className="space-y-6">
      {/* Header Banner */}
      <div className="glass-panel rounded-xl p-6 border border-slate-800 bg-gradient-to-r from-slate-900 via-slate-900 to-cyan-950/40">
        <div className="flex flex-col md:flex-row md:items-center justify-between gap-4">
          <div>
            <div className="flex items-center gap-2 mb-1">
              <span className="px-2.5 py-0.5 rounded-full bg-cyan-500/20 text-cyan-400 border border-cyan-500/40 text-xs font-bold font-mono">
                BENCHMARK ANALYSIS
              </span>
              <span className="text-xs text-slate-400">Budget: {timeBudget.toFixed(1)} Hours</span>
            </div>
            <h2 className="text-xl font-bold text-white flex items-center gap-2">
              0/1 Knapsack Optimizer vs. CVSS Severity-First
            </h2>
            <p className="text-xs text-slate-400 mt-1 max-w-2xl">
              Traditional vulnerability management naively sorts by CVSS base score alone. Cyber-ROI Optimizer
              solves the discrete knapsack problem factoring in exploitability (EPSS + KEV), asset value, and engineering effort.
            </p>
          </div>

          {/* Big Improvement Badge */}
          <div className="flex items-center gap-3 bg-slate-950/80 p-4 rounded-xl border border-emerald-500/40 glow-emerald self-start md:self-auto">
            <div className="p-3 rounded-lg bg-emerald-500/20 text-emerald-400">
              <TrendingUp className="w-7 h-7" />
            </div>
            <div>
              <div className="text-[11px] font-semibold text-slate-400 uppercase tracking-wider">
                Risk Reduction Gain
              </div>
              <div className="text-2xl font-black text-emerald-400 font-mono flex items-center">
                +{improvementPct.toFixed(1)}%
                <ArrowUpRight className="w-5 h-5 ml-0.5" />
              </div>
            </div>
          </div>
        </div>
      </div>

      {/* Side-by-Side Comparison Cards */}
      <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
        {/* Cyber-ROI Optimizer Card */}
        <div className="glass-panel rounded-xl p-6 border border-cyan-500/40 glow-cyan relative overflow-hidden">
          <div className="absolute top-0 right-0 px-3 py-1 bg-cyan-500 text-black text-[11px] font-bold rounded-bl-lg">
            OPTIMAL STRATEGY
          </div>
          <div className="flex items-center gap-3 mb-5">
            <div className="p-2.5 rounded-lg bg-cyan-500/20 text-cyan-400 border border-cyan-500/30">
              <Zap className="w-5 h-5 fill-current" />
            </div>
            <div>
              <h3 className="font-bold text-white text-base">Cyber-ROI Optimizer</h3>
              <p className="text-xs text-cyan-400 font-mono">0/1 Knapsack Dynamic Programming</p>
            </div>
          </div>

          <div className="grid grid-cols-2 gap-4">
            <div className="bg-slate-900/80 p-3.5 rounded-lg border border-slate-800">
              <div className="text-[11px] text-slate-400 uppercase font-semibold">Risk Reduced</div>
              <div className="text-2xl font-black text-white font-mono mt-1">{optRisk.toFixed(2)}</div>
              <div className="text-[10px] text-emerald-400 mt-1 font-semibold flex items-center gap-1">
                <CheckCircle2 className="w-3 h-3" /> Superior ROI
              </div>
            </div>

            <div className="bg-slate-900/80 p-3.5 rounded-lg border border-slate-800">
              <div className="text-[11px] text-slate-400 uppercase font-semibold">Remediated Items</div>
              <div className="text-2xl font-black text-cyan-400 font-mono mt-1">{optCount}</div>
              <div className="text-[10px] text-slate-400 mt-1 font-mono">vulnerabilities</div>
            </div>

            <div className="bg-slate-900/80 p-3.5 rounded-lg border border-slate-800">
              <div className="text-[11px] text-slate-400 uppercase font-semibold">Hours Consumed</div>
              <div className="text-2xl font-black text-slate-200 font-mono mt-1">{optTime.toFixed(1)}h</div>
              <div className="text-[10px] text-slate-400 mt-1 font-mono">of {timeBudget.toFixed(1)}h budget</div>
            </div>

            <div className="bg-slate-900/80 p-3.5 rounded-lg border border-slate-800">
              <div className="text-[11px] text-slate-400 uppercase font-semibold">Average ROI</div>
              <div className="text-2xl font-black text-purple-300 font-mono mt-1">
                {optTime > 0 ? (optRisk / optTime).toFixed(2) : '0.00'}
              </div>
              <div className="text-[10px] text-slate-400 mt-1 font-mono">risk pts / hour</div>
            </div>
          </div>
        </div>

        {/* Traditional CVSS Severity-First Card */}
        <div className="glass-panel rounded-xl p-6 border border-slate-800 opacity-90">
          <div className="flex items-center gap-3 mb-5">
            <div className="p-2.5 rounded-lg bg-slate-800 text-slate-400 border border-slate-700">
              <AlertTriangle className="w-5 h-5 text-amber-400" />
            </div>
            <div>
              <h3 className="font-bold text-slate-200 text-base">CVSS Severity-First</h3>
              <p className="text-xs text-slate-500 font-mono">Legacy Greedy Heuristic</p>
            </div>
          </div>

          <div className="grid grid-cols-2 gap-4">
            <div className="bg-slate-900/60 p-3.5 rounded-lg border border-slate-800">
              <div className="text-[11px] text-slate-400 uppercase font-semibold">Risk Reduced</div>
              <div className="text-2xl font-bold text-slate-300 font-mono mt-1">{baseRisk.toFixed(2)}</div>
              <div className="text-[10px] text-amber-400 mt-1 font-semibold flex items-center gap-1">
                Suboptimal yield
              </div>
            </div>

            <div className="bg-slate-900/60 p-3.5 rounded-lg border border-slate-800">
              <div className="text-[11px] text-slate-400 uppercase font-semibold">Remediated Items</div>
              <div className="text-2xl font-bold text-slate-400 font-mono mt-1">{baseCount}</div>
              <div className="text-[10px] text-slate-500 mt-1 font-mono">vulnerabilities</div>
            </div>

            <div className="bg-slate-900/60 p-3.5 rounded-lg border border-slate-800">
              <div className="text-[11px] text-slate-400 uppercase font-semibold">Hours Consumed</div>
              <div className="text-2xl font-bold text-slate-400 font-mono mt-1">{baseTime.toFixed(1)}h</div>
              <div className="text-[10px] text-slate-500 mt-1 font-mono">of {timeBudget.toFixed(1)}h budget</div>
            </div>

            <div className="bg-slate-900/60 p-3.5 rounded-lg border border-slate-800">
              <div className="text-[11px] text-slate-400 uppercase font-semibold">Average ROI</div>
              <div className="text-2xl font-bold text-slate-400 font-mono mt-1">
                {baseTime > 0 ? (baseRisk / baseTime).toFixed(2) : '0.00'}
              </div>
              <div className="text-[10px] text-slate-500 mt-1 font-mono">risk pts / hour</div>
            </div>
          </div>
        </div>
      </div>

      {/* Visual Chart Section */}
      <div className="glass-panel rounded-xl p-6 border border-slate-800">
        <div className="flex items-center gap-2 mb-6">
          <BarChart2 className="w-5 h-5 text-cyan-400" />
          <h3 className="text-base font-bold text-white">Visual Risk Reduction Comparison</h3>
        </div>

        <div className="h-72 w-full">
          <ResponsiveContainer width="100%" height="100%">
            <BarChart
              data={riskChartData}
              layout="vertical"
              margin={{ top: 20, right: 30, left: 40, bottom: 20 }}
            >
              <CartesianGrid strokeDasharray="3 3" stroke="#1E293B" />
              <XAxis type="number" stroke="#94A3B8" />
              <YAxis dataKey="category" type="category" stroke="#94A3B8" hide />
              <Tooltip 
                contentStyle={{ 
                  backgroundColor: '#0F172A', 
                  borderColor: '#334155',
                  borderRadius: '0.5rem',
                  fontSize: '12px'
                }} 
              />
              <Legend wrapperStyle={{ fontSize: '12px', paddingTop: '10px' }} />
              <Bar dataKey="Cyber-ROI Optimizer (Knapsack)" fill="#06B6D4" radius={[0, 6, 6, 0]} />
              <Bar dataKey="CVSS Severity-First (Baseline)" fill="#64748B" radius={[0, 6, 6, 0]} />
            </BarChart>
          </ResponsiveContainer>
        </div>
      </div>
    </div>
  );
}
