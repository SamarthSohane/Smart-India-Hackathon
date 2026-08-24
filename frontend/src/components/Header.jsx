// frontend/src/components/Header.jsx
import React from 'react';
import { 
  ShieldCheck, 
  Activity, 
  BarChart2, 
  Cpu, 
  Database, 
  CheckCircle, 
  AlertCircle,
  ExternalLink
} from 'lucide-react';

export default function Header({ 
  activeNav, 
  setActiveNav, 
  apiHealthy, 
  totalCount = 50 
}) {
  const navItems = [
    { id: 'plan', label: 'Remediation Plan', icon: ShieldCheck },
    { id: 'benchmark', label: 'Baseline Comparison', icon: BarChart2 },
    { id: 'explainability', label: 'Decision Reasoning', icon: Cpu },
    { id: 'catalog', label: `Vulnerability Catalog (${totalCount})`, icon: Database },
  ];

  return (
    <header className="border-b border-slate-800 bg-slate-950/80 backdrop-blur-md sticky top-0 z-50">
      <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8">
        <div className="flex items-center justify-between h-16">
          {/* Logo & Platform Name */}
          <div className="flex items-center gap-3">
            <div className="h-10 w-10 rounded-xl bg-gradient-to-tr from-cyan-500 to-blue-600 flex items-center justify-center shadow-lg shadow-cyan-500/20">
              <ShieldCheck className="w-6 h-6 text-white" />
            </div>
            <div>
              <div className="flex items-center gap-2">
                <span className="font-extrabold text-white text-lg tracking-tight">
                  Cyber-ROI <span className="text-cyan-400">Optimizer</span>
                </span>
                <span className="text-[10px] uppercase font-mono px-1.5 py-0.5 rounded bg-cyan-950 text-cyan-400 border border-cyan-800">
                  v1.0
                </span>
              </div>
              <p className="text-[11px] text-slate-400 hidden sm:block">
                0/1 Knapsack Cybersecurity Risk-Remediation Platform
              </p>
            </div>
          </div>

          {/* Backend Status Indicator */}
          <div className="flex items-center gap-4">
            <div className="flex items-center gap-2 px-3 py-1 rounded-full bg-slate-900 border border-slate-800 text-xs">
              <span className={`w-2 h-2 rounded-full animate-pulse ${apiHealthy ? 'bg-emerald-400' : 'bg-rose-500'}`} />
              <span className="text-slate-400 font-mono text-[11px]">
                API: <strong className={apiHealthy ? 'text-emerald-400' : 'text-rose-400'}>{apiHealthy ? 'Online' : 'Offline'}</strong>
              </span>
            </div>

            <a
              href="http://localhost:8000/docs"
              target="_blank"
              rel="noreferrer"
              className="text-xs text-slate-400 hover:text-cyan-400 flex items-center gap-1 font-mono transition-colors hidden md:flex"
            >
              <span>Swagger API</span>
              <ExternalLink className="w-3 h-3" />
            </a>
          </div>
        </div>

        {/* Navigation Tabs */}
        <div className="flex space-x-1 sm:space-x-4 border-t border-slate-800/80 overflow-x-auto py-2">
          {navItems.map((item) => {
            const Icon = item.icon;
            const isActive = activeNav === item.id;
            return (
              <button
                key={item.id}
                onClick={() => setActiveNav(item.id)}
                className={`flex items-center gap-2 px-3.5 py-2 rounded-lg text-xs font-semibold whitespace-nowrap transition-all ${
                  isActive
                    ? 'bg-cyan-500/10 text-cyan-400 border border-cyan-500/40 shadow-sm shadow-cyan-500/10'
                    : 'text-slate-400 hover:text-slate-200 hover:bg-slate-900/50'
                }`}
              >
                <Icon className="w-4 h-4" />
                <span>{item.label}</span>
              </button>
            );
          })}
        </div>
      </div>
    </header>
  );
}
