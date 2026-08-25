// frontend/src/components/TimeBudgetSlider.jsx
import React from 'react';
import { Clock, Zap, Sparkles, RefreshCw } from 'lucide-react';

export default function TimeBudgetSlider({
  timeBudget,
  setTimeBudget,
  onOptimize,
  isLoading,
  timeConsumed = 0,
  timeRemaining = 0,
  totalAvailableMax = 120,
}) {
  const presets = [
    { label: '4h (Sprint)', value: 4 },
    { label: '8h (1 Day)', value: 8 },
    { label: '16h (2 Days)', value: 16 },
    { label: '24h (3 Days)', value: 24 },
    { label: '40h (1 Week)', value: 40 },
    { label: '80h (2 Weeks)', value: 80 },
    { label: 'Max (115h)', value: 115 },
  ];

  const handleSliderChange = (e) => {
    const val = parseFloat(e.target.value);
    setTimeBudget(val);
  };

  const handleInputChange = (e) => {
    const val = e.target.value === '' ? 0 : parseFloat(e.target.value);
    if (!isNaN(val) && val >= 0) {
      setTimeBudget(val);
    }
  };

  const consumedPct = timeBudget > 0 ? Math.min(100, (timeConsumed / timeBudget) * 100) : 0;
  const remainingPct = 100 - consumedPct;

  return (
    <div className="glass-panel rounded-xl p-6 glow-cyan transition-all border border-slate-800">
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 mb-4">
        <div className="flex items-center gap-3">
          <div className="p-2.5 rounded-lg bg-cyan-500/10 border border-cyan-500/30 text-cyan-400">
            <Clock className="w-6 h-6" />
          </div>
          <div>
            <h2 className="text-lg font-bold text-white flex items-center gap-2">
              Remediation Time Budget
              <span className="text-xs px-2 py-0.5 rounded-full bg-cyan-950 text-cyan-400 border border-cyan-800 font-mono">
                Dynamic Parameter
              </span>
            </h2>
            <p className="text-xs text-slate-400">
              Adjust engineering hours to compute the mathematically optimal risk-reduction plan
            </p>
          </div>
        </div>

        {/* Action Button */}
        <button
          onClick={onOptimize}
          disabled={isLoading}
          className="flex items-center justify-center gap-2 px-5 py-2.5 rounded-lg bg-gradient-to-r from-cyan-500 to-blue-600 hover:from-cyan-400 hover:to-blue-500 text-white font-semibold shadow-lg shadow-cyan-500/20 transition-all disabled:opacity-50 disabled:cursor-not-allowed text-sm active:scale-95"
        >
          {isLoading ? (
            <>
              <RefreshCw className="w-4 h-4 animate-spin" />
              <span>Optimizing...</span>
            </>
          ) : (
            <>
              <Zap className="w-4 h-4 fill-current" />
              <span>Solve 0/1 Knapsack</span>
            </>
          )}
        </button>
      </div>

      {/* Main Slider & Direct Numeric Input */}
      <div className="space-y-4 pt-2">
        <div className="flex items-center gap-4">
          <div className="flex-1 relative">
            <input
              type="range"
              min="0"
              max={totalAvailableMax}
              step="0.5"
              value={timeBudget}
              onChange={handleSliderChange}
              className="w-full h-2.5 bg-slate-800 rounded-lg appearance-none cursor-pointer accent-cyan-400 focus:outline-none focus:ring-2 focus:ring-cyan-500/40"
            />
            <div className="flex justify-between text-[11px] font-mono text-slate-400 mt-1">
              <span>0.0h</span>
              <span>30.0h</span>
              <span>60.0h</span>
              <span>90.0h</span>
              <span>{totalAvailableMax}.0h</span>
            </div>
          </div>

          <div className="flex items-center gap-2 bg-slate-900/90 border border-cyan-500/40 rounded-lg px-3 py-1.5 min-w-[130px] justify-between">
            <input
              type="number"
              min="0"
              max={totalAvailableMax * 2}
              step="0.5"
              value={timeBudget}
              onChange={handleInputChange}
              className="w-16 bg-transparent font-mono text-lg font-bold text-cyan-300 focus:outline-none text-right"
            />
            <span className="text-xs font-semibold text-slate-400">hours</span>
          </div>
        </div>

        {/* Quick Presets */}
        <div className="flex flex-wrap items-center gap-2 pt-1">
          <span className="text-xs text-slate-400 font-medium flex items-center gap-1 mr-1">
            <Sparkles className="w-3.5 h-3.5 text-cyan-400" /> Presets:
          </span>
          {presets.map((preset) => (
            <button
              key={preset.value}
              onClick={() => setTimeBudget(preset.value)}
              className={`text-xs px-3 py-1 rounded-md font-mono transition-all ${
                timeBudget === preset.value
                  ? 'bg-cyan-500 text-black font-bold shadow-md shadow-cyan-500/30'
                  : 'bg-slate-850 hover:bg-slate-800 text-slate-300 border border-slate-700/60'
              }`}
            >
              {preset.label}
            </button>
          ))}
        </div>

        {/* Visual Budget Utilization Bar */}
        {timeBudget > 0 && (
          <div className="pt-2 border-t border-slate-800/80">
            <div className="flex justify-between text-xs text-slate-400 mb-1.5 font-mono">
              <span className="flex items-center gap-1.5">
                <span className="w-2.5 h-2.5 rounded-sm bg-cyan-400 inline-block" />
                Allocated: <strong className="text-slate-200">{timeConsumed.toFixed(1)}h</strong> ({consumedPct.toFixed(0)}%)
              </span>
              <span className="flex items-center gap-1.5">
                <span className="w-2.5 h-2.5 rounded-sm bg-slate-700 inline-block" />
                Remaining Buffer: <strong className="text-slate-200">{timeRemaining.toFixed(1)}h</strong> ({remainingPct.toFixed(0)}%)
              </span>
            </div>
            <div className="w-full h-2 bg-slate-900 rounded-full overflow-hidden flex border border-slate-800">
              <div
                style={{ width: `${consumedPct}%` }}
                className="h-full bg-gradient-to-r from-cyan-500 to-blue-500 transition-all duration-300"
              />
              <div
                style={{ width: `${remainingPct}%` }}
                className="h-full bg-slate-800 transition-all duration-300"
              />
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
