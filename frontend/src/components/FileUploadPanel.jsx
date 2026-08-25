// frontend/src/components/FileUploadPanel.jsx
import React, { useState, useRef } from 'react';
import { 
  UploadCloud, 
  FileText, 
  CheckCircle2, 
  AlertCircle, 
  Database, 
  Flame, 
  ShieldCheck, 
  Sparkles, 
  RefreshCw, 
  X,
  FileCode,
  Layers
} from 'lucide-react';

export default function FileUploadPanel({
  onFileUpload,
  activeFile,
  fileStats,
  onResetToDemo,
  isUploading,
  dataSourceMode,
  onSwitchMode
}) {
  const [dragActive, setDragActive] = useState(false);
  const fileInputRef = useRef(null);

  const sampleNessusCsv = `Plugin ID,CVE,CVSS v3.0 Base Score,Risk,Host,Name,Description
156001,CVE-2021-44228,10.0,Critical,192.168.1.100,Apache Log4j RCE (Log4Shell),Remote code execution in Log4j
156002,CVE-2023-4966,9.4,Critical,gw-prod.corp.local,Citrix Bleed Session Hijacking,Information disclosure in NetScaler
156003,CVE-2024-21413,9.8,High,desktop-042.corp.local,Microsoft Outlook MonikerLink RCE,NTLM credential disclosure
156004,CVE-2023-38606,7.8,Medium,ios-fleet-09.corp.local,Apple WebKit State Memory Bug,Kernel memory corruption
156005,CVE-2024-3094,10.0,Critical,linux-bastion.corp.local,XZ Utils liblzma Backdoor,SSH authentication bypass
156006,CVE-2022-42889,9.8,Low,batch-worker-01.corp.local,Apache Commons Text Interpolation,Arbitrary variable interpolation
156007,CVE-2024-21626,8.6,High,k8s-node-worker-03,runc Container Escape,Host file descriptor leakage
156008,CVE-2023-4863,8.8,High,media-server-prod.corp.local,libwebp Heap Buffer Overflow,Lossless WebP heap overflow`;

  const sampleTrivyJson = JSON.stringify({
    SchemaVersion: 2,
    ArtifactName: "payment-gateway:v2.4.1",
    Results: [
      {
        Target: "payment-gateway:v2.4.1 (alpine 3.18.2)",
        Vulnerabilities: [
          { VulnerabilityID: "CVE-2023-34362", Title: "MOVEit Transfer SQL Injection", Severity: "CRITICAL" },
          { VulnerabilityID: "CVE-2023-22515", Title: "Atlassian Confluence Broken Access Control", Severity: "CRITICAL" },
          { VulnerabilityID: "CVE-2023-27997", Title: "Fortinet FortiOS SSL-VPN Heap Buffer Overflow", Severity: "CRITICAL" },
          { VulnerabilityID: "CVE-2024-1709", Title: "ConnectWise ScreenConnect Auth Bypass", Severity: "CRITICAL" },
          { VulnerabilityID: "CVE-2024-27198", Title: "JetBrains TeamCity Auth Bypass", Severity: "CRITICAL" },
          { VulnerabilityID: "CVE-2024-3400", Title: "Palo Alto Networks PAN-OS Command Injection", Severity: "CRITICAL" }
        ]
      }
    ]
  }, null, 2);

  const handleDrag = (e) => {
    e.preventDefault();
    e.stopPropagation();
    if (e.type === "dragenter" || e.type === "dragover") {
      setDragActive(true);
    } else if (e.type === "dragleave") {
      setDragActive(false);
    }
  };

  const handleDrop = (e) => {
    e.preventDefault();
    e.stopPropagation();
    setDragActive(false);
    if (e.dataTransfer.files && e.dataTransfer.files[0]) {
      const file = e.dataTransfer.files[0];
      onFileUpload(file);
    }
  };

  const handleFileChange = (e) => {
    if (e.target.files && e.target.files[0]) {
      const file = e.target.files[0];
      onFileUpload(file);
    }
  };

  const loadSampleFile = (content, filename, type) => {
    const blob = new Blob([content], { type });
    const file = new File([blob], filename, { type });
    onFileUpload(file);
  };

  return (
    <div className="space-y-4">
      {/* Data Source Mode Switcher */}
      <div className="flex items-center justify-between bg-slate-900/90 p-2 rounded-xl border border-slate-800">
        <div className="flex items-center gap-2">
          <button
            onClick={() => onSwitchMode('demo')}
            className={`flex items-center gap-2 px-4 py-2 rounded-lg text-xs font-semibold transition-all ${
              dataSourceMode === 'demo'
                ? 'bg-cyan-500 text-black shadow-md shadow-cyan-500/20 font-bold'
                : 'text-slate-400 hover:text-white hover:bg-slate-800'
            }`}
          >
            <Database className="w-4 h-4" />
            <span>Demo Dataset (50 CVEs)</span>
          </button>

          <button
            onClick={() => onSwitchMode('upload')}
            className={`flex items-center gap-2 px-4 py-2 rounded-lg text-xs font-semibold transition-all ${
              dataSourceMode === 'upload'
                ? 'bg-cyan-500 text-black shadow-md shadow-cyan-500/20 font-bold'
                : 'text-slate-400 hover:text-white hover:bg-slate-800'
            }`}
          >
            <UploadCloud className="w-4 h-4" />
            <span>Upload Scanner Report (CSV / JSON)</span>
          </button>
        </div>

        {dataSourceMode === 'upload' && activeFile && (
          <button
            onClick={onResetToDemo}
            className="flex items-center gap-1.5 px-3 py-1 rounded-md text-[11px] text-slate-400 hover:text-rose-400 hover:bg-rose-500/10 border border-slate-800 transition-colors mr-2"
            title="Revert back to built-in 50-item dataset"
          >
            <X className="w-3.5 h-3.5" />
            <span>Reset to Demo</span>
          </button>
        )}
      </div>

      {/* Upload Zone & Stats when in Upload Mode */}
      {dataSourceMode === 'upload' && (
        <div className="glass-panel rounded-xl p-6 border border-slate-800 transition-all glow-cyan">
          {!activeFile ? (
            <div className="space-y-4">
              {/* Drag & Drop Area */}
              <div
                onDragEnter={handleDrag}
                onDragLeave={handleDrag}
                onDragOver={handleDrag}
                onDrop={handleDrop}
                onClick={() => fileInputRef.current?.click()}
                className={`border-2 border-dashed rounded-xl p-8 text-center cursor-pointer transition-all ${
                  dragActive
                    ? 'border-cyan-400 bg-cyan-950/30'
                    : 'border-slate-700 hover:border-cyan-500/60 bg-slate-900/40 hover:bg-slate-900/80'
                }`}
              >
                <input
                  ref={fileInputRef}
                  type="file"
                  accept=".csv,.json"
                  onChange={handleFileChange}
                  className="hidden"
                />

                <div className="flex flex-col items-center justify-center space-y-2">
                  <div className="p-3 rounded-full bg-cyan-500/10 text-cyan-400 border border-cyan-500/20">
                    <UploadCloud className="w-8 h-8" />
                  </div>
                  <div className="text-sm font-semibold text-white">
                    {isUploading ? (
                      <span className="flex items-center gap-2">
                        <RefreshCw className="w-4 h-4 animate-spin text-cyan-400" />
                        Parsing & Enriching Threat Intelligence (NVD, EPSS, KEV)...
                      </span>
                    ) : (
                      <span>Drop your scanner file here or click to browse</span>
                    )}
                  </div>
                  <p className="text-xs text-slate-400">
                    Supports Nessus CSV, Trivy JSON, Qualys, or generic vulnerability exports (.csv, .json)
                  </p>
                </div>
              </div>

              {/* Sample Scan Fast Loaders */}
              <div className="flex flex-wrap items-center justify-between gap-3 pt-2 text-xs">
                <span className="text-slate-400 flex items-center gap-1 font-mono">
                  <Sparkles className="w-3.5 h-3.5 text-cyan-400" /> Test with sample scans:
                </span>
                <div className="flex items-center gap-2">
                  <button
                    onClick={() => loadSampleFile(sampleNessusCsv, 'sample_nessus.csv', 'text/csv')}
                    disabled={isUploading}
                    className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-750 text-slate-300 hover:text-white border border-slate-700 transition-all active:scale-95 disabled:opacity-50"
                  >
                    <FileText className="w-3.5 h-3.5 text-cyan-400" />
                    <span>Load Nessus CSV</span>
                  </button>
                  <button
                    onClick={() => loadSampleFile(sampleTrivyJson, 'sample_trivy.json', 'application/json')}
                    disabled={isUploading}
                    className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-750 text-slate-300 hover:text-white border border-slate-700 transition-all active:scale-95 disabled:opacity-50"
                  >
                    <FileCode className="w-3.5 h-3.5 text-purple-400" />
                    <span>Load Trivy JSON</span>
                  </button>
                </div>
              </div>
            </div>
          ) : (
            /* Active File & Enrichment Stats Summary */
            <div className="space-y-4">
              <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 pb-3 border-b border-slate-800">
                <div className="flex items-center gap-3">
                  <div className="p-2.5 rounded-lg bg-cyan-500/20 text-cyan-400 border border-cyan-500/40">
                    <FileText className="w-5 h-5" />
                  </div>
                  <div>
                    <div className="flex items-center gap-2">
                      <span className="font-bold text-white text-sm font-mono">{activeFile.name}</span>
                      <span className="px-2 py-0.5 rounded-full bg-emerald-500/20 text-emerald-400 border border-emerald-500/40 text-[10px] font-bold">
                        Enriched & Ready
                      </span>
                    </div>
                    <p className="text-[11px] text-slate-400">
                      Backend intelligence queries completed via NIST NVD, FIRST EPSS, and CISA KEV
                    </p>
                  </div>
                </div>

                <div className="flex items-center gap-2">
                  <button
                    onClick={() => fileInputRef.current?.click()}
                    className="px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-200 text-xs font-semibold border border-slate-700 transition-all"
                  >
                    Upload Different File
                  </button>
                  <input
                    ref={fileInputRef}
                    type="file"
                    accept=".csv,.json"
                    onChange={handleFileChange}
                    className="hidden"
                  />
                </div>
              </div>

              {/* Enrichment Statistics Grid */}
              {fileStats && (
                <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-3">
                  <div className="bg-slate-900/90 p-3 rounded-lg border border-slate-800 text-center">
                    <div className="text-[10px] text-slate-400 uppercase font-semibold">Raw Records</div>
                    <div className="text-lg font-bold text-white font-mono mt-0.5">{fileStats.total_raw_records}</div>
                  </div>

                  <div className="bg-slate-900/90 p-3 rounded-lg border border-slate-800 text-center">
                    <div className="text-[10px] text-slate-400 uppercase font-semibold">CVEs Parsed</div>
                    <div className="text-lg font-bold text-cyan-400 font-mono mt-0.5">{fileStats.cves_extracted}</div>
                  </div>

                  <div className="bg-slate-900/90 p-3 rounded-lg border border-slate-800 text-center">
                    <div className="text-[10px] text-slate-400 uppercase font-semibold">NVD CVSS</div>
                    <div className="text-lg font-bold text-blue-400 font-mono mt-0.5">{fileStats.nvd_enriched_count}</div>
                  </div>

                  <div className="bg-slate-900/90 p-3 rounded-lg border border-slate-800 text-center">
                    <div className="text-[10px] text-slate-400 uppercase font-semibold">FIRST EPSS</div>
                    <div className="text-lg font-bold text-purple-400 font-mono mt-0.5">{fileStats.epss_enriched_count}</div>
                  </div>

                  <div className="bg-slate-900/90 p-3 rounded-lg border border-slate-800 text-center">
                    <div className="text-[10px] text-slate-400 uppercase font-semibold">CISA KEV</div>
                    <div className="text-lg font-bold text-rose-400 font-mono mt-0.5 flex items-center justify-center gap-1">
                      <Flame className="w-3.5 h-3.5" />
                      {fileStats.kev_matches_count}
                    </div>
                  </div>

                  <div className="bg-slate-900/90 p-3 rounded-lg border border-slate-800 text-center">
                    <div className="text-[10px] text-slate-400 uppercase font-semibold">Rule Fallbacks</div>
                    <div className="text-lg font-bold text-amber-400 font-mono mt-0.5">{fileStats.fallback_count}</div>
                  </div>
                </div>
              )}
            </div>
          )}
        </div>
      )}
    </div>
  );
}
