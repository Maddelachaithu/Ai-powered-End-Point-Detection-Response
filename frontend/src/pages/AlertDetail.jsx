import React, { useState, useEffect } from 'react';
import { X, ShieldAlert, Cpu, Terminal, FileCode, CheckCircle, Shield } from 'lucide-react';

const API_BASE = "http://127.0.0.1:5000/api";

export default function AlertDetail({ alertId, onClose }) {
  const [alert, setAlert] = useState(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    const fetchDetail = async () => {
      try {
        const res = await fetch(`${API_BASE}/alerts/${alertId}`);
        if (res.ok) {
          const data = await res.json();
          setAlert(data);
        }
      } catch (err) {
        console.error(err);
      } finally {
        setLoading(false);
      }
    };
    if (alertId) {
      fetchDetail();
    }
  }, [alertId]);

  if (!alertId) return null;

  const getSeverityColor = (sev) => {
    switch (sev) {
      case 'CRITICAL': return 'text-red-500 bg-red-500/10 border-red-500/20';
      case 'HIGH': return 'text-orange-500 bg-orange-500/10 border-orange-500/20';
      case 'MEDIUM': return 'text-yellow-500 bg-yellow-500/10 border-yellow-500/20';
      case 'LOW': return 'text-slate-400 bg-slate-500/10 border-slate-500/20';
      default: return 'text-slate-400 bg-slate-500/10 border-slate-500/20';
    }
  };

  return (
    <div className="fixed inset-0 bg-slate-950/80 backdrop-blur-sm flex justify-center items-center z-50 p-4">
      {/* Modal Card */}
      <div 
        className="bg-slate-900 border border-slate-800 rounded-xl shadow-2xl w-full max-w-3xl overflow-hidden animate-in fade-in zoom-in duration-200"
        onClick={(e) => e.stopPropagation()}
      >
        {/* Header */}
        <div className="p-6 border-b border-slate-800 flex justify-between items-center bg-slate-900/50">
          <div className="flex items-center space-x-3">
            <ShieldAlert className="w-6 h-6 text-indigo-400" />
            <div>
              <h3 className="text-base font-bold text-slate-100 m-0">Alert Analysis Report</h3>
              <p className="text-slate-400 text-xs mt-0.5 font-mono">INCIDENT ID: #{alertId}</p>
            </div>
          </div>
          <button 
            onClick={onClose}
            className="p-1.5 hover:bg-slate-800 rounded text-slate-400 hover:text-slate-200 transition border border-transparent hover:border-slate-700"
          >
            <X className="w-5 h-5" />
          </button>
        </div>

        {loading ? (
          <div className="p-12 text-center text-slate-500 font-mono text-sm">
            Retrieving raw telemetry payload...
          </div>
        ) : !alert ? (
          <div className="p-12 text-center text-slate-400 font-mono text-sm">
            Alert details could not be found.
          </div>
        ) : (
          <div className="p-6 space-y-6 max-h-[70vh] overflow-y-auto">
            
            {/* Top row: Summary boxes */}
            <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
              <div className="bg-slate-950 p-4 rounded-lg border border-slate-850">
                <span className="text-[10px] font-mono text-slate-500 uppercase tracking-wider block">Severity</span>
                <span className={`inline-flex items-center px-2 py-0.5 rounded text-xs font-mono font-bold border mt-1.5 ${getSeverityColor(alert.severity)}`}>
                  {alert.severity}
                </span>
              </div>
              <div className="bg-slate-950 p-4 rounded-lg border border-slate-850">
                <span className="text-[10px] font-mono text-slate-500 uppercase tracking-wider block">Target Host</span>
                <span className="text-sm font-semibold text-slate-200 block font-mono mt-1">{alert.host}</span>
              </div>
              <div className="bg-slate-950 p-4 rounded-lg border border-slate-850">
                <span className="text-[10px] font-mono text-slate-500 uppercase tracking-wider block">Trigger Time</span>
                <span className="text-xs text-slate-300 block font-mono mt-1.5">{alert.timestamp}</span>
              </div>
            </div>

            {/* MITRE ATT&CK Mapping */}
            {alert.mitre_technique && (
              <div className="bg-indigo-950/20 border border-indigo-900/30 p-5 rounded-lg">
                <div className="flex items-center space-x-2 text-indigo-400 mb-2">
                  <Shield className="w-4 h-4 text-indigo-400" />
                  <span className="text-xs font-bold uppercase tracking-wider font-mono">MITRE ATT&CK® Mapping</span>
                </div>
                <h4 className="text-sm font-bold text-slate-200 m-0">
                  {alert.mitre_info?.name || "Technique " + alert.mitre_technique} 
                  <span className="text-indigo-400 ml-1.5 font-mono text-xs font-medium">({alert.mitre_technique})</span>
                </h4>
                <p className="text-xs text-slate-400 mt-2.5 leading-relaxed">
                  {alert.mitre_info?.description || "No description loaded for this technique."}
                </p>
              </div>
            )}

            {/* Process Details */}
            {alert.process_name && (
              <div className="bg-slate-950 p-5 rounded-lg border border-slate-850 space-y-3">
                <div className="flex items-center space-x-2 text-slate-400 pb-2 border-b border-slate-900">
                  <Cpu className="w-4 h-4 text-slate-500" />
                  <span className="text-xs font-bold uppercase tracking-wider font-mono">Process Execution Details</span>
                </div>
                <div className="grid grid-cols-2 gap-4 text-xs font-mono">
                  <div>
                    <span className="text-slate-500 block">Process Name:</span>
                    <span className="text-slate-300 block mt-1">{alert.process_name}</span>
                  </div>
                  <div>
                    <span className="text-slate-500 block">Process ID (PID):</span>
                    <span className="text-slate-300 block mt-1">{alert.pid}</span>
                  </div>
                </div>
              </div>
            )}

            {/* Alert Description */}
            <div className="bg-slate-950 p-5 rounded-lg border border-slate-850 space-y-3">
              <div className="flex items-center space-x-2 text-slate-400 pb-2 border-b border-slate-900">
                <Terminal className="w-4 h-4 text-slate-500" />
                <span className="text-xs font-bold uppercase tracking-wider font-mono">Detection Description</span>
              </div>
              <p className="text-xs text-slate-300 leading-relaxed">
                {alert.description}
              </p>
            </div>

            {/* Raw JSON Event data */}
            <div className="bg-slate-950 p-5 rounded-lg border border-slate-850 space-y-3">
              <div className="flex items-center space-x-2 text-slate-400 pb-2 border-b border-slate-900 justify-between">
                <div className="flex items-center space-x-2">
                  <FileCode className="w-4 h-4 text-slate-500" />
                  <span className="text-xs font-bold uppercase tracking-wider font-mono">Raw Event Telemetry</span>
                </div>
                <span className="text-[10px] text-slate-500 font-mono">JSON PAYLOAD</span>
              </div>
              
              <div className="overflow-x-auto bg-slate-900/50 p-4 rounded border border-slate-900 max-h-48 overflow-y-auto">
                <pre className="text-[11px] font-mono text-emerald-400 leading-normal m-0 whitespace-pre-wrap">
                  {JSON.stringify(alert.raw_data, null, 2)}
                </pre>
              </div>
            </div>

          </div>
        )}

        {/* Footer actions */}
        <div className="p-4 bg-slate-950 border-t border-slate-850/80 flex justify-end space-x-3">
          <button 
            onClick={onClose}
            className="px-4 py-2 bg-indigo-600 hover:bg-indigo-500 text-slate-100 text-xs font-semibold rounded-lg transition"
          >
            Acknowledge Alert
          </button>
        </div>

      </div>
    </div>
  );
}
