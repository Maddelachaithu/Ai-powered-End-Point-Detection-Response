import React, { useState, useEffect } from 'react';
import { Grid, EyeOff, ShieldCheck, Flame, Info } from 'lucide-react';

const API_BASE = "http://127.0.0.1:5000/api";

export default function MITRECoverage() {
  const [alerts, setAlerts] = useState([]);
  const [techStats, setTechStats] = useState({
    "T1059": { count: 0, name: "Command and Scripting Interpreter", tactic: "Execution", desc: "Office app spawning shell or obfuscated PowerShell usage." },
    "T1547.001": { count: 0, name: "Boot or Logon Autostart: Registry Run Keys", tactic: "Persistence", desc: "Adding programs to startup registry keys (HKCU/HKLM Run keys)." },
    "T1486": { count: 0, name: "Data Encrypted for Impact", tactic: "Impact", desc: "Mass file rename or modification activity (ransomware patterns)." },
    "T1204": { count: 0, name: "User Execution", tactic: "Execution", desc: "Execution of malicious binary (hash match or running from Temp/Downloads)." }
  });

  const fetchAlerts = async () => {
    try {
      const res = await fetch(`${API_BASE}/alerts`);
      if (res.ok) {
        const data = await res.json();
        setAlerts(data);

        // Compute counts
        const counts = { "T1059": 0, "T1547.001": 0, "T1486": 0, "T1204": 0 };
        data.forEach(alert => {
          const tech = alert.mitre_technique;
          if (tech) {
            // Check for contains because threat chain technique could be comma-separated list like "T1059, T1486"
            Object.keys(counts).forEach(key => {
              if (tech.includes(key)) {
                counts[key]++;
              }
            });
          }
        });

        setTechStats(prev => {
          const updated = { ...prev };
          Object.keys(counts).forEach(key => {
            updated[key].count = counts[key];
          });
          return updated;
        });
      }
    } catch (err) {
      console.error(err);
    }
  };

  useEffect(() => {
    fetchAlerts();
    const interval = setInterval(fetchAlerts, 5000);
    return () => clearInterval(interval);
  }, []);

  const tactics = ["Execution", "Persistence", "Impact"];

  return (
    <div className="flex-1 p-8 overflow-y-auto bg-slate-950 text-slate-100 min-h-screen">
      {/* Header */}
      <div className="mb-8">
        <h2 className="text-2xl font-bold tracking-tight text-slate-100 font-sans m-0 flex items-center space-x-2">
          <Grid className="w-6 h-6 text-indigo-400" />
          <span>MITRE ATT&CK® Tactic Coverage Heatmap</span>
        </h2>
        <p className="text-slate-400 text-sm mt-1">
          Visual mapping of detected endpoint events to the MITRE ATT&CK framework tactics and techniques.
        </p>
      </div>

      {/* Heatmap Grid */}
      <div className="grid grid-cols-1 md:grid-cols-3 gap-6 mb-8">
        {tactics.map((tactic) => {
          // Filter techniques matching this tactic
          const techniques = Object.entries(techStats).filter(([_, info]) => info.tactic === tactic);

          return (
            <div key={tactic} className="bg-slate-900 border border-slate-800 rounded-xl p-5 flex flex-col h-full shadow-2xl">
              {/* Tactic Column Header */}
              <div className="pb-3 border-b border-slate-800 mb-4 flex items-center justify-between">
                <span className="text-sm font-bold uppercase tracking-wider text-slate-400 font-mono">
                  {tactic}
                </span>
                <span className="text-[10px] font-mono bg-slate-950 border border-slate-850 px-2 py-0.5 rounded text-indigo-400">
                  {techniques.length} Techniques
                </span>
              </div>

              {/* Techniques Lists */}
              <div className="space-y-4 flex-1">
                {techniques.map(([techId, info]) => {
                  const hasDetections = info.count > 0;
                  return (
                    <div 
                      key={techId}
                      className={`p-4 rounded-lg border transition-all duration-300 relative overflow-hidden group ${
                        hasDetections 
                          ? 'bg-red-950/20 border-red-500/30 hover:border-red-500/60 shadow-[0_0_15px_rgba(239,68,68,0.05)]'
                          : 'bg-slate-950/40 border-slate-800 hover:border-slate-750'
                      }`}
                    >
                      {/* Detection indicator glow */}
                      {hasDetections && (
                        <div className="absolute top-0 right-0 w-24 h-24 bg-red-500/10 rounded-full blur-xl -mr-6 -mt-6 pointer-events-none group-hover:bg-red-500/20 transition duration-300" />
                      )}

                      <div className="flex justify-between items-start">
                        <div>
                          <a 
                            href={
                              techId.includes('.') 
                                ? `https://attack.mitre.org/techniques/${techId.split('.')[0]}/${techId.split('.')[1]}/` 
                                : `https://attack.mitre.org/techniques/${techId}/`
                            }
                            target="_blank"
                            rel="noopener noreferrer"
                            className="text-xs font-mono text-indigo-400 hover:text-indigo-300 hover:underline inline-flex items-center space-x-1"
                          >
                            <span>{techId}</span>
                            <span className="text-[8px] text-slate-500 font-normal">&#x2197;</span>
                          </a>
                          <h4 className="text-sm font-bold text-slate-200 mt-1 m-0 group-hover:text-slate-100 transition">
                            {info.name}
                          </h4>
                        </div>
                        {hasDetections ? (
                          <span className="flex items-center space-x-1 font-mono text-xs text-red-400 bg-red-500/10 px-2 py-0.5 rounded border border-red-500/20 animate-pulse">
                            <Flame className="w-3.5 h-3.5 text-red-500" />
                            <span>{info.count}x</span>
                          </span>
                        ) : (
                          <span className="flex items-center space-x-1 font-mono text-[10px] text-slate-500 bg-slate-900 px-2 py-0.5 rounded border border-slate-800">
                            <ShieldCheck className="w-3.5 h-3.5 text-emerald-500" />
                            <span>0 Detections</span>
                          </span>
                        )}
                      </div>

                      <p className="text-xs text-slate-400 mt-3 leading-relaxed">
                        {info.desc}
                      </p>

                      <div className="mt-4 pt-3 border-t border-slate-900 flex items-center space-x-1.5 text-[10px] text-slate-500">
                        <Info className="w-3.5 h-3.5 text-slate-500" />
                        <span>Mapped in EDR Rules</span>
                      </div>
                    </div>
                  );
                })}
              </div>
            </div>
          );
        })}
      </div>

      {/* Summary stats & Legend */}
      <div className="bg-slate-900 border border-slate-800 rounded-xl p-6 shadow-xl">
        <h3 className="text-md font-bold font-sans mb-3 m-0 text-slate-200">Framework Mapping Details</h3>
        <p className="text-slate-400 text-xs leading-relaxed max-w-4xl">
          EndpointSentinel leverages behavior-based threat detection rules matching specific MITRE ATT&CK patterns. The heatmap above illuminates which attack phases (Tactics) and specific exploits (Techniques) have targeted endpoint agents. Active protection engines scan registry writes, parent-child processes, execution directories, and file alteration frequency.
        </p>
      </div>
    </div>
  );
}
