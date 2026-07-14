import React, { useState, useEffect } from 'react';
import { Activity, Shield, CheckCircle, AlertTriangle, Monitor, Clock } from 'lucide-react';

const API_BASE = "http://127.0.0.1:5000/api";

export default function SystemStatus() {
  const [agents, setAgents] = useState([]);
  const [loading, setLoading] = useState(true);

  const fetchStatus = async () => {
    try {
      const res = await fetch(`${API_BASE}/system-status`);
      if (res.ok) {
        const data = await res.json();
        setAgents(data);
      }
    } catch (err) {
      console.error(err);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchStatus();
    const interval = setInterval(fetchStatus, 4000);
    return () => clearInterval(interval);
  }, []);

  return (
    <div className="flex-1 p-8 overflow-y-auto bg-slate-950 text-slate-100 min-h-screen">
      {/* Header */}
      <div className="mb-8">
        <h2 className="text-2xl font-bold tracking-tight text-slate-100 font-sans m-0 flex items-center space-x-2">
          <Activity className="w-6 h-6 text-emerald-400" />
          <span>Endpoint Sentinel Agents Status</span>
        </h2>
        <p className="text-slate-400 text-sm mt-1">
          Monitor active processes monitoring agents installed across your server infrastructure.
        </p>
      </div>

      {/* Agents Table List */}
      <div className="bg-slate-900 border border-slate-800 rounded-xl shadow-2xl overflow-hidden mb-8">
        <div className="p-6 border-b border-slate-800 flex items-center justify-between">
          <h3 className="text-md font-bold font-sans text-slate-200 m-0">
            Registered Host Endpoints
          </h3>
          <span className="text-xs font-mono bg-slate-950 px-2.5 py-1 rounded text-slate-400 border border-slate-850">
            Active: {agents.filter(a => a.status === 'online').length} / {agents.length}
          </span>
        </div>

        {loading ? (
          <div className="text-center py-12 text-slate-500 font-mono text-sm">
            Loading agent status details...
          </div>
        ) : agents.length === 0 ? (
          <div className="text-center py-16 text-slate-500 font-mono text-sm border-t border-slate-800">
            <Monitor className="w-12 h-12 text-slate-700 mx-auto mb-4" />
            <p className="font-semibold text-slate-400">No agents registered.</p>
            <p className="text-xs text-slate-500 max-w-sm mx-auto mt-2">
              Start the Python agent script on an endpoint host (`python agent/agent.py`) to connect it to this console.
            </p>
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-sm">
              <thead>
                <tr className="bg-slate-950 border-b border-slate-800 text-slate-400 font-mono uppercase text-xs">
                  <th className="py-4 px-6">Endpoint Host</th>
                  <th className="py-4 px-6">System Agent Type</th>
                  <th className="py-4 px-6">Last Active Communication</th>
                  <th className="py-4 px-6">Connection Status</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/60 bg-slate-900/40">
                {agents.map((agent) => {
                  const isOnline = agent.status === 'online';
                  return (
                    <tr key={agent.host} className="hover:bg-slate-800/30 transition-colors">
                      {/* Host Name */}
                      <td className="py-4 px-6 font-semibold text-slate-200 flex items-center space-x-2.5">
                        <Monitor className="w-4 h-4 text-slate-400" />
                        <span>{agent.host}</span>
                      </td>

                      {/* Agent Type */}
                      <td className="py-4 px-6 text-slate-400 font-mono text-xs">
                        Python-EDR-Agent (v1.0)
                      </td>

                      {/* Last Seen */}
                      <td className="py-4 px-6 text-slate-300 font-mono text-xs">
                        <div className="flex items-center space-x-1.5">
                          <Clock className="w-3.5 h-3.5 text-slate-500" />
                          <span>{agent.last_seen}</span>
                        </div>
                      </td>

                      {/* Connection Status */}
                      <td className="py-4 px-6">
                        {isOnline ? (
                          <span className="inline-flex items-center space-x-1.5 text-xs text-emerald-400 bg-emerald-500/10 px-2.5 py-1 rounded-full border border-emerald-500/20 font-medium">
                            <CheckCircle className="w-3.5 h-3.5 text-emerald-400" />
                            <span>ONLINE</span>
                          </span>
                        ) : (
                          <span className="inline-flex items-center space-x-1.5 text-xs text-slate-500 bg-slate-950 px-2.5 py-1 rounded-full border border-slate-850 font-medium">
                            <AlertTriangle className="w-3.5 h-3.5 text-slate-500" />
                            <span>OFFLINE</span>
                          </span>
                        )}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* Deployment quick guide */}
      <div className="bg-slate-900 border border-slate-800 rounded-xl p-6 shadow-xl">
        <h3 className="text-md font-bold font-sans mb-3 m-0 text-slate-200">How to deploy new EDR Agents</h3>
        <p className="text-slate-400 text-xs leading-relaxed mb-4 max-w-4xl">
          EndpointSentinel agents are compiled Python binaries/scripts that run in host system spaces. Agents monitor system interrupts, parent-child processes, file hashes, registry run folders, and file system watcher triggers.
        </p>
        
        <div className="bg-slate-950 border border-slate-850 p-4 rounded-lg font-mono text-xs text-indigo-400 max-w-2xl">
          <p className="text-slate-500"># Command to execute locally on any network node:</p>
          <p className="mt-1">python agent/agent.py</p>
        </div>
      </div>
    </div>
  );
}
