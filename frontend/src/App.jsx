import React, { useState } from 'react';
import Navbar from './components/Navbar';
import Dashboard from './pages/Dashboard';
import MITRECoverage from './pages/MITRECoverage';
import SystemStatus from './pages/SystemStatus';
import AlertDetail from './pages/AlertDetail';

function App() {
  const [activeTab, setActiveTab] = useState('dashboard');
  const [selectedAlertId, setSelectedAlertId] = useState(null);

  const renderContent = () => {
    switch (activeTab) {
      case 'dashboard':
        return <Dashboard onSelectAlert={(id) => setSelectedAlertId(id)} />;
      case 'mitre':
        return <MITRECoverage />;
      case 'status':
        return <SystemStatus />;
      default:
        return <Dashboard onSelectAlert={(id) => setSelectedAlertId(id)} />;
    }
  };

  return (
    <div className="flex bg-slate-950 text-slate-100 min-h-screen font-sans">
      {/* Sidebar Navigation */}
      <Navbar activeTab={activeTab} setActiveTab={setActiveTab} />

      {/* Main Panel Content */}
      <main className="flex-1 flex flex-col min-h-screen overflow-hidden">
        {renderContent()}
      </main>

      {/* Alert Detail Modal */}
      {selectedAlertId && (
        <AlertDetail
          alertId={selectedAlertId}
          onClose={() => setSelectedAlertId(null)}
        />
      )}
    </div>
  );
}

export default App;
