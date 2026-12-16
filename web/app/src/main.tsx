import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { BrowserRouter, Route, Routes } from "react-router-dom";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { AuthGate } from "./auth";
import { Shell } from "./shell";
import { Dashboard } from "./pages/Dashboard";
import { NotFound } from "./pages/NotFound";
import { Devices } from "./pages/Devices";
import { DeviceDetail } from "./pages/DeviceDetail";
import { Tasks } from "./pages/Tasks";
import { TaskEditor } from "./pages/TaskEditor";
import { BundleEditor, Bundles } from "./pages/Bundles";
import { Repository } from "./pages/Repository";
import { JobDetail, Jobs } from "./pages/Jobs";
import { ExecutionLog } from "./pages/ExecutionLog";
import { Enrollment } from "./pages/Enrollment";
import { AgentUpdates } from "./pages/AgentUpdates";
import { Admins } from "./pages/Admins";
import { Audit } from "./pages/Audit";
import { Kiosk } from "./pages/Kiosk";
import { Updates } from "./pages/Updates";
import { VulnDetailPage, Vulns } from "./pages/Vulns";
import { Security } from "./pages/Security";
import { Deployment } from "./pages/Deployment";
import { Agentless } from "./pages/Agentless";
import "./styles.css";

// Daten lädt TanStack Query; der Router ist bewusst der einfache
// BrowserRouter (direkte Navigation, keine Lade-Funktionen nötig).
const queryClient = new QueryClient({
  defaultOptions: { queries: { staleTime: 10_000, retry: (n, e) => n < 2 && !(e as { status?: number }).status } },
});

function App() {
  return (
    <Routes>
      <Route element={<Shell />}>
        <Route index element={<Dashboard />} />
        <Route path="geraete" element={<Devices />} />
        <Route path="geraete/:id" element={<DeviceDetail />} />
        <Route path="agentlos" element={<Agentless />} />
        <Route path="aufgaben" element={<Tasks />} />
        <Route path="aufgaben/:id" element={<TaskEditor />} />
        <Route path="pakete" element={<Bundles />} />
        <Route path="pakete/:id" element={<BundleEditor />} />
        <Route path="auftraege" element={<Jobs />} />
        <Route path="auftraege/:id" element={<JobDetail />} />
        <Route path="ausfuehrungen/:id" element={<ExecutionLog />} />
        <Route path="repository" element={<Repository />} />
        <Route path="kiosk" element={<Kiosk />} />
        <Route path="updates" element={<Updates />} />
        <Route path="schwachstellen" element={<Vulns />} />
        <Route path="schwachstellen/:id" element={<VulnDetailPage />} />
        <Route path="sicherheit" element={<Security />} />
        <Route path="os-deployment" element={<Deployment />} />
        <Route path="registrierung" element={<Enrollment />} />
        <Route path="agent-updates" element={<AgentUpdates />} />
        <Route path="administratoren" element={<Admins />} />
        <Route path="audit" element={<Audit />} />
        <Route path="*" element={<NotFound />} />
      </Route>
    </Routes>
  );
}

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <QueryClientProvider client={queryClient}>
      <BrowserRouter>
        <AuthGate>
          <App />
        </AuthGate>
      </BrowserRouter>
    </QueryClientProvider>
  </StrictMode>,
);
