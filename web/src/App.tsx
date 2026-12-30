import { useEffect, useMemo, useState, type ReactNode } from "react";
import { Icon } from "./components/ui";
import { RouterProvider, appRoute, useRouter } from "./router";
import { StoreProvider, useStore } from "./state";
import { ActivityView } from "./views/Activity";
import { ApplicationsView } from "./views/Applications";
import { DeploymentsView } from "./views/Deployments";
import { OnboardingView } from "./views/Onboarding";
import { PlanWorkspace } from "./views/PlanWorkspace";
import { SettingsView } from "./views/Settings";

interface NavItem {
  id: "applications" | "plans" | "activity" | "deployments" | "settings";
  label: string;
  icon: string;
  target: (applicationID: string) => string;
  scoped: boolean;
}

const navigation: NavItem[] = [
  { id: "applications", label: "Applications", icon: "applications", target: () => "/applications", scoped: false },
  { id: "plans", label: "Deception Plans", icon: "plan", target: (id) => `/applications/${encodeURIComponent(id)}/plans`, scoped: true },
  { id: "activity", label: "Security Activity", icon: "activity", target: () => "/activity", scoped: false },
  { id: "deployments", label: "Deployments", icon: "deploy", target: (id) => `/applications/${encodeURIComponent(id)}/deployments`, scoped: true },
  { id: "settings", label: "Settings", icon: "settings", target: (id) => `/applications/${encodeURIComponent(id)}/settings`, scoped: true },
];

function Sidebar({ activeID, setActiveID, open, close }: {
  activeID: string;
  setActiveID: (id: string) => void;
  open: boolean;
  close: () => void;
}) {
  const store = useStore();
  const router = useRouter();
  const route = appRoute(router.pathname);

  const go = (item: NavItem) => {
    const target = item.scoped ? item.target(activeID || store.summaries[0]?.id || "") : item.target("");
    if (item.scoped && !activeID && !store.summaries[0]?.id) return;
    router.navigate(target || "/applications");
    close();
  };

  return (
    <>
      <button className={`sidebar-scrim ${open ? "open" : ""}`} aria-label="Close navigation" onClick={close} />
      <aside className={`sidebar ${open ? "open" : ""}`} aria-label="Primary navigation">
        <a className="brand" href="/applications" onClick={(event) => { event.preventDefault(); router.navigate("/applications"); close(); }}><span className="brand-mark">OD</span><span><strong>OtterlyDeceptive</strong><small>Security console</small></span></a>
        <label className="application-switcher"><span>Application workspace</span><select aria-label="Application workspace" value={activeID} onChange={(event) => { const id = event.target.value; setActiveID(id); if (route.id) router.navigate(id ? `/applications/${encodeURIComponent(id)}/plans` : "/applications"); }}><option value="">Select an application</option>{store.summaries.map((item) => <option key={item.id} value={item.id}>{item.name}</option>)}</select></label>
        <nav>{navigation.map((item) => {
          const active = route.name === item.id || (item.id === "applications" && route.name === "onboarding");
          const disabled = item.scoped && !activeID && store.summaries.length === 0;
          return <button key={item.id} className={active ? "active" : ""} disabled={disabled} onClick={() => go(item)}><Icon name={item.icon} /><span>{item.label}</span>{item.id === "plans" && activeID && store.drafts[`plan:${activeID}`]?.dirty && <i className="dirty-dot" aria-label="Unsaved plan changes" />}</button>;
        })}</nav>
        <div className="sidebar-footer"><span className="local-label">Localhost management plane</span><small>Planning and approval do not deploy a runtime.</small></div>
      </aside>
    </>
  );
}

function Notices() {
  const store = useStore();
  if (store.notices.length === 0) return null;
  return <div className="toast-region" aria-live="polite">{store.notices.map((notice) => <div className={`toast ${notice.tone}`} role="status" key={notice.id}><span>{notice.message}</span><button aria-label="Dismiss notification" onClick={() => store.dismissNotice(notice.id)}>×</button></div>)}</div>;
}

function RoutedView({ activeID: selectedID, setActiveID }: { activeID: string; setActiveID: (id: string) => void }) {
  const router = useRouter();
  const store = useStore();
  const route = appRoute(router.pathname);
  const activeID = route.id || selectedID;

  useEffect(() => {
    if (route.id) { setActiveID(route.id); window.localStorage.setItem("otterly.activeApplication", route.id); }
    else if (!selectedID && store.summaries[0]?.id) setActiveID(store.summaries[0].id);
  }, [route.id, selectedID, setActiveID, store.summaries]);

  let content: ReactNode;
  if (route.name === "applications") content = <ApplicationsView />;
  else if (route.name === "onboarding") content = <OnboardingView />;
  else if (route.name === "activity") content = <ActivityView />;
  else if (!activeID) content = <ApplicationsView />;
  else if (route.name === "plans") content = <PlanWorkspace key={activeID} workspaceId={activeID} />;
  else if (route.name === "deployments") content = <DeploymentsView key={activeID} workspaceId={activeID} />;
  else content = <SettingsView key={activeID} workspaceId={activeID} />;
  return <main className="workspace-content">{content}</main>;
}

function Shell() {
  const store = useStore();
  const [selectedID, setSelectedID] = useState(() => window.localStorage.getItem("otterly.activeApplication") || "");
  const [menuOpen, setMenuOpen] = useState(false);
  const activeID = useMemo(() => store.summaries.some((item) => item.id === selectedID) ? selectedID : store.summaries[0]?.id || selectedID, [selectedID, store.summaries]);
  return (
    <div className="app-frame">
      <Sidebar activeID={activeID} setActiveID={setSelectedID} open={menuOpen} close={() => setMenuOpen(false)} />
      <div className="workspace-shell">
        <header className="mobile-header"><button className="icon-button" aria-label="Open navigation" onClick={() => setMenuOpen(true)}><Icon name="menu" /></button><span><strong>OtterlyDeceptive</strong><small>Security console</small></span></header>
        <RoutedView activeID={activeID} setActiveID={setSelectedID} />
      </div>
      <Notices />
    </div>
  );
}

export default function App() {
  return <RouterProvider><StoreProvider><Shell /></StoreProvider></RouterProvider>;
}
