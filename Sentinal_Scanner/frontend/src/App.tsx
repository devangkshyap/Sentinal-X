import { lazy, Suspense, useEffect, useMemo, useRef, useState, type CSSProperties, type FormEvent, type ReactNode } from "react";
import { Activity, ArrowDown, ArrowUp, BarChart3, Bell, Boxes, Briefcase, Bug, Check, ChevronRight, Clock, Code2, ExternalLink, FileText, Filter, Globe, LayoutDashboard, Lightbulb, ListFilter, Monitor, MoreHorizontal, Package, Plus, Radar, RefreshCw, Route as RouteIcon, Scan, Search, Server, Settings, Shield, Sparkles, Terminal, TriangleAlert, Wrench, type LucideIcon } from "lucide-react";
import { Link, useLocation, useNavigate, useRoutes } from "react-router-dom";
import { api, clearApiReadCache, connectProgress, fieldText, findingEvidence, findingId, findingName, findingOwasp, findingParameter, findingUrl, mergeScanEvents, peekApiReadCache, scanProgressPhase, type AIAnalysis, type AIReportAnswer, type AttackPath, type AttackSurfaceNode, type AttackSurfaceSnapshot, type ComplianceAffectedFinding, type ComplianceControl, type ComplianceFramework, type ComplianceReport, type DashboardSummary, type FindingRecord, type NucleiRunResult, type RiskAssessment, type ScanDetail, type ScanDiffReport, type ScanOverview, type ScanProgressEvent, type ScanStatus, type ThreatMapData, type URLTelemetry, type WorkflowDefinition, type WorkflowHistoryItem, type WorkflowProgress, type WorkflowStep } from "./api";
import { appRoutes, pageForLocation, pathForPage, type AppPageName } from "./routes";
import { DEFAULT_WORKFLOW_NAME, DEFAULT_WORKFLOW_STEP_NAME, getWorkflowRequiredFieldError, normalizeWorkflowRequiredFields } from "./workflowForm";
const TerminalPage = lazy(() => import("./TerminalPage"));
const AttackSurface3D = lazy(() => import("./AttackSurface3D"));

type IconName =
  | "grid" | "assets" | "radar" | "route" | "scan" | "bug" | "code" | "globe"
  | "package" | "intel" | "spark" | "wrench" | "clock" | "exception" | "case"
  | "activity" | "monitor" | "baseline" | "drift" | "report" | "settings"
  | "search" | "bell" | "chevron" | "arrowUp" | "arrowDown" | "plus" | "filter"
  | "more" | "check" | "shield" | "server" | "external" | "command";

const iconComponents: Record<IconName, LucideIcon> = {
  grid: LayoutDashboard,
  assets: Boxes,
  radar: Radar,
  route: RouteIcon,
  scan: Scan,
  bug: Bug,
  code: Code2,
  globe: Globe,
  package: Package,
  intel: Lightbulb,
  spark: Sparkles,
  wrench: Wrench,
  clock: Clock,
  exception: TriangleAlert,
  case: Briefcase,
  activity: Activity,
  monitor: Monitor,
  baseline: BarChart3,
  drift: RefreshCw,
  report: FileText,
  settings: Settings,
  search: Search,
  bell: Bell,
  chevron: ChevronRight,
  arrowUp: ArrowUp,
  arrowDown: ArrowDown,
  plus: Plus,
  filter: ListFilter,
  more: MoreHorizontal,
  check: Check,
  shield: Shield,
  server: Server,
  external: ExternalLink,
  command: Terminal,
};

function Icon({ name, size = 18 }: { name: IconName; size?: number }) {
  const LucideIconComponent = iconComponents[name];
  return <LucideIconComponent className="icon" width={size} height={size} strokeWidth={1.7} aria-hidden="true" focusable="false" />;
}

function Button({ children, variant = "secondary", onClick, icon, disabled = false }: { children?: ReactNode; variant?: "primary" | "secondary" | "ghost" | "icon"; onClick?: () => void; icon?: IconName; disabled?: boolean }) {
  return <button className={`button button-${variant}`} onClick={onClick} disabled={disabled}>{icon && <Icon name={icon} size={16}/>} {children}</button>;
}

function Severity({ level }: { level: "Critical" | "High" | "Medium" | "Low" }) {
  return <span className={`severity severity-${level.toLowerCase()}`}><i />{level}</span>;
}

function Status({ children, tone = "neutral" }: { children: ReactNode; tone?: "neutral" | "success" | "warning" | "info" }) {
  return <span className={`status status-${tone}`}>{children}</span>;
}

const navSections: { title: string; items: [string, IconName][] }[] = [
  { title: "Command", items: [["Dashboard", "grid"]] },
  { title: "Discover", items: [["Attack Surface", "assets"], ["Threat Map", "globe"], ["Attack Paths", "route"]] },
  { title: "Assess", items: [["New Scan", "plus"], ["Scan Orbit", "radar"], ["Workflows", "route"], ["API Scan", "route"], ["SAST Scan", "code"], ["Scans", "scan"], ["Nuclei Scanner", "radar"], ["Findings", "bug"]] },
  { title: "Intelligence", items: [["AI Security Analyst", "spark"]] },
  { title: "Report", items: [["Compliance", "shield"], ["Reports", "report"], ["Settings", "settings"]] },
];

type LegacyFinding = { severity: string; name: string; asset: string; source: string; cvss: string; status: string; sla: string; assignee: string; seen: string; risk: number };
const findings: LegacyFinding[] = [];

type AccountProfile = {
  name: string;
  email: string;
  role: string;
  organization: string;
};

const defaultAccountProfile: AccountProfile = {
  name: "Maya Chen",
  email: "maya.chen@arcfield.example",
  role: "Security Administrator",
  organization: "Arcfield Systems",
};

const accountProfileStorageKey = "sentinal.accountProfile";

function loadAccountProfile(): AccountProfile {
  try {
    const stored = localStorage.getItem(accountProfileStorageKey);
    return stored ? { ...defaultAccountProfile, ...JSON.parse(stored) } : defaultAccountProfile;
  } catch {
    return defaultAccountProfile;
  }
}

function initialsForName(name: string): string {
  const parts = name.trim().split(/\s+/).filter(Boolean);
  if (!parts.length) return "?";
  return parts.slice(0, 2).map(part => part[0]?.toUpperCase()).join("");
}

function Logo() {
  return <div className="logo-wrap" aria-label="Sentinal — Discover, Analyze, Secure"><img className="brand-logo" src="/sentinal-mark.png" alt="" /><div className="brand-copy"><div className="wordmark">SENTINAL</div><small>DISCOVER · ANALYZE · SECURE</small></div></div>;
}

function Sidebar({ active, setActive, open, profile = defaultAccountProfile }: { active: string; setActive: (s: string) => void; open: boolean; profile: AccountProfile }) {
  return <aside className={`sidebar ${open ? "sidebar-open" : ""}`}>
    <div className="sidebar-logo"><Logo /></div>
    <nav className="nav-scroll">
      {navSections.map(section => <div className="nav-section" key={section.title}>
        <div className="nav-label">{section.title}</div>
        {section.items.map(([label]) => <button key={label} onClick={() => setActive(label)} className={`nav-item ${active === label ? "active" : ""}`}>
          <span>{label}</span>{active === label && <i />}
        </button>)}
      </div>)}
    </nav>
    <div className="sidebar-footer">
      <div className="org-row"><div className="org-icon">{initialsForName(profile.organization)}</div><div><strong>{profile.organization}</strong><span>Enterprise workspace</span></div><Icon name="chevron" size={14}/></div>
      <div className="legal-links"><button onClick={() => setActive("Privacy Policy")}>Privacy</button><span>/</span><button onClick={() => setActive("Terms and Conditions")}>Terms</button></div>
      <div className="profile-row"><div className="avatar">{initialsForName(profile.name)}</div><div><strong>{profile.name}</strong><span>{profile.role}</span></div><Icon name="more" size={16}/></div>
    </div>
  </aside>;
}

function Topbar({ active, toggleMenu, openNotifications, openSettings, motionEnabled, toggleMotion, profile = defaultAccountProfile, onNavigate, onSelectScan, onSelectFinding }: { active: string; toggleMenu: () => void; openNotifications: () => void; openSettings: () => void; motionEnabled: boolean; toggleMotion: () => void; profile: AccountProfile; onNavigate: (page: string) => void; onSelectScan: (scanId: string) => void; onSelectFinding: (finding: FindingRecord) => void }) {
  const [backendOnline, setBackendOnline] = useState(false);
  const [searchQuery, setSearchQuery] = useState("");
  const [searchOpen, setSearchOpen] = useState(false);
  const searchInputRef = useRef<HTMLInputElement | null>(null);
  useEffect(() => {
    let mounted = true;
    const check = () => api.health().then(() => mounted && setBackendOnline(true)).catch(() => mounted && setBackendOnline(false));
    void check();
    const timer = window.setInterval(check, 15000);
    return () => {
      mounted = false;
      window.clearInterval(timer);
    };
  }, []);
  useEffect(() => {
    const onKeyDown = (event: KeyboardEvent) => {
      if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === "k") {
        event.preventDefault();
        searchInputRef.current?.focus();
        setSearchOpen(true);
      } else if (event.key === "Escape") {
        setSearchOpen(false);
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, []);
  const q = searchQuery.trim().toLowerCase();
  const pageMatches = q
    ? navSections.flatMap(section => section.items.map(([label]) => label)).filter(label => label.toLowerCase().includes(q)).slice(0, 5)
    : [];
  const cachedOverview = q ? peekApiReadCache<ScanOverview>("/api/overview") : null;
  const cachedSummary = q ? peekApiReadCache<DashboardSummary>("/api/dashboard/summary?days=30") : null;
  const cachedFindings = q ? (peekApiReadCache<FindingRecord[]>("__findings__:all") || cachedSummary?.top_vulnerabilities || []) : [];
  const scanMatches = q
    ? (cachedOverview?.active_scans?.recent || []).filter(scan => `${scan.scan_id} ${scan.target}`.toLowerCase().includes(q)).slice(0, 4)
    : [];
  const findingMatches = q
    ? cachedFindings.filter(finding => `${findingName(finding)} ${findingUrl(finding)} ${fieldText(finding.cwe)} ${findingParameter(finding)}`.toLowerCase().includes(q)).slice(0, 5)
    : [];
  const hasSearchResults = pageMatches.length > 0 || scanMatches.length > 0 || findingMatches.length > 0;
  return <header className="topbar">
    <div className="mobile-logo"><Button variant="icon" icon="grid" onClick={toggleMenu}/><Logo /></div>
    <div className="breadcrumbs"><span>Sentinal</span><Icon name="chevron" size={13}/><strong>{active}</strong></div>
    <div className="global-search-wrap">
      <div className="global-search"><Icon name="search" size={16}/><input ref={searchInputRef} aria-label="Global search" value={searchQuery} onFocus={() => setSearchOpen(true)} onBlur={() => window.setTimeout(() => setSearchOpen(false), 180)} onChange={event => { setSearchQuery(event.target.value); setSearchOpen(true); }} placeholder="Search assets, CVEs, endpoints, findings..." /><kbd>CTRL + K</kbd></div>
      {searchOpen && q && <div className="global-search-results" role="listbox" aria-label="Search results">
        {!hasSearchResults && <div className="global-search-empty">No matching pages, scans, or findings in workspace cache.</div>}
        {pageMatches.length > 0 && <div className="global-search-group"><span>PAGES</span>{pageMatches.map(page => <button key={page} type="button" onMouseDown={() => { onNavigate(page); setSearchOpen(false); setSearchQuery(""); }}><strong>{page}</strong><small>Navigate</small></button>)}</div>}
        {scanMatches.length > 0 && <div className="global-search-group"><span>SCANS</span>{scanMatches.map(scan => <button key={scan.scan_id} type="button" onMouseDown={() => { onSelectScan(scan.scan_id); onNavigate("Scan Orbit"); setSearchOpen(false); setSearchQuery(""); }}><strong>{scan.target || scan.scan_id}</strong><small>{scan.scan_id.slice(0, 8)} · {scan.status}</small></button>)}</div>}
        {findingMatches.length > 0 && <div className="global-search-group"><span>FINDINGS</span>{findingMatches.map((finding, index) => <button key={findingId(finding) || index} type="button" onMouseDown={() => { onSelectFinding(finding); onNavigate("Finding Detail"); setSearchOpen(false); setSearchQuery(""); }}><strong>{findingName(finding)}</strong><small>{findingUrl(finding) || fieldText(finding.severity)}</small></button>)}</div>}
      </div>}
    </div>
    <div className="top-actions"><div className="probe-mesh"><div className="probe-wave">{[2,5,3,8,5,11,7,4,9,5,3].map((height,index)=><i style={{height}} key={index}/>)}</div><div><span>PROBE MESH</span><strong>{backendOnline ? "CONNECTED" : "OFFLINE"}</strong></div></div><div className={`health ${backendOnline ? "" : "backend-offline"}`}><i />{backendOnline ? "SENTINALPI CONNECTED" : "SENTINALPI UNAVAILABLE"}</div><button className={`motion-toggle${motionEnabled ? " is-enabled" : ""}`} type="button" aria-pressed={motionEnabled} aria-label={`3D motion ${motionEnabled ? "on" : "off"}`} title={`3D motion ${motionEnabled ? "on" : "off"} · click to ${motionEnabled ? "reduce" : "enable"} motion`} onClick={toggleMotion}><Icon name="spark" size={15}/><span>3D motion {motionEnabled ? "on" : "off"}</span></button><Button variant="icon" icon="settings" onClick={openSettings}/><Button variant="icon" icon="bell" onClick={openNotifications}/><div className="top-avatar">{initialsForName(profile.name)}</div><div className="top-org">{profile.organization.toUpperCase()} <Icon name="chevron" size={11}/></div></div>
  </header>;
}

function MetricCard({ label, value, delta, icon, tone, className }: { label: string; value: string; delta?: string; icon: IconName; tone?: string; className?: string }) {
  const up = !(delta || "").startsWith("−");
  return <div className={`metric-card ${className || ""} ${tone ? `tone-${tone}` : ""}`}>
    <div className="metric-top"><span>{label}</span><div className="metric-icon"><Icon name={icon} size={17}/></div></div>
    <div className="metric-value">{value}</div>
    {delta && <div className={`metric-delta ${up ? "bad" : "good"}`}><Icon name={up ? "arrowUp" : "arrowDown"} size={13}/>{delta.replace("−", "")}<span>vs last 30 days</span></div>}
  </div>;
}

function RiskChart() {
  return <div className="chart-wrap">
    <div className="chart-y"><span>100</span><span>75</span><span>50</span><span>25</span><span>0</span></div>
    <svg className="risk-chart" viewBox="0 0 720 210" preserveAspectRatio="none">
      <defs><linearGradient id="area" x1="0" x2="0" y1="0" y2="1"><stop offset="0" stopColor="var(--accent)" stopOpacity=".16"/><stop offset="1" stopColor="var(--accent)" stopOpacity="0"/></linearGradient></defs>
      <g className="grid-lines"><path d="M0 10H720M0 58H720M0 106H720M0 154H720M0 202H720"/></g>
      <path className="area" d="M0 67 C55 64 64 81 113 77 S188 44 235 52 S308 93 356 85 S421 61 470 69 S532 111 580 97 S652 74 720 82 L720 210 L0 210Z"/>
      <path className="line-secondary" d="M0 94 C58 87 85 101 124 97 S201 72 247 81 S324 109 378 100 S449 82 505 91 S587 120 648 108 S691 101 720 102"/>
      <path className="line-primary" d="M0 67 C55 64 64 81 113 77 S188 44 235 52 S308 93 356 85 S421 61 470 69 S532 111 580 97 S652 74 720 82"/>
      <circle cx="720" cy="82" r="4" className="point"/>
    </svg>
    <div className="chart-x"><span>May 01</span><span>May 08</span><span>May 15</span><span>May 22</span><span>May 29</span></div>
  </div>;
}

function Panel({ title, action, children, className = "" }: { title: string; action?: ReactNode; children: ReactNode; className?: string }) {
  return <section className={`panel ${className}`}><div className="panel-head"><div><div className="panel-title">{title}</div></div>{action}</div>{children}</section>;
}

function SeverityDistribution() {
  const data = [["Critical", 18, 16], ["High", 74, 64], ["Medium", 126, 83], ["Low", 84, 55]];
  return <div className="severity-layout">
    <div className="donut"><div className="donut-hole"><strong>302</strong><span>Open findings</span></div></div>
    <div className="severity-list">{data.map(([name, count, width]) => <div className="sev-row" key={name}><div className="sev-meta"><Severity level={name as any}/><strong>{count}</strong></div><div className="bar"><i className={`fill fill-${String(name).toLowerCase()}`} style={{ width: `${width}%` }}/></div></div>)}</div>
  </div>;
}

function ActivityFeed() {
  const items = [
    ["bug", "Critical finding created", "SQL Injection detected on api-prod-01", "2m", "critical"],
    ["scan", "Full scan completed", "web-prod-01 · 1,284 endpoints tested", "18m", "success"],
    ["drift", "Security drift detected", "TLS 1.0 enabled on legacy-gateway", "43m", "warning"],
    ["assets", "New asset discovered", "payments-worker-03 · 10.24.18.42", "1h", "info"],
  ] as const;
  return <div className="activity-list">{items.map(([icon, title, detail, time, tone]) => <div className="activity-item" key={title}><div className={`activity-icon ${tone}`}><Icon name={icon} size={16}/></div><div><strong>{title}</strong><span>{detail}</span></div><time>{time}</time></div>)}</div>;
}

function FindingsTable({ items, onSelect }: { items: FindingRecord[]; onSelect?: (finding: FindingRecord) => void }) {
  return <div className="table-scroll"><table className="data-table"><thead><tr><th>Severity</th><th>Risk</th><th>Priority</th><th>Confidence</th><th>Finding</th><th>Source</th><th>URL</th><th>Method</th><th>Parameter</th><th>CWE</th><th>OWASP</th><th/></tr></thead>
    <tbody>{items.map((finding, index) => <tr key={findingId(finding) || index} onClick={onSelect ? () => onSelect(finding) : undefined}><td>{displaySeverity(finding.severity)}</td><td>{fieldText(finding.risk_level) || "—"}{finding.risk_score != null ? ` · ${fieldText(finding.risk_score)}` : ""}</td><td>{fieldText(finding.priority) || "—"}</td><td>{finding.confidence != null ? `${fieldText(finding.confidence)}%` : "—"}</td><td><strong className="finding-name">{findingName(finding)}</strong></td><td>{displaySourceEngine(finding.source_engine || finding.source_engines) || "—"}</td><td className="mono">{findingUrl(finding) || "—"}</td><td>{fieldText(finding.method) || "—"}</td><td>{findingParameter(finding) || "—"}</td><td>{fieldText(finding.cwe) || "—"}</td><td>{findingOwasp(finding) || "—"}</td><td>{onSelect && <Icon name="chevron" size={14}/>}</td></tr>)}</tbody>
  </table></div>;
}

function SentinelCore() {
  const orbitSignals = [
    ["Internet exposure", "18", "exposure"],
    ["Attack paths", "07", "paths"],
    ["Critical findings", "18", "critical"],
    ["Unpatched assets", "31", "unpatched"],
  ];
  return <div className="sentinel-core-wrap">
    <div className="core-grid" />
    <div className="core-orbit orbit-one" />
    <div className="core-orbit orbit-two" />
    <div className="sentinel-core">
      <div className="core-ticks" />
      <div className="core-inner">
        <div className="core-brand-mark"><span/><span/></div>
        <strong>72.4</strong>
        <span>SECURITY POSTURE</span>
        <small>−3.2% / 30D</small>
      </div>
      {["EXPOSURE", "RISK", "CONTROL", "RESILIENCE"].map((label, index) => <div className={`core-axis axis-${index + 1}`} key={label}>{label}</div>)}
    </div>
    {orbitSignals.map(([label, value, position]) => <div className={`orbit-signal signal-${position}`} key={label}><span>{label}</span><strong>{value}</strong><i /></div>)}
    <div className="core-status"><i/> POSTURE ENGINE LIVE <span>14 SEC</span></div>
    <div className="core-breakdown">
      <div><span>EXPOSURE</span><strong>64</strong><i><b style={{width:"64%"}}/></i></div>
      <div><span>CONTROL</span><strong>81</strong><i><b style={{width:"81%"}}/></i></div>
      <div><span>RESILIENCE</span><strong>76</strong><i><b style={{width:"76%"}}/></i></div>
      <div><span>30D TREND</span><strong className="positive">−3.2%</strong><small>IMPROVING</small></div>
    </div>
  </div>;
}

function SecuritySignal({ onInvestigate }: { onInvestigate: () => void }) {
  return <section className="security-signal">
    <div className="signal-scanline" />
    <div className="signal-head"><div><i/>SECURITY SIGNAL</div><Severity level="Critical"/></div>
    <div className="signal-type">INTERNET-FACING EXPOSURE</div>
    <div className="signal-title">SQL Injection in user search endpoint</div>
    <div className="signal-facts">
      <div><span>ASSET</span><strong className="mono">api-prod-01</strong></div>
      <div><span>ENDPOINT</span><strong className="mono">POST /api/v1/users</strong></div>
      <div><span>AFFECTED SERVICE</span><strong className="mono">users-api :443</strong></div>
    </div>
    <div className="signal-tags"><span>CVSS 9.8</span><span className="kev">KEV CONFIRMED</span><span>ACTIVE ATTACK PATH</span></div>
    <div className="signal-foot"><div><span>DETECTED</span><strong className="mono">14:32:11 UTC</strong></div><Button variant="primary" onClick={onInvestigate}>Investigate finding <Icon name="chevron" size={12}/></Button></div>
  </section>;
}

function AttackSurfaceMiniMap() {
  const nodes = [
    ["Internet", "4%", "46%", "monitored"],
    ["Gateway", "24%", "46%", "warning"],
    ["Web Server", "47%", "26%", "vulnerable"],
    ["API Server", "47%", "67%", "critical"],
    ["Database", "74%", "67%", "critical"],
    ["Admin Portal", "75%", "25%", "monitored"],
  ];
  return <Panel title="LIVE ATTACK SURFACE" className="surface-panel" action={<div className="live-label"><i/>STREAMING</div>}>
    <div className="surface-map">
      <svg viewBox="0 0 100 100" preserveAspectRatio="none"><path d="M8 50H24M27 50L46 30M27 50L46 70M51 30L73 27M51 68H73M76 31V62" /></svg>
      {nodes.map(([name,left,top,tone]) => <div className={`surface-node ${tone}`} style={{left,top}} key={name} title={`${name} · Click to inspect asset`}><i/><span>{name}</span></div>)}
      <div className="map-sweep"/>
      <div className="surface-selection"><span>SELECTED EXPOSURE</span><strong className="mono">api-prod-01</strong><small className="mono">10.24.18.41 · :443 · HTTPS</small><b>12 OPEN FINDINGS</b></div>
    </div>
    <div className="surface-stats"><div><strong>24</strong><span>ASSETS</span></div><div><strong>87</strong><span>SERVICES</span></div><div><strong>312</strong><span>ENDPOINTS</span></div><div><strong className="critical-text">18</strong><span>EXPOSED</span></div></div>
  </Panel>;
}

function ThreatDistribution() {
  const distribution = [["Critical",18,22],["High",74,68],["Medium",126,92],["Low",84,61]];
  return <Panel title="THREAT DISTRIBUTION" className="threat-panel" action={<div className="segmented-control"><button className="active">Severity</button><button>Source</button><button>Lifecycle</button></div>}>
    <div className="threat-spectrum">
      {distribution.map(([label,count,width]) => <div className="spectrum-row" key={label}><div className="spectrum-label"><Severity level={label as any}/><strong>{count}</strong></div><div className="spectrum-track"><i className={`spectrum-${String(label).toLowerCase()}`} style={{width:`${width}%`}}/><span>{Number(count) > 100 ? "41.7" : Number(count) > 50 ? "24.5" : "6.0"}%</span></div></div>)}
    </div>
    <div className="threat-foot"><span>302 OPEN FINDINGS</span><span>+21 NEW / 7D</span><span>84 RESOLVED / 30D</span></div>
  </Panel>;
}

function SecurityTelemetry() {
  const events: [string,string,string,string,IconName][] = [
    ["14:32:11","CRITICAL","SQL Injection detected","api-prod-01","bug"],
    ["14:31:04","DRIFT","Unexpected port :8443 exposed","legacy-gateway","drift"],
    ["14:28:43","SCAN","Full assessment completed","web-prod-01","scan"],
    ["14:25:09","ASSET","New external host discovered","185.42.18.73","assets"],
    ["14:20:51","THREAT INTEL","CVE-2024-3094 linked to asset","internal-git","intel"],
  ];
  return <Panel title="SECURITY TELEMETRY" className="telemetry-panel" action={<div className="live-label"><i/>LIVE FEED</div>}>
    <div className="telemetry-list">{events.map(([time,type,title,asset,icon], index) => <div className={`telemetry-event event-${index}`} key={time}><time>{time}</time><div className="telemetry-track"><span><Icon name={icon} size={13}/></span></div><div className="telemetry-copy"><b>{type}</b><strong>{title}</strong><small className="mono">{asset}</small></div><Icon name="chevron" size={12}/></div>)}</div>
  </Panel>;
}

function AttackPathPreview({ onOpen }: { onOpen: () => void }) {
  const path = [["External Actor","globe"],["api-prod-01","server"],["SQL Injection","bug"],["Application Server","command"],["Production DB","baseline"]] as [string,IconName][];
  return <Panel title="HIGHEST RISK ATTACK PATH" className="attack-preview" action={<RiskBadge score={91}/>}>
    <div className="preview-path">{path.map(([name,icon],index) => <div className="preview-step" key={name}><div className={index === 2 || index === 4 ? "danger" : ""}><Icon name={icon} size={15}/></div><span className={index === 1 ? "mono" : ""}>{name}</span>{index < path.length - 1 && <i/>}</div>)}</div>
    <div className="path-metadata"><span><b>4</b> ASSETS</span><span><b>3</b> FINDINGS</span><span><b>YES</b> INTERNET EXPOSED</span></div>
    <Button onClick={onOpen}>View attack path <Icon name="chevron" size={12}/></Button>
  </Panel>;
}

function RiskBadge({ score }: { score: number }) {
  return <span className="risk-badge">RISK <b>{score}</b></span>;
}

function DashboardFindingRows({ onSelect }: { onSelect: (f: typeof findings[0]) => void }) {
  return <div className="investigation-list">
    <div className="investigation-head"><span>SEVERITY</span><span>INVESTIGATION ITEM</span><span>ASSET / SOURCE</span><span>RISK SIGNAL</span><span>SLA</span><span/></div>
    {findings.slice(0,4).map((f,index) => <button className="investigation-row" onClick={() => onSelect(f)} key={f.name}>
      <Severity level={f.severity as any}/>
      <div><strong>{f.name}</strong><small className="mono">FND-2024-0184{index + 2} · CVSS {f.cvss}</small></div>
      <div><strong className="mono">{f.asset}</strong><small>{f.source} · LAST SEEN {f.seen.toUpperCase()}</small></div>
      <div className="risk-signals">{index < 2 && <span className="kev">KEV</span>}<span>{index === 0 ? "ATTACK PATH" : index === 1 ? "EXPLOIT" : "EXPOSED"}</span><RiskBadge score={f.risk}/></div>
      <div className={f.sla.includes("overdue") ? "sla-breach" : "sla-time"}>{f.sla.includes("overdue") ? "SLA BREACH" : f.sla.toUpperCase()}</div>
      <Icon name="chevron" size={13}/>
    </button>)}
  </div>;
}

function SpatialSecurityDiagrams() {
  return <section className="spatial-security-deck">
    <div className="spatial-deck-head"><div><span>SPATIAL SECURITY MODELS</span><strong>Multi-layer security intelligence</strong></div><div className="live-label"><i/>3D ENGINE READY</div></div>
    <div className="spatial-diagram-grid">
      <div className="spatial-card">
        <div className="spatial-card-copy"><span>01 / EXPOSURE STACK</span><strong>External-to-data topology</strong><small>Layered attack surface relationships</small></div>
        <svg className="iso-stack" viewBox="0 0 360 210" role="img" aria-label="Isometric exposure stack diagram">
          <defs><linearGradient id="isoCyan" x1="0" y1="0" x2="1" y2="1"><stop stopColor="#2dd4a3" stopOpacity=".32"/><stop offset="1" stopColor="#132c34" stopOpacity=".8"/></linearGradient><linearGradient id="isoViolet" x1="0" y1="0" x2="1" y2="1"><stop stopColor="#8b7cff" stopOpacity=".28"/><stop offset="1" stopColor="#121a31" stopOpacity=".85"/></linearGradient></defs>
          <g className="iso-grid-lines"><path d="M22 174 173 88l165 92M22 145l151-86 165 92M22 116l151-86 165 92"/><path d="M66 199V91M119 203V61M173 207V30M227 203V61M281 199V92"/></g>
          <g className="iso-layer layer-data"><path d="m98 148 75-43 91 52-76 43z"/><path d="m98 148 90 52v12l-90-52z"/><path d="m188 200 76-43v12l-76 43z"/></g>
          <g className="iso-layer layer-app"><path d="m112 111 61-35 74 43-60 35z"/><path d="m112 111 75 43v12l-75-43z"/><path d="m187 154 60-35v12l-60 35z"/></g>
          <g className="iso-layer layer-edge"><path d="m128 75 45-26 56 32-46 27z"/><path d="m128 75 55 33v11l-55-32z"/><path d="m183 108 46-27v12l-46 26z"/></g>
          <g className="iso-nodes"><circle cx="173" cy="49" r="6"/><circle cx="128" cy="87" r="5"/><circle cx="229" cy="93" r="5"/><circle cx="112" cy="123" r="5"/><circle cx="247" cy="131" r="5"/><circle cx="188" cy="212" r="6"/><path d="M173 55v18M168 79l-35 20M179 79l43 10M128 93l-11 22M229 99l13 24M117 128l64 72M242 136l-48 66"/></g>
          <g className="iso-labels"><text x="181" y="42">INTERNET</text><text x="239" y="87">EDGE</text><text x="254" y="126">APP</text><text x="198" y="205">DATA</text></g>
        </svg>
        <div className="spatial-card-foot"><span><i/>Internet</span><span><i/>Service</span><span><i/>Application</span><span><i/>Data</span></div>
      </div>
      <div className="spatial-card">
        <div className="spatial-card-copy"><span>02 / SCAN VOLUME</span><strong>Probe coverage lattice</strong><small>Ports, services, routes and evidence</small></div>
        <svg className="scan-cube" viewBox="0 0 360 210" role="img" aria-label="Three-dimensional scan coverage cube">
          <g className="cube-shell"><path d="m91 63 103-39 86 50-103 40z"/><path d="m91 63 86 51v91l-86-51z"/><path d="m177 114 103-40v91l-103 40z"/></g>
          <g className="cube-grid"><path d="m120 52 86 50M150 40l86 50M180 29l86 50M91 94l86 50 103-40M91 124l86 51 103-40M120 80v91M149 97v91M211 101v91M246 88v90"/></g>
          <g className="cube-points"><circle cx="91" cy="63" r="5"/><circle cx="194" cy="24" r="5"/><circle cx="280" cy="74" r="5"/><circle cx="177" cy="114" r="7"/><circle cx="91" cy="154" r="5"/><circle cx="177" cy="205" r="5"/><circle cx="280" cy="165" r="5"/><circle cx="211" cy="101" r="4"/><circle cx="149" cy="97" r="4"/></g>
          <g className="cube-sweep"><path d="m91 107 86 50 103-40"/><path d="m91 112 86 50 103-40"/></g>
          <g className="iso-labels"><text x="55" y="58">PORTS</text><text x="286" y="75">ROUTES</text><text x="282" y="169">EVIDENCE</text></g>
        </svg>
        <div className="coverage-axis"><div><span>DISCOVERY</span><i><b/></i></div><div><span>ANALYSIS</span><i><b/></i></div><div><span>VERIFICATION</span><i><b/></i></div></div>
      </div>
      <div className="spatial-card">
        <div className="spatial-card-copy"><span>03 / RISK CONSTELLATION</span><strong>CVE correlation field</strong><small>Intelligence-to-finding relationships</small></div>
        <svg className="risk-constellation" viewBox="0 0 360 210" role="img" aria-label="CVE relationship constellation diagram">
          <g className="constellation-rings"><circle cx="180" cy="106" r="79"/><circle cx="180" cy="106" r="54"/><circle cx="180" cy="106" r="29"/></g>
          <g className="constellation-links"><path d="m180 106-76-47M180 106l80-49M180 106l91 79M180 106l-72 73M104 59l156-2M108 179l163-43M104 59l4 120M260 57l11 79"/></g>
          <g className="constellation-node node-core"><circle cx="180" cy="106" r="19"/><text x="180" y="103">CVE</text><text x="180" y="116">CORE</text></g>
          <g className="constellation-node"><circle cx="104" cy="59" r="12"/><text x="104" y="63">KEV</text></g>
          <g className="constellation-node"><circle cx="260" cy="57" r="13"/><text x="260" y="61">EPSS</text></g>
          <g className="constellation-node warning"><circle cx="271" cy="136" r="14"/><text x="271" y="140">FND</text></g>
          <g className="constellation-node"><circle cx="108" cy="179" r="12"/><text x="108" y="183">SCA</text></g>
          <g className="constellation-orbit"><circle cx="180" cy="27" r="4"/><circle cx="234" cy="164" r="4"/><circle cx="126" cy="48" r="4"/></g>
        </svg>
        <div className="spatial-card-foot"><span><i/>Intelligence</span><span><i/>Finding</span><span><i/>Dependency</span><span><i/>Evidence</span></div>
      </div>
    </div>
  </section>;
}

function ApiMessage({ children, tone = "error" }: { children: ReactNode; tone?: "error" | "neutral" }) {
  return <div className={`api-message api-message-${tone}`} role={tone === "error" ? "alert" : "status"}>{children}</div>;
}

function displaySeverity(value: unknown) {
  const severity = fieldText(value);
  const normalized = severity.toLowerCase();
  if (normalized === "critical" || normalized === "high" || normalized === "medium" || normalized === "low") {
    return <Severity level={normalized[0].toUpperCase() + normalized.slice(1) as "Critical" | "High" | "Medium" | "Low"}/>;
  }
  if (normalized === "info" || normalized === "informational") {
    return <Status tone="info">Informational</Status>;
  }
  if (normalized === "unknown" || normalized === "not_assessed" || normalized === "not assessed") {
    return <Status>Not assessed</Status>;
  }
  return <Status>{severity || "Unspecified"}</Status>;
}

function displaySourceEngine(value: unknown): string {
  const sources = Array.isArray(value) ? value : [value];
  return sources
    .map(source => {
      const name = fieldText(source);
      const normalized = name.toLowerCase();
      if (normalized === "secprobe-a") return "Sentinal";
      if (normalized === "nuclei") return "Nuclei";
      return name;
    })
    .filter(Boolean)
    .join(", ");
}

const dashboardSeverityLevels = [
  { key: "critical", label: "Critical", color: "#ff5364" },
  { key: "high", label: "High", color: "#ff9b43" },
  { key: "medium", label: "Medium", color: "#f4cd4f" },
  { key: "low", label: "Low", color: "#28c7dd" },
  { key: "info", label: "Informational", color: "#5986ff" },
  { key: "not_assessed", label: "Not assessed", color: "#82909b" },
] as const;

function DashboardDonut({ values, total, label }: { values: number[]; total: number; label: string }) {
  let offset = 0;
  const segments = values.map((value, index) => {
    const start = offset;
    offset += total ? (value / total) * 100 : 0;
    return `${dashboardSeverityLevels[index].color} ${start}% ${offset}%`;
  });
  return <div
    className="dashboard-donut"
    role="img"
    aria-label={`${total} ${label}`}
    style={{ background: total ? `conic-gradient(${segments.join(", ")})` : "#1a2b37" }}
  >
    <div><strong>{total.toLocaleString()}</strong><span>{label}</span></div>
  </div>;
}

function dashboardScanTime(scan: { started_at?: string; completed_at?: string }) {
  const timestamp = scan.completed_at || scan.started_at;
  if (!timestamp) return "Time unavailable";
  const date = new Date(timestamp);
  if (!Number.isFinite(date.getTime())) return "Time unavailable";
  return new Intl.DateTimeFormat(undefined, { dateStyle: "medium", timeStyle: "short" }).format(date);
}

function Dashboard({ navigate, onSelectFinding, onSelectScan }: { navigate: (s: string) => void; onSelectFinding: (finding: FindingRecord) => void; onSelectScan: (scanId: string) => void }) {
  const cachedSummary = peekApiReadCache<DashboardSummary>("/api/dashboard/summary?days=30");
  const [summary, setSummary] = useState<DashboardSummary | null>(cachedSummary);
  const [socketConnected, setSocketConnected] = useState(false);
  const [recentFindings, setRecentFindings] = useState<FindingRecord[]>(cachedSummary?.top_vulnerabilities || []);
  const [error, setError] = useState("");
  const [quickTarget, setQuickTarget] = useState("");
  const [quickProfile, setQuickProfile] = useState<"quick" | "api">("quick");
  const [authorized, setAuthorized] = useState(false);
  const [startingScan, setStartingScan] = useState(false);
  const [quickScanError, setQuickScanError] = useState("");
  useEffect(() => {
    let mounted = true;
    let refreshTimer: number | undefined;
    const refresh = async () => {
      try {
        const result = await api.dashboardSummary();
        if (mounted) {
          setSummary(result);
          setRecentFindings(result.top_vulnerabilities);
          setError("");
        }
      } catch (reason) {
        if (mounted) setError(reason instanceof Error ? reason.message : "Could not load dashboard summary.");
      }
    };
    const socket = connectProgress(event => {
      if (!scanProgressPhase(event)) return;
      if (refreshTimer !== undefined) window.clearTimeout(refreshTimer);
      refreshTimer = window.setTimeout(() => {
        refreshTimer = undefined;
        void refresh();
      }, 350);
    }, setSocketConnected);
    const fallbackTimer = window.setInterval(() => void refresh(), 30000);
    void refresh();
    return () => {
      mounted = false;
      if (refreshTimer !== undefined) window.clearTimeout(refreshTimer);
      window.clearInterval(fallbackTimer);
      socket?.disconnect();
    };
  }, []);
  const totals = summary?.totals;
  const overallRisk = summary?.risk_assessment?.overall_risk || summary?.risk_assessment?.risk_level || "—";
  const overallRiskLabel = overallRisk === "—"
    ? overallRisk
    : overallRisk.replace(/[_-]+/g, " ").toLowerCase().replace(/\b\w/g, letter => letter.toUpperCase());
  const overallAssessment = summary?.overall_assessment_status || "—";
  const overallAssessmentLabel = overallAssessment === "—"
    ? overallAssessment
    : overallAssessment.replace(/[_-]+/g, " ").toLowerCase().replace(/\b\w/g, letter => letter.toUpperCase());
  const severity = summary?.severity_distribution || {};
  const scans = summary?.recent_scans || [];
  const totalFindings = totals?.unique_findings ?? totals?.findings ?? 0;
  const severityValues = dashboardSeverityLevels.map(({ key }) => severity[key] || 0);
  const profileCounts = scans.reduce<Record<string, number>>((counts, scan) => {
    const profile = (scan.profile || scan.type || "Other").toUpperCase();
    counts[profile] = (counts[profile] || 0) + 1;
    return counts;
  }, {});
  const profileColors = ["#20c4df", "#e65bc9", "#32d9a5", "#9674ee", "#f4a64f"];
  const profileTotal = Object.values(profileCounts).reduce((sum, count) => sum + count, 0);
  const profileSegments: string[] = [];
  let profileOffset = 0;
  Object.entries(profileCounts).forEach(([, count], index) => {
    const end = profileTotal ? profileOffset + count / profileTotal * 100 : profileOffset;
    profileSegments.push(`${profileColors[index % profileColors.length]} ${profileOffset}% ${end}%`);
    profileOffset = end;
  });
  const chartScans = [...scans].filter(scan => scan.started_at).reverse();
  const chartValues = chartScans.map(scan => Number(scan.finding_count || 0));
  const chartMax = Math.max(1, ...chartValues);
  const chartPoints = chartValues.map((value, index) => ({
    x: chartValues.length > 1 ? 12 + index * (276 / (chartValues.length - 1)) : 150,
    y: 100 - (value / chartMax) * 76,
    value,
    scan: chartScans[index],
  }));
  const chartLine = chartPoints.map((point, index) => `${index ? "L" : "M"} ${point.x} ${point.y}`).join(" ");
  const activityBuckets = summary?.scan_trend.buckets.slice(-14) || [];
  const activityScans = activityBuckets.reduce((total, bucket) => total + bucket.scan_count, 0);
  const activityFindings = activityBuckets.reduce((total, bucket) => total + bucket.finding_count, 0);
  const activityMax = Math.max(1, ...activityBuckets.map(bucket => bucket.scan_count));
  const handleQuickScan = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    setQuickScanError("");
    if (!isValidScanTarget(quickTarget, "url")) {
      setQuickScanError("Enter a valid HTTP or HTTPS target URL.");
      return;
    }
    if (!authorized) {
      setQuickScanError("Confirm that you are authorized to scan this target.");
      return;
    }
    setStartingScan(true);
    try {
      const result = await api.createScan({
        url: normalizeScanTarget(quickTarget, "url"),
        depth: quickProfile === "quick" ? 1 : 3,
        timeout: 10,
        safety_mode: "safe",
        profile: quickProfile,
      });
      onSelectScan(result.scan_id);
      navigate("Scan Orbit");
    } catch (reason) {
      setQuickScanError(reason instanceof Error ? reason.message : "The backend could not start the scan.");
    } finally {
      setStartingScan(false);
    }
  };
  return <>
    <section className="dashboard-welcome">
      <div className="dashboard-welcome-copy">
        <div className="dashboard-welcome-text">
          <span>{summary?.generated_at ? new Intl.DateTimeFormat(undefined, { dateStyle: "medium", timeStyle: "short" }).format(new Date(summary.generated_at)) : "Live security operations"}</span>
          <h1>Security command center</h1>
          <p>Risk, scan coverage, and verified findings from your Sentinal backend.</p>
          <div className="dashboard-live"><i/>{socketConnected ? "LIVE UPDATES" : "LIVE UPDATES DISCONNECTED"} <strong>{summary?.system_health.backend_api === "online" ? "Backend online" : "Connecting…"}</strong></div>
        </div>
        <div className="dashboard-welcome-emblem" aria-hidden="true">
          <img src="/sentinal-mark.png" alt="" />
        </div>
      </div>
      <form className="dashboard-quick-scan" onSubmit={handleQuickScan}>
        <div className="dashboard-quick-scan-head"><div><strong>Quick scan</strong><span>Start an authorized security assessment</span></div><Icon name="scan" size={18}/></div>
        <div className="dashboard-quick-scan-controls">
          <input aria-label="Target URL" value={quickTarget} onChange={event => setQuickTarget(event.target.value)} placeholder="https://example.com" />
          <select aria-label="Scan profile" value={quickProfile} onChange={event => setQuickProfile(event.target.value as "quick" | "api")}>
            <option value="quick">Quick scan</option>
            <option value="api">API profile</option>
          </select>
          <button className="button button-primary" type="submit" disabled={startingScan}>{startingScan ? "Starting…" : "Start scan"}</button>
        </div>
        <label className="dashboard-authorization"><input type="checkbox" checked={authorized} onChange={event => setAuthorized(event.target.checked)}/><span>I am authorized to assess this target.</span></label>
        {quickScanError && <p className="dashboard-quick-error" role="alert">{quickScanError}</p>}
        <div className="dashboard-quick-links"><span>Open:</span><button type="button" onClick={() => navigate("API Scan")}>API scan</button><button type="button" onClick={() => navigate("SAST Scan")}>SAST</button><button type="button" onClick={() => navigate("Nuclei Scanner")}>Nuclei</button></div>
      </form>
    </section>
    {error && <ApiMessage>{error}</ApiMessage>}
    {!summary && !error && <ApiMessage tone="neutral">Loading dashboard summary…</ApiMessage>}
    <div className="dashboard-stat-grid">
      <MetricCard label="Security score" value={summary?.risk_assessment?.security_score == null ? "—" : `${summary.risk_assessment.security_score}/100`} icon="shield"/>
      <div className="dashboard-stat-card dashboard-findings-stat"><div><span>Unique findings</span><Icon name="bug" size={17}/></div><strong>{totalFindings.toLocaleString()}</strong><small>{(totals?.total_occurrences ?? totalFindings).toLocaleString()} recorded occurrences</small></div>
      <MetricCard label="Confirmed vulnerabilities" value={String(totals?.confirmed_vulnerabilities ?? "—")} icon="check"/>
      <MetricCard label="Requires review" value={String(totals?.findings_requiring_review ?? "—")} icon="exception" tone="high"/>
      <MetricCard label="Overall risk" value={overallRiskLabel} icon="exception" className="dashboard-risk-card" tone={overallRisk.toUpperCase() === "REVIEW_REQUIRED" ? "high" : "critical"}/>
      <MetricCard label="Completed scans" value={String(totals?.completed_scans ?? "—")} icon="check"/>
      <MetricCard label="Discovered URLs" value={String(summary?.url_coverage?.discovered_url_count ?? "—")} icon="globe"/>
      <MetricCard label="Overall assessment" value={overallAssessmentLabel} icon="activity" className="dashboard-risk-card" tone={overallAssessment === "completed" ? "active" : overallAssessment === "failed" || overallAssessment === "timed_out" ? "critical" : "high"}/>
    </div>
    <div className="dashboard-visual-grid">
      <section className="dashboard-card">
        <header><div><span>FINDING DISTRIBUTION</span><h2>Findings by severity</h2></div><button type="button" onClick={() => navigate("Findings")}>View findings <Icon name="chevron" size={13}/></button></header>
        <div className="dashboard-severity-content">
          <DashboardDonut values={severityValues} total={totalFindings} label="total findings"/>
          <div className="dashboard-severity-legend">{dashboardSeverityLevels.map((item, index) => {
            const count = severityValues[index];
            return <div key={item.key}><i style={{ background: item.color }}/><span>{item.label}</span><strong>{count.toLocaleString()}</strong><small>{totalFindings ? `${(count / totalFindings * 100).toFixed(1)}%` : "—"}</small></div>;
          })}</div>
        </div>
      </section>
      <section className="dashboard-card">
        <header><div><span>RECENT RUNS</span><h2>Finding activity by scan</h2></div><small>{chartScans.length} returned scans</small></header>
        <div className="dashboard-trend">
          {chartPoints.length ? <svg viewBox="0 0 300 126" role="img" aria-label="Finding counts for recent scans">
            {[24, 48, 72, 96].map(y => <line key={y} x1="12" x2="288" y1={y} y2={y} className="dashboard-chart-grid"/> )}
            <path d={chartLine} className="dashboard-chart-line"/>
            {chartPoints.map((point, index) => <g key={point.scan.scan_id}><circle cx={point.x} cy={point.y} r="3" className="dashboard-chart-point"><title>{`${point.scan.target}: ${point.value} findings`}</title></circle>{(index === 0 || index === chartPoints.length - 1 || index === Math.floor(chartPoints.length / 2)) && <text x={point.x} y="120" textAnchor="middle">{new Date(point.scan.started_at || "").toLocaleDateString(undefined, { month: "short", day: "numeric" })}</text>}</g>)}
          </svg> : <p className="dashboard-empty">No scan timestamps are available yet.</p>}
          <div className="dashboard-chart-caption"><i/>Findings reported for each recent scan</div>
        </div>
      </section>
      <section className="dashboard-card">
        <header><div><span>SCAN MIX</span><h2>Recent scan profiles</h2></div><small>Based on returned scans</small></header>
        <div className="dashboard-profile-content">
          <div className="dashboard-profile-donut" role="img" aria-label={`${profileTotal} recent scans by reported scan type`} style={{ background: profileTotal ? `conic-gradient(${profileSegments.join(", ")})` : "#1a2b37" }}><div><strong>{profileTotal}</strong><span>scans</span></div></div>
          <div className="dashboard-profile-legend">{Object.entries(profileCounts).slice(0, 5).map(([profile, count], index) => <div key={profile}><i style={{ background: profileColors[index % profileColors.length] }}/><span>{profile}</span><strong>{count}</strong></div>)}</div>
        </div>
      </section>
    </div>
    {summary && <div className="dashboard-live-grid">
      <section className="dashboard-card dashboard-live-card">
        <header><div><span>SCANNER COVERAGE</span><h2>Assessment engines</h2></div></header>
        <div className="dashboard-live-metrics">
          {["DAST", "API", "SAST"].map(type => (
            <div key={type}><span>{type}</span><strong>{summary.scan_type_distribution.find(item => item.type.toUpperCase() === type)?.count ?? 0}</strong><small>recorded scans</small></div>
          ))}
          <div><span>NUCLEI</span><strong>{summary.nuclei.scans}</strong><small>{summary.nuclei.findings} findings · {summary.nuclei.available ? "available" : "unavailable"}</small></div>
        </div>
      </section>
      <section className="dashboard-card dashboard-live-card">
        <header><div><span>DISCOVERY SNAPSHOT</span><h2>Attack surface</h2></div><button type="button" onClick={() => navigate("Attack Surface")}>Open surface <Icon name="chevron" size={13}/></button></header>
        <div className="dashboard-live-metrics dashboard-surface-metrics">
          {[
            ["Targets", summary.attack_surface.total_targets],
            ["Domains", summary.attack_surface.domains],
            ["Subdomains", summary.attack_surface.subdomains],
            ["Endpoints", summary.attack_surface.endpoints],
            ["APIs", summary.attack_surface.apis],
            ["Forms", summary.attack_surface.forms],
            ["WebSockets", summary.attack_surface.websocket_endpoints],
            ["Technologies", summary.attack_surface.technologies],
            ["Critical exposure", summary.attack_surface.critical_exposure],
          ].map(([label, value]) => <div key={label}><span>{label}</span><strong>{value}</strong></div>)}
        </div>
      </section>
      <section className="dashboard-card dashboard-live-card">
        <header><div><span>FINDING-LINKED MAPPING</span><h2>Compliance indicators</h2></div><button type="button" onClick={() => navigate("Compliance")}>Review <Icon name="chevron" size={13}/></button></header>
        <div className="dashboard-state-value"><Status tone={summary.compliance.status === "fail" ? "warning" : summary.compliance.status === "pass" ? "success" : "neutral"}>{summary.compliance.status.replace("_", " ")}</Status><strong>{summary.compliance.assessed_frameworks}/{summary.compliance.framework_count}</strong><span>frameworks with mapped controls</span></div>
        <p className="dashboard-disclaimer">Finding-linked indicators only; this is not a compliance assessment.</p>
      </section>
      <section className="dashboard-card dashboard-live-card">
        <header><div><span>AI SECURITY ANALYST</span><h2>Analyst status</h2></div><button type="button" onClick={() => navigate("AI Security Analyst")}>Open analyst <Icon name="chevron" size={13}/></button></header>
        <div className="dashboard-state-value"><Status tone={summary.ai.status === "enabled" ? "success" : "neutral"}>{summary.ai.status}</Status><strong>{summary.ai.model || "Model not configured"}</strong><span>{summary.ai.insights.length} saved insights</span></div>
        <p className="dashboard-disclaimer">Generated analysis is advisory and is not verified scanner evidence.</p>
      </section>
      <section className="dashboard-card dashboard-live-card">
        <header><div><span>RUNTIME</span><h2>System health</h2></div></header>
        <div className="dashboard-health-list">
          {Object.entries(summary.system_health).map(([component, status]) => <div key={component}><span>{component.replace(/_/g, " ")}</span><Status tone={status === "online" || status === "available" || status === "disabled" ? "success" : "warning"}>{status}</Status></div>)}
        </div>
      </section>
      <section className="dashboard-card dashboard-live-card dashboard-activity-card">
        <header><div><span>BACKEND SCAN TREND · 14 DAYS</span><h2>Recent scan activity</h2></div><button type="button" onClick={() => navigate("Scans")}>Scan history <Icon name="chevron" size={13}/></button></header>
        <div className="dashboard-activity-summary">
          <div><strong>{activityScans.toLocaleString()}</strong><span>scans</span></div>
          <div><strong>{activityFindings.toLocaleString()}</strong><span>findings reported</span></div>
        </div>
        {activityBuckets.length && activityScans ? <div className="dashboard-activity-chart" role="img" aria-label={`${activityScans} scans and ${activityFindings} findings over the last 14 days`}>
          {activityBuckets.map(bucket => {
            const day = new Date(`${bucket.date}T12:00:00`);
            return <div className="dashboard-activity-day" key={bucket.date} title={`${bucket.date}: ${bucket.scan_count} scans, ${bucket.finding_count} findings`}>
              <span>{bucket.scan_count || ""}</span>
              <i><b style={{ height: `${bucket.scan_count ? Math.max(8, bucket.scan_count / activityMax * 100) : 0}%` }}/></i>
              <small>{Number.isNaN(day.getTime()) ? "" : day.toLocaleDateString(undefined, { weekday: "short" }).slice(0, 1)}</small>
            </div>;
          })}
        </div> : <p className="dashboard-activity-empty">No scans were recorded in the last 14 days.</p>}
        <p className="dashboard-disclaimer">Daily totals from the persisted dashboard scan trend.</p>
      </section>
    </div>}
    <div className="dashboard-lists-grid">
      <section className="dashboard-card dashboard-data-card">
        <header><div><span>ASSESSMENT HISTORY</span><h2>Recent scans</h2></div><button type="button" onClick={() => navigate("Scans")}>View all <Icon name="chevron" size={13}/></button></header>
        {scans.length ? <div className="dashboard-table-scroll"><table><thead><tr><th>Target</th><th>Type</th><th>Status</th><th>Findings</th><th>Duration</th><th>Completed</th></tr></thead><tbody>{scans.slice(0, 6).map(scan => <tr key={scan.scan_id} onClick={() => { onSelectScan(scan.scan_id); navigate("Scan Orbit"); }}><td><strong>{scan.target || "Target unavailable"}</strong><small className="dashboard-scan-id">{scan.scan_id}</small></td><td>{(scan.profile || scan.type || "—").toUpperCase()}</td><td><Status tone={scan.status === "completed" ? "success" : scan.status === "failed" ? "warning" : "info"}>{scan.status}</Status></td><td>{scan.finding_count}</td><td>{scan.duration_seconds == null ? "—" : scan.duration_seconds >= 60 ? `${Math.floor(scan.duration_seconds / 60)}m ${scan.duration_seconds % 60}s` : `${scan.duration_seconds}s`}</td><td>{dashboardScanTime(scan)}</td></tr>)}</tbody></table></div> : <p className="dashboard-empty">{summary ? "No scans have been recorded by the backend." : "Loading scan history…"}</p>}
      </section>
      <section className="dashboard-card dashboard-data-card">
        <header><div><span>FINDING TRIAGE</span><h2>Priority findings</h2></div><button type="button" onClick={() => navigate("Findings")}>View all <Icon name="chevron" size={13}/></button></header>
        {recentFindings.length ? <div className="dashboard-finding-list">{recentFindings.slice(0, 6).map((finding, index) => <button key={findingId(finding) || index} onClick={() => { onSelectFinding(finding); navigate("Finding Detail"); }}><i className={`dashboard-finding-severity severity-dot-${fieldText(finding.severity).toLowerCase()}`}/><span><strong>{findingName(finding)}</strong><small>{findingUrl(finding) || findingParameter(finding) || "Finding details"}</small></span><span className="dashboard-finding-badge">{fieldText(finding.severity) || "Unknown"}</span><Icon name="chevron" size={14}/></button>)}</div> : <p className="dashboard-empty">{summary ? "No stored findings are available." : "Loading findings…"}</p>}
      </section>
    </div>
  </>;
}

type WorkflowStepDraft = {
  name: string;
  method: WorkflowStep["method"];
  url: string;
  headers: string;
  body: string;
  extract: string;
  assertions: string;
  safe: boolean;
};

const newWorkflowStep = (name = ""): WorkflowStepDraft => ({
  name,
  method: "GET",
  url: "/",
  headers: "",
  body: "",
  extract: "",
  assertions: "",
  safe: false,
});

function workflowStepDraft(step: WorkflowStep): WorkflowStepDraft {
  const body = step.json !== undefined ? step.json : step.body;
  return {
    name: step.name || "",
    method: step.method || "GET",
    url: step.url || "/",
    headers: step.headers ? JSON.stringify(step.headers, null, 2) : "",
    body: body === undefined ? "" : typeof body === "string" ? body : JSON.stringify(body, null, 2),
    extract: step.extract ? JSON.stringify(step.extract, null, 2) : "",
    assertions: step.assertions ? JSON.stringify(step.assertions, null, 2) : "",
    safe: Boolean(step.safe),
  };
}

function parseWorkflowJsonField(value: string, fieldName: string): unknown {
  if (!value.trim()) return undefined;
  try {
    return JSON.parse(value) as unknown;
  } catch {
    throw new Error(`${fieldName} must contain valid JSON.`);
  }
}

function WorkflowCenterPage() {
  const cachedWorkflows = peekApiReadCache<{ workflows: WorkflowDefinition[] }>("/api/workflows");
  const cachedHistory = peekApiReadCache<{ history: WorkflowHistoryItem[] }>("/api/workflows/history?limit=15");
  const [workflows, setWorkflows] = useState<WorkflowDefinition[]>(cachedWorkflows?.workflows || []);
  const [history, setHistory] = useState<WorkflowHistoryItem[]>(cachedHistory?.history || []);
  const [loading, setLoading] = useState(!(cachedWorkflows || cachedHistory));
  const [error, setError] = useState("");
  const [editorOpen, setEditorOpen] = useState(false);
  const [editorWorkflowId, setEditorWorkflowId] = useState<string | null>(null);
  const [editorName, setEditorName] = useState("");
  const [editorSteps, setEditorSteps] = useState<WorkflowStepDraft[]>([]);
  const [editorError, setEditorError] = useState("");
  const [saving, setSaving] = useState(false);
  const [runWorkflow, setRunWorkflow] = useState<WorkflowDefinition | null>(null);
  const [runTarget, setRunTarget] = useState("");
  const [runVariables, setRunVariables] = useState("{}");
  const [runAuth, setRunAuth] = useState("{}");
  const [runAuthorized, setRunAuthorized] = useState(false);
  const [allowPrivateTarget, setAllowPrivateTarget] = useState(false);
  const [startingRun, setStartingRun] = useState(false);
  const [runError, setRunError] = useState("");
  const [activeRunScanId, setActiveRunScanId] = useState("");
  const [liveProgress, setLiveProgress] = useState<WorkflowProgress | null>(null);
  const [socketConnected, setSocketConnected] = useState(false);

  const refresh = async () => {
    setError("");
    try {
      const [workflowResult, historyResult] = await Promise.all([
        api.workflows(),
        api.workflowHistory(),
      ]);
      setWorkflows(workflowResult.workflows);
      setHistory(historyResult.history);
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not load workflows.");
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void refresh();
  }, []);

  useEffect(() => {
    if (!activeRunScanId) return;
    const socket = connectProgress(event => {
      if (event.scan_id !== activeRunScanId) return;
      if (event.type === "workflow") setLiveProgress(event);
      void api.workflowHistory().then(result => setHistory(result.history)).catch(reason => {
        setError(reason instanceof Error ? reason.message : "Could not refresh workflow execution history.");
      });
    }, setSocketConnected);
    return () => {
      socket?.disconnect();
      setSocketConnected(false);
    };
  }, [activeRunScanId]);

  const openCreate = () => {
    setEditorWorkflowId(null);
    setEditorName(DEFAULT_WORKFLOW_NAME);
    setEditorSteps([newWorkflowStep(DEFAULT_WORKFLOW_STEP_NAME)]);
    setEditorError("");
    setEditorOpen(true);
  };

  const openEdit = (workflow: WorkflowDefinition) => {
    setEditorWorkflowId(workflow.workflow_id);
    setEditorName(workflow.name);
    setEditorSteps(workflow.steps.map(workflowStepDraft));
    setEditorError("");
    setEditorOpen(true);
  };

  const updateStep = (index: number, updates: Partial<WorkflowStepDraft>) => {
    setEditorError("");
    setEditorSteps(current => current.map((step, stepIndex) =>
      stepIndex === index ? { ...step, ...updates } : step,
    ));
  };

  const saveWorkflow = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    setEditorError("");
    const requiredFieldError = getWorkflowRequiredFieldError(editorName, editorSteps);
    if (requiredFieldError) {
      setEditorError(requiredFieldError);
      return;
    }
    const normalized = normalizeWorkflowRequiredFields(editorName, editorSteps);
    setError("");
    setSaving(true);
    try {
      const steps: WorkflowStep[] = normalized.steps.map((step, index) => {
        const headers = parseWorkflowJsonField(step.headers, `Step ${index + 1} headers`);
        const body = step.body.trim() ? (() => {
          try {
            return { json: JSON.parse(step.body) as unknown };
          } catch {
            return { body: step.body, body_format: "form" as const };
          }
        })() : {};
        const extract = parseWorkflowJsonField(step.extract, `Step ${index + 1} extraction rules`);
        const assertions = parseWorkflowJsonField(step.assertions, `Step ${index + 1} assertions`);
        if (headers !== undefined && (!headers || typeof headers !== "object" || Array.isArray(headers))) {
          throw new Error(`Step ${index + 1} headers must be a JSON object.`);
        }
        if (extract !== undefined && (!extract || typeof extract !== "object" || Array.isArray(extract))) {
          throw new Error(`Step ${index + 1} extraction rules must be a JSON object.`);
        }
        if (assertions !== undefined && !Array.isArray(assertions)) {
          throw new Error(`Step ${index + 1} assertions must be a JSON array.`);
        }
        return {
          name: step.name,
          method: step.method,
          url: step.url,
          ...(headers ? { headers: headers as Record<string, unknown> } : {}),
          ...body,
          ...(extract ? { extract: extract as Record<string, unknown> } : {}),
          ...(assertions ? { assertions: assertions as Array<Record<string, unknown>> } : {}),
          ...(step.safe ? { safe: true } : {}),
        };
      });
      const payload = { type: "sequence" as const, name: normalized.name, continue_on_error: false, steps };
      if (editorWorkflowId) await api.updateWorkflow(editorWorkflowId, payload);
      else await api.createWorkflow(payload);
      setEditorOpen(false);
      await refresh();
    } catch (reason) {
      setEditorError(reason instanceof Error ? reason.message : "Could not save the workflow.");
    } finally {
      setSaving(false);
    }
  };

  const duplicateWorkflow = async (workflow: WorkflowDefinition) => {
    setError("");
    try {
      await api.createWorkflow({
        type: "sequence",
        name: `${workflow.name} copy`,
        continue_on_error: workflow.continue_on_error || false,
        steps: workflow.steps,
      });
      await refresh();
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not duplicate the workflow.");
    }
  };

  const deleteWorkflow = async (workflow: WorkflowDefinition) => {
    if (!window.confirm(`Delete "${workflow.name}"? Existing execution history will remain.`)) return;
    setError("");
    try {
      await api.deleteWorkflow(workflow.workflow_id);
      await refresh();
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not delete the workflow.");
    }
  };

  const beginRun = (workflow: WorkflowDefinition) => {
    setRunWorkflow(workflow);
    setRunTarget("");
    setRunVariables("{}");
    setRunAuth("{}");
    setRunAuthorized(false);
    setAllowPrivateTarget(false);
    setRunError("");
  };

  const startWorkflowRun = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    setRunError("");
    if (!isValidScanTarget(runTarget, "url")) {
      setRunError("Enter a valid HTTP or HTTPS target URL.");
      return;
    }
    if (!runAuthorized) {
      setRunError("Confirm that you are authorized to assess this target.");
      return;
    }
    setStartingRun(true);
    try {
      const variables = parseWorkflowJsonField(runVariables, "Workflow variables");
      const auth = parseWorkflowJsonField(runAuth, "Authentication configuration");
      if (!variables || typeof variables !== "object" || Array.isArray(variables)) {
        throw new Error("Workflow variables must be a JSON object.");
      }
      if (!auth || typeof auth !== "object" || Array.isArray(auth)) {
        throw new Error("Authentication configuration must be a JSON object.");
      }
      const result = await api.runWorkflow(runWorkflow!.workflow_id, {
        url: normalizeScanTarget(runTarget, "url"),
        depth: 1,
        timeout: 10,
        safety_mode: allowPrivateTarget ? "lab" : "safe",
        allow_private_targets: allowPrivateTarget,
        profile: "quick",
        workflow_variables: variables as Record<string, unknown>,
        ...(Object.keys(auth).length ? { auth: auth as Record<string, unknown> } : {}),
      });
      setActiveRunScanId(result.scan_id);
      setLiveProgress(null);
      setRunWorkflow(null);
      await refresh();
    } catch (reason) {
      setRunError(reason instanceof Error ? reason.message : "The backend could not start this workflow.");
    } finally {
      setStartingRun(false);
    }
  };

  const workflowRuns = (workflowId: string) =>
    history.filter(item => item.workflow_id === workflowId);
  const durationLabel = (run: WorkflowHistoryItem) => {
    if (!run.started_at || !run.completed_at) return run.status === "running" || run.status === "queued" ? "In progress" : "—";
    const seconds = Math.max(0, Math.round((Date.parse(run.completed_at) - Date.parse(run.started_at)) / 1000));
    if (!Number.isFinite(seconds)) return "—";
    return seconds >= 60 ? `${Math.floor(seconds / 60)}m ${seconds % 60}s` : `${seconds}s`;
  };
  const statusTone = (status: string): "success" | "warning" | "info" | "neutral" =>
    status === "completed" ? "success" : status === "failed" ? "warning" : status === "running" ? "info" : "neutral";
  const activeHistory = history.find(item => item.scan_id === activeRunScanId);

  return <div className="workflow-center">
    <div className="page-heading">
      <div>
        <div className="eyebrow">SEQUENCE AUTOMATION</div>
        <div className="page-title">Workflows</div>
        <div className="page-subtitle">Compose authorized API sequences and run them through the existing scanner pipeline.</div>
      </div>
      <button className="button button-primary" type="button" onClick={openCreate}><Icon name="plus" size={15}/> Create workflow</button>
    </div>
    {error && <ApiMessage>{error}</ApiMessage>}
    {activeRunScanId && <section className="workflow-live-run">
      <div className={`workflow-live-indicator ${activeHistory?.status === "completed" ? "is-complete" : activeHistory?.status === "failed" ? "is-failed" : ""}`}><i/><span>{activeHistory?.status || "started"}</span></div>
      <div><strong>{activeHistory?.workflow_name || "Workflow run"}</strong><small>{activeHistory?.target || "Target details load with execution history"}</small></div>
      <div className="workflow-live-step">
        <span>{liveProgress?.workflow_step_index && liveProgress.workflow_step_total
          ? `Step ${liveProgress.workflow_step_index}/${liveProgress.workflow_step_total}`
          : activeHistory?.workflow_status || activeHistory?.status || "queued"}</span>
        <strong>{liveProgress?.message || activeHistory?.workflow_progress?.message || (socketConnected ? "Waiting for scanner event…" : "Connecting to scanner progress…")}</strong>
      </div>
      <small className="workflow-live-link">REAL SOCKET.IO EVENTS · SCAN {activeRunScanId.slice(0, 8)}</small>
    </section>}
    <section className="workflow-catalog">
      <header className="workflow-section-head">
        <div><span>YOUR LIBRARY</span><h2>Saved workflows</h2></div>
        <small>{workflows.length} workflow{workflows.length === 1 ? "" : "s"}</small>
      </header>
      {loading ? <p className="workflow-empty">Loading saved workflows…</p> : workflows.length ? <div className="workflow-list">
        {workflows.map(workflow => {
          const runs = workflowRuns(workflow.workflow_id);
          const lastRun = runs[0];
          const lastStepCount = lastRun?.workflow_results?.[0]?.steps;
          return <article className="workflow-card" key={workflow.workflow_id}>
            <div className="workflow-card-top">
              <div className="workflow-card-icon"><Icon name="route" size={20}/></div>
              <div className="workflow-card-title"><h3>{workflow.name}</h3><span>API SEQUENCE <i/> {lastRun?.workflow_status || "READY"}</span></div>
              <div className="workflow-card-actions">
                <button type="button" onClick={() => openEdit(workflow)}>Edit</button>
                <button type="button" onClick={() => beginRun(workflow)}>Run</button>
                <button type="button" onClick={() => void duplicateWorkflow(workflow)}>Duplicate</button>
                <button type="button" onClick={() => void deleteWorkflow(workflow)}>Delete</button>
              </div>
            </div>
            <div className="workflow-step-strip">{workflow.steps.map((step, index) => <div key={`${step.name}-${index}`}>
              <small>{String(index + 1).padStart(2, "0")}</small><strong>{step.name}</strong><span>{step.method} · {step.url}</span>
            </div>)}</div>
            <div className="workflow-card-summary">
              <div><span>STATUS</span><strong><Status tone={lastRun ? statusTone(lastRun.workflow_status) : "neutral"}>{lastRun?.workflow_status || "Ready"}</Status></strong></div>
              <div><span>STEPS</span><strong>{workflow.steps.length}</strong></div>
              <div><span>LAST DURATION</span><strong>{lastRun ? durationLabel(lastRun) : "—"}</strong></div>
              <div><span>FINDINGS</span><strong>{lastRun?.total_vulnerabilities ?? "—"}</strong></div>
              <div><span>RESULT</span><strong>{lastRun?.error || (Array.isArray(lastStepCount) ? `${lastStepCount.length} recorded steps` : lastRun ? lastRun.workflow_status : "Not run yet")}</strong></div>
            </div>
          </article>;
        })}
      </div> : <div className="workflow-empty"><Icon name="route" size={25}/><strong>No saved workflows yet</strong><span>Create an API sequence using only HTTP methods and relative paths supported by the current sequence runner.</span><button className="button button-secondary" type="button" onClick={openCreate}>Create your first workflow</button></div>}
    </section>
    <section className="workflow-history">
      <header className="workflow-section-head">
        <div><span>EXECUTION HISTORY</span><h2>Recent runs</h2></div>
        <button type="button" onClick={() => void refresh()}>Refresh <Icon name="activity" size={14}/></button>
      </header>
      {history.length ? <div className="workflow-history-table">
        <div className="workflow-history-row workflow-history-head"><span>WORKFLOW</span><span>TARGET</span><span>STATUS</span><span>STEPS</span><span>DURATION</span><span>FINDINGS</span><span>RESULT</span></div>
        {history.map(run => {
          const resultSteps = run.workflow_results?.[0]?.steps;
          const stepCount = Array.isArray(resultSteps)
            ? resultSteps.length
            : run.workflow_progress?.workflow_step_total || "—";
          return <div className="workflow-history-row" key={run.scan_id}>
            <strong>{run.workflow_name}</strong>
            <span title={run.target}>{run.target || "—"}</span>
            <span><Status tone={statusTone(run.workflow_status || run.status)}>{run.workflow_status || run.status}</Status></span>
            <span>{stepCount}</span>
            <span>{durationLabel(run)}</span>
            <span>{run.total_vulnerabilities ?? "—"}</span>
            <span>{run.error || run.workflow_progress?.workflow_step_status || run.workflow_status || "—"}</span>
          </div>;
        })}
      </div> : <p className="workflow-empty">Execution history appears here after a saved workflow is run.</p>}
    </section>

    {editorOpen && <div className="workflow-modal-backdrop" role="presentation">
      <form className="workflow-modal workflow-editor" role="dialog" aria-modal="true" aria-labelledby="workflow-editor-title" noValidate onSubmit={saveWorkflow}>
        <header><div><span>EXISTING SEQUENCE RUNNER</span><h2 id="workflow-editor-title">{editorWorkflowId ? "Edit workflow" : "Create workflow"}</h2></div><button type="button" aria-label="Close editor" onClick={() => setEditorOpen(false)}>×</button></header>
        <div className="workflow-modal-body">
          <label className="workflow-field"><span>Workflow name</span><input maxLength={120} aria-invalid={Boolean(editorError && !editorName.trim())} aria-describedby={editorError && !editorName.trim() ? "workflow-editor-error" : undefined} value={editorName} onChange={event => { setEditorName(event.target.value); setEditorError(""); }}/></label>
          <div className="workflow-builder-note">Each step is a same-origin HTTP request. Cookies are maintained by the existing request session; use <code>{"{{variable}}"}</code> placeholders and extraction rules for response tokens. Use runtime variables for credentials rather than saving secrets.</div>
          {editorSteps.map((step, index) => <section className="workflow-step-editor" key={index}>
            <div className="workflow-step-editor-head"><strong>STEP {index + 1}</strong><button type="button" disabled={editorSteps.length === 1} onClick={() => setEditorSteps(current => current.filter((_, stepIndex) => stepIndex !== index))}>Remove</button></div>
            <div className="workflow-step-fields">
              <label><span>Step name</span><input aria-invalid={Boolean(editorError && !step.name.trim())} value={step.name} onChange={event => updateStep(index, { name: event.target.value })}/></label>
              <label><span>Method</span><select value={step.method} onChange={event => updateStep(index, { method: event.target.value as WorkflowStep["method"] })}>{["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"].map(method => <option key={method}>{method}</option>)}</select></label>
              <label className="workflow-step-path"><span>Relative URL path</span><input aria-invalid={Boolean(editorError && !step.url.trim())} value={step.url} onChange={event => updateStep(index, { url: event.target.value })} placeholder="/login"/></label>
              <label><span>Headers · JSON object</span><textarea value={step.headers} onChange={event => updateStep(index, { headers: event.target.value })} placeholder={'{\n  "Authorization": "Bearer {{token}}"\n}'}/></label>
              <label><span>Request body · JSON or text</span><textarea value={step.body} onChange={event => updateStep(index, { body: event.target.value })} placeholder={'{\n  "username": "{{username}}",\n  "password": "{{password}}"\n}'}/></label>
              <label><span>Extract response values · JSON</span><textarea value={step.extract} onChange={event => updateStep(index, { extract: event.target.value })} placeholder={'{\n  "token": "$.access_token"\n}'}/></label>
              <label><span>Assertions · JSON array</span><textarea value={step.assertions} onChange={event => updateStep(index, { assertions: event.target.value })} placeholder={'[\n  { "status_code": 200 }\n]'}/></label>
            </div>
            {["PUT", "PATCH", "DELETE"].includes(step.method) && <label className="workflow-safe-step"><input type="checkbox" checked={step.safe} onChange={event => updateStep(index, { safe: event.target.checked })}/><span>Step is explicitly safe/disposable for safe-mode execution</span></label>}
          </section>)}
          <button className="button button-secondary workflow-add-step" type="button" disabled={editorSteps.length >= 30} onClick={() => setEditorSteps(current => [...current, newWorkflowStep()])}><Icon name="plus" size={14}/> Add request step</button>
        </div>
        {editorError && <p className="workflow-modal-error" id="workflow-editor-error" role="alert">{editorError}</p>}
        <footer><button className="button button-secondary" type="button" onClick={() => setEditorOpen(false)}>Cancel</button><button className="button button-primary" type="submit" disabled={saving}>{saving ? "Saving…" : "Save workflow"}</button></footer>
      </form>
    </div>}

    {runWorkflow && <div className="workflow-modal-backdrop" role="presentation">
      <form className="workflow-modal workflow-run-modal" role="dialog" aria-modal="true" aria-labelledby="workflow-run-title" onSubmit={startWorkflowRun}>
        <header><div><span>RUN THROUGH EXISTING DAST PIPELINE</span><h2 id="workflow-run-title">{runWorkflow.name}</h2></div><button type="button" aria-label="Close run dialog" onClick={() => setRunWorkflow(null)}>×</button></header>
        <div className="workflow-modal-body">
          <label className="workflow-field"><span>Authorized target origin</span><input required value={runTarget} onChange={event => setRunTarget(event.target.value)} placeholder="https://authorized.example"/></label>
          <div className="workflow-run-steps">{runWorkflow.steps.map((step, index) => <div key={`${step.name}-${index}`}><small>{index + 1}</small><strong>{step.name}</strong><span>{step.method} {step.url}</span></div>)}</div>
          <label className="workflow-field"><span>Runtime variables · JSON object</span><textarea value={runVariables} onChange={event => setRunVariables(event.target.value)} placeholder='{"username":"…","password":"…"}'/></label>
          <label className="workflow-field"><span>Existing scanner authentication configuration · JSON object (optional)</span><textarea value={runAuth} onChange={event => setRunAuth(event.target.value)} placeholder="{}"/></label>
          <label className="workflow-authorization"><input type="checkbox" checked={runAuthorized} onChange={event => setRunAuthorized(event.target.checked)}/><span>I am authorized to assess this target and the configured endpoints.</span></label>
          <label className="workflow-authorization workflow-lab-authorization"><input type="checkbox" checked={allowPrivateTarget} onChange={event => setAllowPrivateTarget(event.target.checked)}/><span>Use lab mode for an explicitly authorized local/private target.</span></label>
          <p className="workflow-safety-note">Run starts the regular scanner. The API sequence runner enforces target policy, same-origin scope, SSRF checks and redirect validation; private targets require the explicit lab-mode option.</p>
        </div>
        {runError && <p className="workflow-modal-error" role="alert">{runError}</p>}
        <footer><button className="button button-secondary" type="button" onClick={() => setRunWorkflow(null)}>Cancel</button><button className="button button-primary" type="submit" disabled={startingRun}>{startingRun ? "Starting…" : "Run workflow"}</button></footer>
      </form>
    </div>}
  </div>;
}

function ThreatMapPage() {
  const cachedThreatMap = peekApiReadCache<ThreatMapData>("/api/threat-map?days=30");
  const [data, setData] = useState<ThreatMapData | null>(cachedThreatMap);
  const [selectedId, setSelectedId] = useState("");
  const [days, setDays] = useState("30");
  const [severity, setSeverity] = useState("");
  const [targetQuery, setTargetQuery] = useState("");
  const [appliedTarget, setAppliedTarget] = useState("");
  const [loading, setLoading] = useState(!cachedThreatMap);
  const [error, setError] = useState("");
  const [refreshCount, setRefreshCount] = useState(0);

  useEffect(() => {
    let mounted = true;
    setLoading(true);
    setError("");
    api.threatMap({
      days: days === "all" ? undefined : Number(days),
      severity: severity || undefined,
      target: appliedTarget || undefined,
    }).then(result => {
      if (mounted) {
        setData(result);
        setSelectedId(current => {
          const nodes = [
            ...result.targets,
            ...result.hosts,
            ...result.services,
            ...result.endpoints,
            ...result.findings,
          ];
          return nodes.some(node => node.id === current)
            ? current
            : result.findings[0]?.id || result.endpoints[0]?.id || result.targets[0]?.id || "";
        });
      }
    }).catch(reason => {
      if (mounted) setError(reason instanceof Error ? reason.message : "Could not load the threat map.");
    }).finally(() => {
      if (mounted) setLoading(false);
    });
    return () => { mounted = false; };
  }, [days, severity, appliedTarget, refreshCount]);

  const [showAllNodes, setShowAllNodes] = useState(false);
  const maxNodesPerColumn = showAllNodes ? Infinity : 50;
  const rawColumns: { title: string; nodes: ThreatMapData["targets"] }[] = [
    { title: "TARGET", nodes: data?.targets || [] },
    { title: "DOMAIN", nodes: (data?.hosts || []).filter(node => node.type === "domain") },
    { title: "IP / HOST", nodes: (data?.hosts || []).filter(node => node.type === "host") },
    { title: "SERVICE", nodes: data?.services || [] },
    { title: "ENDPOINT", nodes: data?.endpoints || [] },
    { title: "FINDING", nodes: data?.findings || [] },
  ];
  const hasTruncatedColumns = rawColumns.some(column => column.nodes.length > maxNodesPerColumn);
  const columns = rawColumns.map(column => ({
    ...column,
    nodes: column.nodes.slice(0, maxNodesPerColumn),
  }));
  const positions = new Map<string, { x: number; y: number }>();
  columns.forEach((column, columnIndex) => {
    column.nodes.forEach((node, rowIndex) => {
      positions.set(node.id, { x: 8 + columnIndex * 196, y: 48 + rowIndex * 88 });
    });
  });
  const visibleRelationships = (data?.relationships || []).filter(
    relationship => positions.has(relationship.source) && positions.has(relationship.target),
  );
  const selectedNode = columns.flatMap(column => column.nodes).find(node => node.id === selectedId);
  const selectedRelationships = (data?.relationships || []).filter(
    relationship => relationship.source === selectedId || relationship.target === selectedId,
  );
  const selectedSeverityText = fieldText(selectedNode?.severity).toLowerCase();
  const selectedSeverity = selectedSeverityText === "critical" ? "Critical"
    : selectedSeverityText === "high" ? "High"
      : selectedSeverityText === "medium" ? "Medium"
        : selectedSeverityText === "low" ? "Low"
          : undefined;
  const graphHeight = 132 + Math.max(1, ...columns.map(column => column.nodes.length)) * 88;
  const severityCounts = (data?.findings || []).reduce<Record<string, number>>((counts, finding) => {
    const level = fieldText(finding.severity).toLowerCase() || "unknown";
    counts[level] = (counts[level] || 0) + 1;
    return counts;
  }, {});
  const handleFilterSubmit = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    setAppliedTarget(targetQuery.trim());
  };

  return <div className="threat-map-page">
    <div className="page-heading">
      <div><div className="eyebrow">EXPOSURE RELATIONSHIPS</div><div className="page-title">Threat Map</div><div className="page-subtitle">Explore backend-observed links from scanned targets to their findings.</div></div>
      <div className="heading-actions">
        {hasTruncatedColumns && <Button onClick={() => setShowAllNodes(value => !value)}>{showAllNodes ? "Compact view (50/col)" : "Show all nodes"}</Button>}
        <Button icon="scan" onClick={() => { clearApiReadCache(); setRefreshCount(count => count + 1); }} disabled={loading}>{loading ? "Loading…" : "Refresh map"}</Button>
      </div>
    </div>
    <form className="threat-map-filters" onSubmit={handleFilterSubmit}>
      <label><span>TIME WINDOW</span><select value={days} onChange={event => setDays(event.target.value)}><option value="7">Last 7 days</option><option value="30">Last 30 days</option><option value="90">Last 90 days</option><option value="all">All time</option></select></label>
      <label><span>SEVERITY</span><select value={severity} onChange={event => setSeverity(event.target.value)}><option value="">All severities</option>{["critical", "high", "medium", "low", "informational", "not_assessed"].map(level => <option key={level} value={level}>{level.replace("_", " ")}</option>)}</select></label>
      <label className="threat-map-target-filter"><span>TARGET CONTAINS</span><input value={targetQuery} onChange={event => setTargetQuery(event.target.value)} placeholder="Search target or domain"/></label>
      <Button variant="primary" icon="filter">Apply filters</Button>
    </form>
    {error && <ApiMessage>{error}</ApiMessage>}
    {loading && !data && !error && <ApiMessage tone="neutral">Loading observed target relationships…</ApiMessage>}
    <div className="threat-map-stats">
      <div><span>SCANNED TARGETS</span><strong>{data?.targets.length ?? "—"}</strong></div>
      <div><span>OBSERVED HOSTS</span><strong>{data?.hosts.length ?? "—"}</strong></div>
      <div><span>EXPOSED ENDPOINTS</span><strong>{data?.endpoints.length ?? "—"}</strong></div>
      <div><span>LINKED FINDINGS</span><strong className="threat-map-stat-alert">{data?.count ?? "—"}</strong></div>
      <div><span>CRITICAL / HIGH</span><strong className="threat-map-stat-alert">{(severityCounts.critical || 0) + (severityCounts.high || 0)}</strong></div>
    </div>
    <div className="threat-map-workspace">
      <section className="threat-map-graph-panel">
        <header className="threat-map-panel-head"><div><span>OBSERVED ATTACK SURFACE</span><strong>Target-to-finding relationships</strong></div><small>{data?.scan_count ?? 0} scans · {data?.relationships.length ?? 0} links</small></header>
        {data && !data.targets.length ? <div className="threat-map-empty"><Icon name="globe" size={24}/><strong>No threat-map data for these filters</strong><span>Run a scan or adjust the time window and filters.</span></div> : <div className="threat-map-scroll">
          <div className="threat-map-canvas" style={{ width: 8 + columns.length * 196, height: graphHeight }}>
            <svg className="threat-map-links" viewBox={`0 0 ${8 + columns.length * 196} ${graphHeight}`} aria-hidden="true">
              {visibleRelationships.map((relationship, index) => {
                const source = positions.get(relationship.source)!;
                const target = positions.get(relationship.target)!;
                const startX = source.x + 180;
                const endX = target.x;
                const middle = (startX + endX) / 2;
                const active = relationship.source === selectedId || relationship.target === selectedId;
                return <path key={`${relationship.source}-${relationship.target}-${index}`} className={active ? "active" : ""} d={`M ${startX} ${source.y + 31} C ${middle} ${source.y + 31}, ${middle} ${target.y + 31}, ${endX} ${target.y + 31}`} />;
              })}
            </svg>
            {columns.map((column, columnIndex) => <div className="threat-map-graph-column" key={column.title} style={{ left: 8 + columnIndex * 196 }}>
              <div className="threat-map-column-title"><i>0{columnIndex + 1}</i>{column.title}</div>
              {column.nodes.map((node, rowIndex) => <button
                className={`threat-map-graph-node ${node.type === "finding" ? `node-${fieldText(node.severity).toLowerCase()}` : ""} ${node.id === selectedId ? "selected" : ""}`}
                style={{ top: 48 + rowIndex * 88 }}
                key={node.id}
                onClick={() => setSelectedId(node.id)}
                title={node.label}
              >
                <span>{node.type === "finding" ? fieldText(node.severity).toUpperCase() || "FINDING" : node.type.toUpperCase()}</span>
                <strong>{node.label}</strong>
                <small>{node.value || node.url || node.scan_id || node.id}</small>
              </button>)}
            </div>)}
          </div>
        </div>}
        <footer className="threat-map-legend"><span><i className="legend-target"/>Asset relationship</span><span><i className="legend-finding"/>Finding link</span><span><i className="legend-selected"/>Selected node</span><small>Connections reflect scanner evidence; no unobserved paths are inferred.</small></footer>
      </section>
      <aside className="threat-map-inspector">
        <header className="threat-map-panel-head"><div><span>NODE INSPECTOR</span><strong>Selected evidence</strong></div>{selectedNode && <small>{selectedRelationships.length} links</small>}</header>
        {selectedNode ? <div className="threat-map-inspector-content">
          <div className={`threat-map-inspector-type ${selectedNode.type === "finding" ? `node-${fieldText(selectedNode.severity).toLowerCase()}` : ""}`}><Icon name={selectedNode.type === "finding" ? "bug" : selectedNode.type === "service" ? "server" : "globe"} size={17}/>{selectedNode.type}</div>
          <h2>{selectedNode.label}</h2>
          {selectedSeverity && <Severity level={selectedSeverity}/>}
          <dl>
            <div><dt>VALUE</dt><dd>{selectedNode.value || selectedNode.url || "Not provided"}</dd></div>
            {selectedNode.risk_score !== undefined && <div><dt>RISK SCORE</dt><dd>{selectedNode.risk_score}</dd></div>}
            {selectedNode.scan_id && <div><dt>SCAN ID</dt><dd>{selectedNode.scan_id}</dd></div>}
            {selectedNode.url && <div><dt>ENDPOINT URL</dt><dd>{selectedNode.url}</dd></div>}
          </dl>
          <div className="threat-map-connection-list"><span>DIRECT RELATIONSHIPS</span>
            {selectedRelationships.length ? selectedRelationships.slice(0, 8).map((relationship, index) => {
              const connectedId = relationship.source === selectedId ? relationship.target : relationship.source;
              const connectedNode = columns.flatMap(column => column.nodes).find(node => node.id === connectedId);
              return <div key={`${connectedId}-${index}`}><i/>{relationship.label || relationship.type}<strong>{connectedNode?.label || connectedId}</strong></div>;
            }) : <p>No direct relationships are reported for this node.</p>}
          </div>
        </div> : <div className="threat-map-empty threat-map-inspector-empty"><Icon name="globe" size={22}/><span>Select a node to inspect its evidence and links.</span></div>}
      </aside>
    </div>
  </div>;
}

function CompliancePage({
  initialScanId,
  onSelectFinding,
  navigate,
}: {
  initialScanId: string | null;
  onSelectFinding: (finding: FindingRecord) => void;
  navigate: (page: string) => void;
}) {
  const cachedReports = peekApiReadCache<{ scans: ScanStatus[] }>("/api/reports/recent?limit=100");
  const cachedCompleted = (cachedReports?.scans || []).filter(scan => scan.status.toLowerCase() === "completed");
  const resolvedInitialScanId = initialScanId || cachedCompleted[0]?.scan_id || "";
  const cachedCompliance = resolvedInitialScanId
    ? peekApiReadCache<ComplianceReport>(`/api/scan/${encodeURIComponent(resolvedInitialScanId)}/compliance`)
    : null;
  const [scans, setScans] = useState<ScanStatus[]>(cachedCompleted);
  const [scanId, setScanId] = useState(resolvedInitialScanId);
  const [report, setReport] = useState<ComplianceReport | null>(cachedCompliance);
  const [scansLoading, setScansLoading] = useState(!cachedReports);
  const [scansError, setScansError] = useState("");
  const [selectedFrameworkId, setSelectedFrameworkId] = useState("owasp_top_10_2021");
  const [controlFilter, setControlFilter] = useState("");
  const [statusFilter, setStatusFilter] = useState("");
  const [severityFilter, setSeverityFilter] = useState("");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");

  useEffect(() => {
    let mounted = true;
    setScansLoading(true);
    setScansError("");
    const loadScans = async () => {
      try {
        const result = await api.recentReports(100);
        let completed = (result.scans || []).filter(scan => scan.status.toLowerCase() === "completed");
        if (initialScanId && !completed.some(scan => scan.scan_id === initialScanId)) {
          try {
            const selected = await api.scan(initialScanId);
            if (selected.status.toLowerCase() === "completed") {
              completed = [selected, ...completed];
            }
          } catch (reason) {
            if (mounted) {
              setScansError(reason instanceof Error ? reason.message : "Could not verify the selected scan.");
            }
          }
        }
        if (!mounted) return;
        setScans(completed);
        setScanId(current => {
          const preferred = initialScanId || current;
          return completed.some(scan => scan.scan_id === preferred)
            ? preferred
            : completed[0]?.scan_id || "";
        });
      } catch (reason) {
        if (mounted) {
          setScansError(reason instanceof Error ? reason.message : "Could not load available scans.");
        }
      } finally {
        if (mounted) setScansLoading(false);
      }
    };
    void loadScans();
    return () => { mounted = false; };
  }, [initialScanId]);

  useEffect(() => {
    if (!scanId) {
      setReport(null);
      return;
    }
    const cached = peekApiReadCache<ComplianceReport>(`/api/scan/${encodeURIComponent(scanId)}/compliance`);
    let mounted = true;
    setLoading(!cached);
    setError("");
    if (cached) setReport(cached);
    else setReport(null);
    api.scanCompliance(scanId).then(result => {
      if (mounted) setReport(result);
    }).catch(reason => {
      if (mounted) setError(reason instanceof Error ? reason.message : "Could not load compliance results.");
    }).finally(() => {
      if (mounted) setLoading(false);
    });
    return () => { mounted = false; };
  }, [scanId]);

  const selectedFramework: ComplianceFramework | undefined = report?.frameworks.find(
    framework => framework.id === selectedFrameworkId,
  ) || report?.frameworks[0];
  const controls: ComplianceControl[] = selectedFramework?.controls || [];
  const filteredControls = controls.filter(control =>
    (!controlFilter || control.control_id === controlFilter)
    && (!statusFilter || control.status === statusFilter),
  );
  const rows = filteredControls.flatMap(control => {
    const matchingFindings = control.affected_findings.filter(finding =>
      !severityFilter || finding.severity.toLowerCase() === severityFilter,
    );
    if (matchingFindings.length) {
      return matchingFindings.map(finding => ({ control, finding }));
    }
    if (!control.affected_findings.length && !severityFilter) {
      return [{ control, finding: null as ComplianceAffectedFinding | null }];
    }
    return [];
  });
  const statusTone = (status: string): "success" | "warning" | "info" =>
    status === "PASS" ? "success"
      : status === "FAIL" || status === "PARTIAL" || status === "POTENTIAL_CONTROL_GAP" || status === "PARTIAL_ASSESSMENT" ? "warning"
        : "info";
  const formatComplianceStatus = (status: string): string =>
    status.replace(/_/g, " ").toLowerCase().replace(/\b\w/g, letter => letter.toUpperCase());
  const potentialGaps = selectedFramework?.potential_control_gaps
    ?? controls.filter(control => control.status === "POTENTIAL_CONTROL_GAP").length;
  const openFinding = (finding: ComplianceAffectedFinding) => {
    onSelectFinding({
      finding_id: finding.finding_id,
      fingerprint: finding.fingerprint,
      title: finding.title,
      severity: finding.severity,
      cwe: finding.cwe,
      owasp_category: finding.owasp,
      target_url: finding.url,
      url: finding.url,
      evidence: finding.evidence,
      discovery_evidence: finding.evidence,
      remediation: finding.remediation,
      scan_id: report?.scan_id,
    });
    navigate("Finding Detail");
  };

  return <div className="compliance-page">
    <div className="page-heading">
      <div><div className="eyebrow">DETERMINISTIC ASSESSMENT</div><div className="page-title">Compliance Center</div><div className="page-subtitle">Framework mappings derived from normalized Sentinal findings and evidence.</div></div>
    </div>
    <div className="compliance-filters">
      <label><span>SCAN</span><select aria-label="Filter by scan" value={scanId} onChange={event => {
        setScanId(event.target.value);
        setControlFilter("");
        setStatusFilter("");
        setSeverityFilter("");
      }}>
        <option value="">Select a completed scan</option>
        {scans.map(scan => <option key={scan.scan_id} value={scan.scan_id}>{scan.target || scan.scan_id} · completed</option>)}
      </select></label>
      <label><span>FRAMEWORK</span><select aria-label="Filter by framework" value={selectedFramework?.id || selectedFrameworkId} onChange={event => { setSelectedFrameworkId(event.target.value); setControlFilter(""); }}>
        {(report?.frameworks || []).map(framework => <option key={framework.id} value={framework.id}>{framework.name}{framework.mapping_status === "PARTIAL_IMPLEMENTATION" ? " · LIMITED MAPPING" : framework.mapping_status === "NOT_IMPLEMENTED" ? " · NOT IMPLEMENTED" : ""}</option>)}
      </select></label>
      <label><span>CONTROL</span><select aria-label="Filter by control" value={controlFilter} onChange={event => setControlFilter(event.target.value)}>
        <option value="">All controls</option>
        {controls.map(control => <option key={control.control_id} value={control.control_id}>{control.control}</option>)}
      </select></label>
      <label><span>STATUS</span><select aria-label="Filter by compliance status" value={statusFilter} onChange={event => setStatusFilter(event.target.value)}>
        <option value="">All statuses</option>{["PASS", "FAIL", "PARTIAL", "POTENTIAL_CONTROL_GAP", "PARTIAL_ASSESSMENT", "NOT_ASSESSED"].map(status => <option key={status} value={status}>{formatComplianceStatus(status)}</option>)}
      </select></label>
      <label><span>SEVERITY</span><select aria-label="Filter by finding severity" value={severityFilter} onChange={event => setSeverityFilter(event.target.value)}>
        <option value="">All severities</option>{["critical", "high", "medium", "low", "informational", "not_assessed"].map(severity => <option key={severity} value={severity}>{severity.replace("_", " ")}</option>)}
      </select></label>
    </div>
    {scansError && <ApiMessage>{scansError}</ApiMessage>}
    {scansLoading && !scans.length && <ApiMessage tone="neutral">Loading completed scans…</ApiMessage>}
    {error && <ApiMessage>{error}</ApiMessage>}
    {!scansLoading && !scanId && !error && <ApiMessage tone="neutral">{scans.length ? "Select a completed scan to view evidence-backed compliance results." : "No completed scans are available yet. Complete a scan to assess its findings."}</ApiMessage>}
    {loading && !report && <ApiMessage tone="neutral">Loading deterministic compliance assessment…</ApiMessage>}
    {report && selectedFramework && <>
      <div className="compliance-scan-context"><span>SCAN TARGET</span><strong>{report.target || "Target unavailable"}</strong><code>{report.scan_id}</code></div>
      <section className="compliance-overview">
        <div className="compliance-overview-heading"><div><span>COMPLIANCE OVERVIEW</span><strong>{selectedFramework.name}</strong></div><Status tone={statusTone(selectedFramework.overall_status)}>{formatComplianceStatus(selectedFramework.overall_status)}</Status></div>
        <div className="compliance-overview-stats">
          <div><span>CONTROLS ASSESSED</span><strong>{selectedFramework.controls_assessed}</strong></div>
          <div><span>POTENTIAL GAPS</span><strong className="compliance-partial">{potentialGaps}</strong></div>
          <div><span>PASSED</span><strong>{selectedFramework.passed}</strong></div>
          <div><span>FAILED</span><strong className="compliance-failed">{selectedFramework.failed}</strong></div>
          <div><span>PARTIAL</span><strong className="compliance-partial">{selectedFramework.partial}</strong></div>
          <div><span>NOT ASSESSED</span><strong>{selectedFramework.not_assessed}</strong></div>
        </div>
        <p className="compliance-mapping-note">{selectedFramework.mapping_status === "NOT_IMPLEMENTED" ? "NOT_IMPLEMENTED · " : ""}{selectedFramework.coverage_note ? `${selectedFramework.coverage_note} ` : ""}{selectedFramework.message || "Status is based on the mapped findings shown below; the Risk Engine values are unchanged."}</p>
      </section>
      {report.finding_count === 0 ? <div className="compliance-empty"><Icon name="shield" size={23}/><strong>No compliance-impacting findings</strong><span>No control is marked PASS based only on an absence of findings.</span></div>
        : selectedFramework.mapping_status === "NOT_IMPLEMENTED" ? <div className="compliance-empty"><Icon name="exception" size={23}/><strong>Framework mapping is not implemented</strong><span>This framework is not assigned a compliance status without deterministic mappings.</span></div>
          : <section className="compliance-results">
            <header><div><span>CONTROL RESULTS</span><strong>{rows.length} matching finding/control rows</strong></div><small>Click an affected finding to open its existing detail view.</small></header>
            {rows.length ? <div className="compliance-table-scroll"><table><thead><tr><th>Control / description</th><th>Status</th><th>Affected finding / severity</th><th>Evidence</th><th>Remediation</th></tr></thead><tbody>
              {rows.map(({ control, finding }, index) => <tr key={`${control.control_id}-${finding?.finding_id || "no-finding"}-${index}`}>
                <td><strong>{control.control}</strong><small>{control.description}</small></td>
                <td><Status tone={statusTone(control.status)}>{formatComplianceStatus(control.status)}</Status></td>
                <td>{finding ? <button className="compliance-finding-link" onClick={() => openFinding(finding)}>{finding.title}<span className={`compliance-severity severity-${finding.severity.toLowerCase()}`}>{finding.severity.replace(/_/g, " ")}</span></button> : <span className="compliance-not-recorded">No affected findings</span>}</td>
                <td>{finding?.evidence || <span className="compliance-not-recorded">Evidence not recorded</span>}</td>
                <td>{finding?.remediation || <span className="compliance-not-recorded">Remediation not recorded</span>}</td>
              </tr>)}
            </tbody></table></div> : <div className="compliance-empty compact"><span>No controls match these filters.</span></div>}
          </section>}
    </>}
  </div>;
}

function Toolbar({ placeholder = "Search findings, CVEs, assets...", filters = ["Severity","Status","Source"] }: { placeholder?: string; filters?: string[] }) {
  return <div className="toolbar"><div className="search-field"><Icon name="search" size={16}/><input placeholder={placeholder}/></div><div className="filter-options">{filters.map(filter=><Button key={filter} icon="filter">{filter}</Button>)}</div></div>;
}

function FindingsPage({ onSelectFinding }: { onSelectFinding: (finding: FindingRecord) => void }) {
  const cachedFindings = peekApiReadCache<FindingRecord[]>("__findings__:all");
  const [items, setItems] = useState<FindingRecord[]>(cachedFindings || []);
  const [loading, setLoading] = useState(!cachedFindings);
  const [error, setError] = useState("");
  const [query, setQuery] = useState("");
  const [severity, setSeverity] = useState("");
  const [risk, setRisk] = useState("");
  const [priority, setPriority] = useState("");
  const [source, setSource] = useState("");
  const [moduleName, setModuleName] = useState("");
  const [cwe, setCwe] = useState("");
  const [owasp, setOwasp] = useState("");
  useEffect(() => {
    let mounted = true;
    api.findings()
      .then(result => mounted && setItems(result))
      .catch(reason => mounted && setError(reason instanceof Error ? reason.message : "Could not load findings."))
      .finally(() => mounted && setLoading(false));
    return () => { mounted = false; };
  }, []);
  const severityCounts = items.reduce<Record<string, number>>((counts, finding) => {
    const level = fieldText(finding.severity).toLowerCase();
    counts[level] = (counts[level] || 0) + 1;
    return counts;
  }, {});
  const filteredItems = items.filter(finding => {
    const values = [
      findingName(finding), findingUrl(finding), findingParameter(finding),
      fieldText(finding.cwe), findingOwasp(finding), displaySourceEngine(finding.source_engine || finding.source_engines),
      fieldText(finding.module || finding.module_name), fieldText(finding.method),
    ].join(" ").toLowerCase();
    return (!query || values.includes(query.toLowerCase()))
      && (!severity || fieldText(finding.severity).toLowerCase() === severity)
      && (!risk || fieldText(finding.risk_level).toLowerCase() === risk)
      && (!priority || fieldText(finding.priority).toLowerCase() === priority)
      && (!source || displaySourceEngine(finding.source_engine || finding.source_engines).toLowerCase().includes(source.toLowerCase()))
      && (!moduleName || fieldText(finding.module || finding.module_name).toLowerCase().includes(moduleName.toLowerCase()))
      && (!cwe || fieldText(finding.cwe).toLowerCase().includes(cwe.toLowerCase()))
      && (!owasp || findingOwasp(finding).toLowerCase().includes(owasp.toLowerCase()));
  });
  return <><div className="page-heading"><div><div className="eyebrow">Vulnerability management</div><div className="page-title">Findings</div><div className="page-subtitle">Findings retained by the Sentinal scanner backend.</div></div></div>
    {error && <ApiMessage>{error}</ApiMessage>}
    {loading && !items.length && <ApiMessage tone="neutral">Loading backend findings…</ApiMessage>}
    <div className="findings-summary">{(["critical", "high", "medium", "low"] as const).map(level => <div className="findings-stat" key={level}>{displaySeverity(level)}<strong>{severityCounts[level] || 0}</strong><span>From backend findings</span></div>)}<div className="findings-stat total"><span>Stored findings</span><strong>{items.length}</strong><small>All available result pages</small></div></div>
    <div className="toolbar">
      <div className="search-field"><Icon name="search" size={16}/><input value={query} onChange={event => setQuery(event.target.value)} placeholder="Search finding, URL, parameter, CWE, OWASP…"/></div>
      <select aria-label="Filter by severity" value={severity} onChange={event => setSeverity(event.target.value)}><option value="">All severities</option>{["critical","high","medium","low","informational","not_assessed"].map(value => <option key={value} value={value}>{value.replace("_"," ")}</option>)}</select>
      <select aria-label="Filter by risk" value={risk} onChange={event => setRisk(event.target.value)}><option value="">All risk levels</option>{["critical","high","medium","low","info"].map(value => <option key={value} value={value}>{value}</option>)}</select>
      <select aria-label="Filter by priority" value={priority} onChange={event => setPriority(event.target.value)}><option value="">All priorities</option>{["P1","P2","P3","P4","P5"].map(value => <option key={value}>{value}</option>)}</select>
      <input aria-label="Filter by source engine" value={source} onChange={event => setSource(event.target.value)} placeholder="Source"/>
      <input aria-label="Filter by module" value={moduleName} onChange={event => setModuleName(event.target.value)} placeholder="Module"/>
      <input aria-label="Filter by CWE" value={cwe} onChange={event => setCwe(event.target.value)} placeholder="CWE"/>
      <input aria-label="Filter by OWASP" value={owasp} onChange={event => setOwasp(event.target.value)} placeholder="OWASP"/>
    </div>
    <Panel title={`${filteredItems.length} matching findings`}><FindingsTable items={filteredItems} onSelect={onSelectFinding}/>{!loading && !error && items.length === 0 && <p className="empty-data">The backend has no stored findings.</p>}{!loading && !error && items.length > 0 && filteredItems.length === 0 && <p className="empty-data">No findings match these filters.</p>}</Panel>
  </>;
}

function AssetsPage({ navigate }: { navigate: (page: string) => void }) {
  const [selectedAsset, setSelectedAsset] = useState<string | null>(null);
  const assets = [
    ["web-prod-01","Web application","Production","10.20.4.18","React · Nginx","24","82","Healthy","4m ago"],
    ["api-prod-01","API","Production","api.arcfield.io","Node.js · Express","37","97","Changed","2m ago"],
    ["database-prod","Database","Production","10.20.8.12","PostgreSQL 14.8","8","68","Healthy","18m ago"],
    ["staging-api","API","Staging","10.42.2.19","Go · Envoy","16","71","Healthy","1h ago"],
    ["internal-git","Repository","Internal","git.arcfield.local","GitLab 16.5","12","96","Warning","2h ago"],
  ];
  return <><div className="page-heading"><div><div className="eyebrow">Asset intelligence</div><div className="page-title">Assets</div><div className="page-subtitle">Inventory and continuously assess your complete technology estate.</div></div><Button variant="primary" icon="plus">Add asset</Button></div>
    <div className="metrics-grid four"><MetricCard label="Total assets" value="1,284" delta="8.1%" icon="assets"/><MetricCard label="Internet facing" value="86" delta="3.4%" icon="globe" tone="high"/><MetricCard label="Unmonitored" value="14" delta="−12.5%" icon="monitor"/><MetricCard label="Critical risk" value="23" delta="4.5%" icon="exception" tone="critical"/></div>
    <Toolbar placeholder="Search assets, hostnames, IP addresses..." filters={["Environment","Type","Risk","Monitoring","Internet Exposure","Technology"]}/><Panel title="All assets" action={<Button icon="filter">Columns</Button>}><div className="table-scroll"><table className="data-table asset-table"><thead><tr><th>Asset</th><th>Type</th><th>Environment</th><th>IP / Hostname</th><th>Technology</th><th>Findings</th><th>Risk</th><th>Monitoring</th><th>Last scan</th><th/></tr></thead><tbody>{assets.map(a => <tr className={selectedAsset === a[0] ? "selected-row" : ""} key={a[0]} onClick={() => setSelectedAsset(a[0])}><td><div className="asset-name"><span><Icon name={a[1] === "API" ? "command" : a[1] === "Database" ? "server" : "globe"} size={16}/></span><strong>{a[0]}</strong></div></td><td>{a[1]}</td><td><Status tone={a[2] === "Production" ? "warning" : "neutral"}>{a[2]}</Status></td><td className="mono">{a[3]}</td><td>{a[4]}</td><td><strong>{a[5]}</strong></td><td><div className="risk-number">{a[6]}<i style={{width: `${a[6]}%`}}/></div></td><td><Status tone={a[7] === "Healthy" ? "success" : "warning"}>{a[7]}</Status></td><td className="muted">{a[8]}</td><td><Icon name="chevron" size={14}/></td></tr>)}</tbody></table></div>{selectedAsset && <div className="row-action-state"><div><span>SELECTED ASSET</span><strong className="mono">{selectedAsset}</strong><small>Asset inventory record</small></div><Button onClick={()=>navigate("Asset Detail")}>Open Asset Detail <Icon name="chevron" size={13}/></Button></div>}</Panel>
  </>;
}

function ScansPage({ navigate, onSelectScan }: { navigate: (page: string) => void; onSelectScan: (scanId: string) => void }) {
  const [overview, setOverview] = useState<ScanOverview | null>(() => peekApiReadCache<ScanOverview>("/api/overview"));
  const [error, setError] = useState("");
  const [query, setQuery] = useState("");
  const [statusFilter, setStatusFilter] = useState("");
  const [candidateScanId, setCandidateScanId] = useState("");
  const [baselineScanId, setBaselineScanId] = useState("");
  const [diffReport, setDiffReport] = useState<ScanDiffReport | null>(null);
  const [diffLoading, setDiffLoading] = useState(false);
  const [diffError, setDiffError] = useState("");
  const [diffTab, setDiffTab] = useState<"new" | "resolved" | "persistent">("new");
  useEffect(() => {
    let mounted = true;
    api.overview().then(result => mounted && setOverview(result)).catch(reason => mounted && setError(reason instanceof Error ? reason.message : "Could not load scans."));
    return () => { mounted = false; };
  }, []);
  const totals = overview?.totals || {};
  const scans = overview?.active_scans?.recent || [];
  const filteredScans = scans.filter(scan => {
    const matchesQuery = !query || `${scan.scan_id} ${scan.target}`.toLowerCase().includes(query.toLowerCase());
    const matchesStatus = !statusFilter || scan.status.toLowerCase() === statusFilter;
    return matchesQuery && matchesStatus;
  });
  const terminalScans = scans.filter(scan => isTerminalScanStatus(scan.status));
  useEffect(() => {
    if (!candidateScanId && terminalScans.length) {
      setCandidateScanId(terminalScans[0].scan_id);
      const sameTargetPrev = terminalScans.find(
        (item, idx) => idx > 0 && item.target === terminalScans[0].target,
      );
      if (sameTargetPrev) setBaselineScanId(sameTargetPrev.scan_id);
    }
  }, [terminalScans.length]);
  const runDiff = async (targetId = candidateScanId, baseId = baselineScanId) => {
    if (!targetId) return;
    setDiffLoading(true);
    setDiffError("");
    try {
      const result = await api.scanDiff(targetId, baseId || undefined);
      setDiffReport(result);
    } catch (reason) {
      setDiffError(reason instanceof Error ? reason.message : "Could not compare scans.");
    } finally {
      setDiffLoading(false);
    }
  };
  const diffItems = diffReport
    ? (diffTab === "new" ? diffReport.new_findings : diffTab === "resolved" ? diffReport.resolved_findings : diffReport.persistent_findings)
    : [];
  return <><div className="page-heading"><div><div className="eyebrow">Assessment orchestration</div><div className="page-title">Scans</div><div className="page-subtitle">Recent scans reported by the Sentinal backend.</div></div><Button variant="primary" icon="scan" onClick={()=>navigate("New Scan")}>New scan</Button></div>
    {error && <ApiMessage>{error}</ApiMessage>}
    <div className="metrics-grid four"><MetricCard label="Running scans" value={String(totals.running_scans ?? "—")} icon="activity"/><MetricCard label="Completed scans" value={String(totals.completed_scans ?? "—")} icon="check"/><MetricCard label="Failed scans" value={String(totals.failed_scans ?? "—")} icon="exception" tone="critical"/><MetricCard label="Total scans" value={String(totals.scans ?? "—")} icon="scan"/></div>
    <div className="findings-filter-bar"><div className="search-field"><Icon name="search" size={16}/><input aria-label="Filter scans" value={query} onChange={event => setQuery(event.target.value)} placeholder="Search scan ID or target..."/></div><div className="findings-filter-controls"><select aria-label="Filter by scan status" value={statusFilter} onChange={event => setStatusFilter(event.target.value)}><option value="">All statuses</option>{["completed", "partially_completed", "running", "failed", "cancelled"].map(item => <option key={item} value={item}>{item.replace(/_/g, " ").replace(/\b\w/g, c => c.toUpperCase())}</option>)}</select></div></div>
    <Panel title="Recent backend scans">{filteredScans.length ? <div className="table-scroll"><table className="data-table scans-table"><thead><tr><th>Scan ID</th><th>Target</th><th>Type</th><th>Status</th><th>Findings</th><th>Started</th><th>Report</th></tr></thead><tbody>{filteredScans.map(scan => {
      const statusLabel = scan.status.replace(/_/g, " ").replace(/\b\w/g, letter => letter.toUpperCase());
      const statusTone: "success" | "warning" | "info" = scan.status === "completed" ? "success" : scan.status === "failed" || scan.status === "partially_completed" ? "warning" : "info";
      return <tr key={scan.scan_id} onClick={() => { onSelectScan(scan.scan_id); navigate("Scan Orbit"); }}><td className="mono accent" title={scan.scan_id}>{scan.scan_id.slice(0, 8)}</td><td className="mono">{scan.target}</td><td>{(scan.scan_type || scan.mode || "—").toUpperCase()}</td><td><Status tone={statusTone}>{statusLabel}</Status></td><td>{scan.total_vulnerabilities ?? 0}</td><td>{dashboardScanTime({ started_at: scan.started_at })}</td><td>{scan.report_ready ? "Ready" : "—"}</td></tr>;
    })}</tbody></table></div> : <p className="empty-data">{overview ? "No matching scans found." : "Loading backend scans…"}</p>}</Panel>
    <DetailSection title="SCAN COMPARISON (DIFF)" action={<Button variant="primary" disabled={!candidateScanId || diffLoading} onClick={() => void runDiff()}>{diffLoading ? "Comparing…" : "Compare scans"}</Button>}>
      <div className="scan-diff-controls">
        <label><span>TARGET SCAN</span><select aria-label="Target scan for diff" value={candidateScanId} onChange={event => setCandidateScanId(event.target.value)}><option value="">Select scan</option>{terminalScans.map(scan => <option key={scan.scan_id} value={scan.scan_id}>{scan.target} · {scan.scan_id.slice(0, 8)}</option>)}</select></label>
        <label><span>BASELINE SCAN (OPTIONAL)</span><select aria-label="Baseline scan for diff" value={baselineScanId} onChange={event => setBaselineScanId(event.target.value)}><option value="">Auto-select previous scan for target</option>{terminalScans.filter(scan => scan.scan_id !== candidateScanId).map(scan => <option key={scan.scan_id} value={scan.scan_id}>{scan.target} · {scan.scan_id.slice(0, 8)}</option>)}</select></label>
      </div>
      {diffError && <ApiMessage>{diffError}</ApiMessage>}
      {diffReport?.message && <ApiMessage tone="neutral">{diffReport.message}</ApiMessage>}
      {diffReport && !diffReport.message && <>
        <div className="scan-diff-summary">
          <button type="button" className={diffTab === "new" ? "active" : ""} onClick={() => setDiffTab("new")}><span>NEW FINDINGS</span><strong>{diffReport.summary.new_count}</strong></button>
          <button type="button" className={diffTab === "resolved" ? "active" : ""} onClick={() => setDiffTab("resolved")}><span>RESOLVED</span><strong>{diffReport.summary.resolved_count}</strong></button>
          <button type="button" className={diffTab === "persistent" ? "active" : ""} onClick={() => setDiffTab("persistent")}><span>PERSISTENT</span><strong>{diffReport.summary.persistent_count}</strong></button>
        </div>
        {diffItems.length ? <div className="scan-diff-list">{diffItems.map((item, idx) => <div className="scan-diff-row" key={`${findingId(item) || idx}`}><strong>{findingName(item)}</strong><span>{findingUrl(item) || findingParameter(item) || "—"}</span>{displaySeverity(item.severity)}</div>)}</div> : <p className="empty-data">No {diffTab} findings between these two scans.</p>}
      </>}
    </DetailSection>
  </>;
}

function scanProgressEstimate(scan: ScanDetail) {
  const events = scan.events || [];
  const latestMessage = [...events].reverse().find(event => event.message.trim())?.message || "";
  const messages = events.map(event => event.message.toLowerCase()).join("\n");
  const isSast = /sast|repository|github/i.test(`${scan.scan_type || ""} ${scan.mode || ""}`);
  if (["completed", "complete", "success"].includes(scan.status.toLowerCase())) {
    return { percent: 100, phase: "Scan complete" };
  }
  if (["failed", "error", "cancelled"].includes(scan.status.toLowerCase())) {
    return { percent: 100, phase: "Scan ended" };
  }
  if (isSast) {
    const stages = [
      [/generating (?:pdf )?report|report ready/, 92, "Generating reports"],
      [/collecting parallel analyzer results/, 84, "Correlating analyzer results"],
      [/running semgrep ast analysis/, 74, "Running Semgrep analysis"],
      [/running cloud iac|iac\/k8s:/, 64, "Checking infrastructure configuration"],
      [/running secrets\/dependency|secrets\/deps:/, 54, "Checking secrets and dependencies"],
      [/running cross-file taint|taint analysis:/, 44, "Tracing cross-file data flows"],
      [/indexed \d+ files|indexing repository/, 30, "Indexing repository"],
      [/detecting tech stack|preparing sast|cloning repository|validating github/, 18, "Preparing repository scan"],
      [/starting sast scan/, 8, "Starting repository scan"],
    ] as const;
    const match = stages.find(([pattern]) => pattern.test(messages));
    return { percent: match?.[1] ?? 6, phase: latestMessage || "Starting repository scan" };
  }
  const stages = [
    [/scan complete!/, 100, "Scan complete"],
    [/phase 3: generating report/, 84, "Generating reports"],
    [/starting optional nuclei scan|nuclei:/, 74, "Running optional template checks"],
    [/advanced dast|graphql dos/, 67, "Running advanced security checks"],
    [/phase 2: testing discovered/, 48, "Testing discovered URLs and inputs"],
    [/running passive checks/, 36, "Checking security configuration"],
    [/phase 1: crawling|wordpress\/cms|wordpress detected/, 21, "Discovering pages and endpoints"],
    [/starting scan of/, 7, "Connecting to target"],
  ] as const;
  const match = stages.find(([pattern]) => pattern.test(messages));
  return { percent: match?.[1] ?? 5, phase: latestMessage || "Preparing scan" };
}

const ACTIVE_SCAN_STATUSES = new Set(["pending", "queued", "initializing", "running", "in_progress", "finalizing"]);
const TERMINAL_SCAN_STATUSES = new Set(["completed", "completed_with_warnings", "partially_completed", "failed", "cancelled", "timed_out"]);

function isActiveScanStatus(status?: string): boolean {
  return ACTIVE_SCAN_STATUSES.has(String(status || "").trim().toLowerCase());
}

function isTerminalScanStatus(status?: string): boolean {
  return TERMINAL_SCAN_STATUSES.has(String(status || "").trim().toLowerCase());
}

function formatModuleStatus(status?: string, metric?: { errors?: number; timed_out?: boolean; timeouts?: number; execution_count?: number }): { label: string; tone: "success" | "warning" | "info" | "neutral" } {
  const normalized = String(status || "").trim().toLowerCase();
  if (normalized === "not_applicable") return { label: "Not applicable", tone: "neutral" };
  if (normalized === "disabled") return { label: "Disabled", tone: "neutral" };
  if (normalized === "skipped") return { label: "Skipped", tone: "neutral" };
  if (normalized === "running") return { label: "Running", tone: "info" };
  if (normalized === "pending") return { label: "Pending", tone: "neutral" };
  if (normalized === "timeout" || metric?.timed_out || (metric?.timeouts ?? 0) > 0) return { label: "Timed out", tone: "warning" };
  if (normalized === "failed" || (metric?.errors ?? 0) > 0) return { label: "Failed", tone: "warning" };
  if (normalized === "partially_completed") return { label: "Partial", tone: "warning" };
  if (normalized === "completed_with_findings") return { label: "Findings", tone: "info" };
  if (normalized === "completed" || normalized === "completed_no_findings" || (metric?.execution_count ?? 0) > 0) return { label: "Completed", tone: "success" };
  return { label: "Not applicable", tone: "neutral" };
}

function ScanOrbitPage({ navigate, onSelectScan, onSelectFinding, selectedScanId }: { navigate: (page: string) => void; onSelectScan: (scanId: string) => void; onSelectFinding: (finding: FindingRecord) => void; selectedScanId: string | null }) {
  const [scans, setScans] = useState<ScanStatus[]>([]);
  const [details, setDetails] = useState<Record<string, ScanDetail>>({});
  const [error, setError] = useState("");
  const [lastUpdated, setLastUpdated] = useState<Date | null>(null);
  const [socketConnected, setSocketConnected] = useState(false);
  const [focusedScanId, setFocusedScanId] = useState(selectedScanId || "");

  useEffect(() => {
    if (selectedScanId) {
      setFocusedScanId(selectedScanId);
    }
  }, [selectedScanId]);

  useEffect(() => {
    let mounted = true;
    let refreshInProgress = false;
    const refresh = async () => {
      if (refreshInProgress) return;
      refreshInProgress = true;
      try {
        const overview = await api.overview();
        if (!mounted) return;
        const recent = overview.active_scans?.recent || [];
        const activeScans = recent.filter(scan => isActiveScanStatus(scan.status));
        const orderedScans = [...recent].sort((left, right) =>
          Number(activeScans.some(scan => scan.scan_id === right.scan_id))
          - Number(activeScans.some(scan => scan.scan_id === left.scan_id)),
        );
        setScans(orderedScans);
        if (activeScans.length > 0) {
          setFocusedScanId(current => {
            if (current && orderedScans.some(scan => scan.scan_id === current && isActiveScanStatus(scan.status))) {
              return current;
            }
            return activeScans[0].scan_id;
          });
        }
        setError("");
        setLastUpdated(new Date());
        const results = await Promise.all(activeScans.map(async scan => {
          try {
            return [scan.scan_id, await api.scan(scan.scan_id)] as const;
          } catch (reason) {
            if (mounted) setError(reason instanceof Error ? reason.message : `Could not load scan ${scan.scan_id}.`);
            return null;
          }
        }));
        if (mounted) {
          setDetails(current => {
            const next = { ...current };
            for (const result of results) {
              if (result) next[result[0]] = result[1];
            }
            return next;
          });
        }
      } catch (reason) {
        if (mounted) setError(reason instanceof Error ? reason.message : "Could not load active scans.");
      } finally {
        refreshInProgress = false;
      }
    };
    void refresh();
    const timer = window.setInterval(() => void refresh(), 4000);
    const socket = connectProgress(event => {
      if (!mounted) return;
      setDetails(current => {
        const scan = current[event.scan_id];
        if (!scan) return current;
        const events = mergeScanEvents(scan.events || [], event, 100);
        const phase = scanProgressPhase(event);
        const nextStatus = phase === "completed" ? "completed" : phase === "failed" ? "failed" : scan.status;
        const nextStage = event.stage || (event.type === "phase" ? event.message : scan.current_stage);
        return { ...current, [event.scan_id]: { ...scan, events, status: nextStatus, current_stage: nextStage } };
      });
      if (scanProgressPhase(event) || event.type === "phase") void refresh();
    }, connected => {
      if (!mounted) return;
      setSocketConnected(connected);
      if (connected) void refresh();
    });
    return () => {
      mounted = false;
      window.clearInterval(timer);
      socket?.disconnect();
    };
  }, []);

  const activeScans = scans.filter(scan => isActiveScanStatus(scan.status));
  const focusedScan = scans.find(scan => scan.scan_id === focusedScanId);
  const selectScan = (scanId: string) => {
    setFocusedScanId(scanId);
    onSelectScan(scanId);
  };

  return <>
    <div className="page-heading">
      <div>
        <div className="eyebrow">LIVE ASSESSMENT TELEMETRY</div>
        <div className="page-title">Scan Orbit</div>
        <div className="page-subtitle">Monitor active assessments from discovery through analysis, findings, and reporting.</div>
      </div>
      <div className={`scan-orbit-live ${socketConnected ? "is-socket" : "is-polling"}`}><i/> {socketConnected ? "LIVE SOCKET" : "LIVE POLLING"}{lastUpdated ? ` · UPDATED ${lastUpdated.toLocaleTimeString()}` : ""}</div>
    </div>
    {error && <ApiMessage>{error}</ApiMessage>}
    <section className="scan-orbit-overview">
      <div className="scan-orbit-overview-copy"><span>SCAN CONTROL ROOM</span><strong>{activeScans.length ? `${activeScans.length} assessment${activeScans.length === 1 ? "" : "s"} in progress` : "No assessments running"}</strong><small>Active assessments update automatically. Review completed scans from Scans.</small></div>
      <div className="scan-orbit-overview-metrics"><div><span>RUNNING</span><strong>{activeScans.length}</strong></div><div><span>RECENT</span><strong>{scans.length}</strong></div><div><span>SELECTED FINDINGS</span><strong>{focusedScan?.total_vulnerabilities ?? 0}</strong></div></div>
    </section>
    {activeScans.length === 0 && <div className="scan-orbit-empty"><div className="scan-orbit-empty-visual"><Icon name="radar" size={42}/></div><strong>No scans are running right now</strong><p>Start a scan to follow its live stages here. Completed scans and saved results are available from Scans.</p><Button onClick={() => navigate("New Scan")}>Start a scan <Icon name="chevron" size={13}/></Button></div>}
    {activeScans.length > 0 && <div className="scan-orbit-grid">{activeScans.map(scan => {
        const detail = details[scan.scan_id];
        const progress = detail ? scanProgressEstimate(detail) : { percent: 4, phase: "Connecting to live scan telemetry" };
        const target = scan.target || "Target unavailable";
        return <article className="scan-orbit-card" key={scan.scan_id}>
          <div className="scan-orbit-card-head"><div><span>ACTIVE ASSESSMENT</span><strong>{scan.scan_type || scan.mode || "Security scan"}</strong></div><Status tone="info">{scan.status}</Status></div>
          <div className="scan-orbit-main">
            <div className="scan-orb" style={{ "--scan-progress": `${progress.percent}%` } as CSSProperties} role="img" aria-label={`Estimated scan progress ${progress.percent}%`}>
                <div className="scan-orb-sphere"><i className="scan-orb-latitude"/><i className="scan-orb-longitude"/><i className="scan-orb-scanline"/><b/></div>
              <div className="scan-orb-percent"><strong>{progress.percent}%</strong><span>ESTIMATED</span></div>
            </div>
            <div className="scan-orbit-detail">
              <span className="scan-orbit-phase"><i/>{progress.phase}</span>
              <strong title={target}>{target}</strong>
              <small className="mono">{scan.scan_id}</small>
              <div className="scan-orbit-bar"><i style={{ width: `${progress.percent}%` }}/></div>
              <div className="scan-orbit-meta"><span>Findings so far</span><strong>{scan.total_vulnerabilities ?? 0}</strong></div>
              <div className="scan-orbit-meta"><span>Started</span><strong>{scan.started_at ? new Date(scan.started_at).toLocaleString() : "—"}</strong></div>
              <p>Progress is a milestone estimate from scanner phase events, not a time-based prediction.</p>
            </div>
          </div>
          <div className="scan-orbit-card-foot"><span><Icon name="activity" size={14}/> Live scanner activity</span><Button onClick={() => selectScan(scan.scan_id)}>Follow full scan process</Button></div>
        </article>;
      })}</div>}
    {focusedScanId && <div className="scan-orbit-selected-detail">
      <div className="scan-orbit-selected-heading"><div><span>END-TO-END SCAN TRACE</span><strong>{focusedScan?.target || focusedScanId}</strong><small>The complete scan detail, events, discovered assets, engine coverage, risk summary, findings, and report state are shown below.</small></div>{focusedScan && <Status tone={["completed","complete","success"].includes(focusedScan.status.toLowerCase()) ? "success" : ["failed","error","cancelled","timed_out"].includes(focusedScan.status.toLowerCase()) ? "warning" : "info"}>{focusedScan.status}</Status>}</div>
      <ScanDetailPage navigate={navigate} scanId={focusedScanId} onSelectFinding={onSelectFinding} withinOrbit/>
    </div>}
  </>;
}

function isValidIPv4(value: string) {
  const parts = value.split(".");
  return parts.length === 4 && parts.every(part => /^\d{1,3}$/.test(part) && Number(part) >= 0 && Number(part) <= 255);
}

function normalizeScanTarget(value: string, type: "url" | "ip") {
  const trimmed = value.trim();
  if (type === "ip") {
    if (/^https?:\/\//i.test(trimmed)) return trimmed;
    const address = trimmed.replace(/^\[|\]$/g, "");
    return `http://${address.includes(":") ? `[${address}]` : address}`;
  }
  return /^https?:\/\//i.test(trimmed) ? trimmed : `https://${trimmed}`;
}

function isValidScanTarget(value: string, type: "url" | "ip") {
  const trimmed = value.trim();
  if (type === "ip") {
    const address = trimmed.replace(/^https?:\/\//i, "").replace(/^\[|\]$/g, "");
    return isValidIPv4(address) || (/^[0-9a-f:]+$/i.test(address) && address.includes(":"));
  }
  const normalized = normalizeScanTarget(value, type);
  try {
    const url = new URL(normalized);
    return ["http:","https:"].includes(url.protocol) && (url.hostname.includes(".") || url.hostname === "localhost" || isValidIPv4(url.hostname));
  } catch {
    return false;
  }
}

function ScanOrbitalPreview({ target, depth, timeout, nucleiEnabled }: { target: string; depth: number; timeout: number; nucleiEnabled: boolean }) {
  return <div className="scan-orbital-preview">
    <div className="scan-orbital-head"><div><span>SENTINAL SCAN REQUEST</span><strong>Supported configuration</strong></div><div className="live-label"><i/>READY</div></div>
    <div className="scan-preview-facts">
      <div><Icon name="globe" size={18}/><span>Target URL</span><strong className="mono">{target || "Not entered"}</strong></div>
      <div><Icon name="radar" size={18}/><span>Crawl depth</span><strong>{depth}</strong></div>
      <div><Icon name="clock" size={18}/><span>Request timeout</span><strong>{timeout} seconds</strong></div>
      <div><Icon name="shield" size={18}/><span>Scanner engines</span><strong>{nucleiEnabled ? "Sentinal + Nuclei" : "Sentinal"}</strong></div>
    </div>
  </div>;
}

function NewScanPage({ navigate, onScanStarted }: { navigate: (page: string) => void; onScanStarted: (scanId: string) => void }) {
  const [targetType,setTargetType] = useState<"url"|"ip">("url");
  const [target,setTarget] = useState("");
  const [profile,setProfile] = useState<"Quick"|"Standard"|"Deep"|"API"|"Full">("Standard");
  const [sequenceDefinition,setSequenceDefinition] = useState("");
  const [authDefinition,setAuthDefinition] = useState("");
  const [timeoutSeconds,setTimeoutSeconds] = useState("10");
  const [reviewing,setReviewing] = useState(false);
  const [submitAttempted,setSubmitAttempted] = useState(false);
  const [authorized,setAuthorized] = useState(false);
  const [nucleiAvailable,setNucleiAvailable] = useState<boolean | null>(null);
  const [nucleiEnabled,setNucleiEnabled] = useState<boolean | null>(null);
  const [startError,setStartError] = useState("");
  const [starting,setStarting] = useState(false);
  const valid = isValidScanTarget(target,targetType);
  const normalized = valid ? normalizeScanTarget(target,targetType) : "";
  const depth = profile === "Quick" ? 1 : profile === "Full" ? 9 : profile === "Deep" ? 5 : 3;
  const profileIdMap = {
    Quick: "quick",
    Standard: "standard",
    Deep: "deep",
    API: "api",
    Full: "full",
  } as const;
  const profileId: "quick" | "standard" | "deep" | "api" | "full" = profileIdMap[profile];
  const useNuclei = nucleiEnabled ?? (profile === "Standard" || profile === "Full");
  const timeout = Number(timeoutSeconds);
  const validTimeout = Number.isInteger(timeout) && timeout >= 1 && timeout <= 60;
  useEffect(() => {
    let mounted = true;
    void api.nucleiStatus().then(status => {
      if (mounted) setNucleiAvailable(Boolean(status.ok));
    }).catch(() => {
      if (mounted) setNucleiAvailable(false);
    });
    return () => { mounted = false; };
  }, []);
  const continueToReview = () => {
    setSubmitAttempted(true);
    if (valid && validTimeout) {
      setReviewing(true);
      setStartError("");
    }
  };
  const startScan = async () => {
    setStarting(true);
    setStartError("");
    try {
      let sequenceWorkflows: Array<Record<string, unknown>> | undefined;
      let authConfiguration: Record<string, unknown> | undefined;
      if (sequenceDefinition.trim()) {
        const parsed: unknown = JSON.parse(sequenceDefinition);
        if (!isSequenceWorkflowList(parsed)) {
          throw new Error("Sequence workflows must be a JSON array of objects containing non-empty steps arrays.");
        }
        sequenceWorkflows = parsed;
      }
      if (authDefinition.trim()) {
        let parsed: unknown;
        try {
          parsed = JSON.parse(authDefinition) as unknown;
        } catch {
          throw new Error("Authentication configuration must contain valid JSON.");
        }
        if (!isRecord(parsed)) {
          throw new Error("Authentication configuration must be a JSON object.");
        }
        authConfiguration = parsed;
      }

      function isSequenceWorkflowList(value: unknown): value is Array<Record<string, unknown>> {
        return Array.isArray(value) && value.every(
          item => isRecord(item) && Array.isArray(item.steps) && item.steps.length > 0,
        );
      }

      function isRecord(value: unknown): value is Record<string, unknown> {
        return Boolean(value) && typeof value === "object" && !Array.isArray(value);
      }
      const result = await api.createScan({
        url: normalized,
        depth,
        timeout,
        safety_mode: "safe",
        nuclei: nucleiEnabled ?? undefined,
        profile: profileId,
        sequence_workflows: sequenceWorkflows,
        auth: authConfiguration,
      });
      onScanStarted(result.scan_id);
      navigate("Scan Orbit");
    } catch (reason) {
      setStartError(reason instanceof Error ? reason.message : "The backend could not start the scan.");
    } finally {
      setStarting(false);
    }
  };
  return <><div className="page-heading"><div><div className="eyebrow">ASSESSMENT ORCHESTRATION</div><div className="page-title">New Scan</div><div className="page-subtitle">Scan a public website URL or IP address without creating an asset first.</div></div><Button onClick={()=>navigate("Scans")}>Cancel</Button></div>
    <div className="normal-scan-layout"><div className="normal-scan-steps">{["Target","Configuration","Review"].map((step,index)=><div className={reviewing ? index<3?"complete":"" : index===0?"active":""} key={step}><i>{reviewing||index===0?"✓":index+1}</i><span>0{index+1}</span><strong>{step}</strong></div>)}</div>
    <DetailSection title={reviewing?"REVIEW SCAN":"SCAN TARGET"} className="normal-scan-panel">
      {!reviewing?<><div className="target-type-selector"><button className={targetType==="url"?"active":""} onClick={()=>{setTargetType("url");setTarget("");setSubmitAttempted(false)}}><Icon name="globe" size={21}/><div><strong>Website URL</strong><span>Scan an HTTP or HTTPS website</span></div></button><button className={targetType==="ip"?"active":""} onClick={()=>{setTargetType("ip");setTarget("");setSubmitAttempted(false)}}><Icon name="server" size={21}/><div><strong>IP Address</strong><span>Scan an IPv4 or IPv6 host</span></div></button></div>
        <div className="normal-target-field"><label>{targetType==="url"?"Website URL":"IP Address"}</label><div className={submitAttempted&&!valid?"invalid":""}><Icon name={targetType==="url"?"globe":"server"} size={18}/><input value={target} onChange={event=>{setTarget(event.target.value);setSubmitAttempted(false)}} placeholder={targetType==="url"?"https://website.com or website.com":"192.0.2.10"} autoFocus/></div>{submitAttempted&&!valid&&<small>Enter a valid {targetType==="url"?"website URL or domain":"IPv4 or IPv6 address"}.</small>}</div>
        <div className="scan-configuration-grid"><ScanOrbitalPreview target={valid?normalized:""} depth={depth} timeout={timeout} nucleiEnabled={useNuclei}/>
        <div className="normal-scan-config"><div><span>SCAN PROFILE</span><div className="profile-options">{(["Quick","Standard","Deep","API","Full"] as const).map(option=><button className={profile===option?"active":""} onClick={()=>setProfile(option)} key={option}><strong>{option}</strong><small>{option==="API"?"API-focused":`Crawl depth ${option==="Quick"?1:option==="Full"?9:option==="Deep"?5:3}`}</small></button>)}</div></div>
          <label className="normal-timeout-field"><span>REQUEST TIMEOUT (1–60 SECONDS)</span><input type="number" min={1} max={60} value={timeoutSeconds} onChange={event=>setTimeoutSeconds(event.target.value)}/></label>{submitAttempted&&!validTimeout&&<ApiMessage>Timeout must be a whole number from 1 to 60 seconds.</ApiMessage>}
          <label className="normal-timeout-field"><span>OPTIONAL API SEQUENCE WORKFLOWS (JSON)</span><textarea value={sequenceDefinition} onChange={event=>setSequenceDefinition(event.target.value)} placeholder={'[{"name":"authenticated-read","steps":[{"name":"get-resource","method":"GET","url":"/api/resource","assertions":[{"status_code":200}]}]}]'} rows={5}/></label>
          <label className="normal-timeout-field"><span>OPTIONAL AUTHENTICATION CONFIGURATION (JSON)</span><textarea value={authDefinition} onChange={event=>setAuthDefinition(event.target.value)} placeholder='{"type":"bearer","token":"<enter locally>"}' autoComplete="off" rows={4}/><small>Sent to the backend only for this scan; never commit credentials.</small></label>
          <div className="scan-safety-note"><Icon name="shield" size={17}/><div><strong>Safe scan policy</strong><span>This request uses the backend safe policy. Private targets remain blocked unless explicitly authorized through the existing backend lab policy.</span></div></div>
          <label className="nuclei-engine-option"><input type="checkbox" checked={useNuclei} disabled={!nucleiAvailable} onChange={event=>setNucleiEnabled(event.target.checked)}/><span><strong>Enable Nuclei</strong><small>{nucleiAvailable===null?"Checking Nuclei availability…":nucleiAvailable?"Runs additional safe-template checks; Standard and Full enable it by default.":"Nuclei is unavailable; scans continue with Sentinal."}</small></span></label>
          <div className="scan-safety-note"><Icon name="activity" size={17}/><div><strong>Deep browser discovery and DOM XSS</strong><span>The Omen browser crawler discovers SPA routes, forms, and same-origin API calls; the existing XSS scanner performs browser-based DOM checks where applicable.</span></div></div>
          <div className="scan-safety-note"><Icon name="shield" size={17}/><div><strong>Authorized scanning only</strong><span>Only scan systems you own or have explicit permission to assess.</span></div></div></div></div>
        <div className="normal-scan-actions"><Button onClick={()=>navigate("Scans")}>Back</Button><Button variant="primary" icon="chevron" onClick={continueToReview}>Review Scan</Button></div></>:
      <><div className="scan-review-target"><div className="review-target-icon"><Icon name={targetType==="url"?"globe":"server"} size={25}/></div><div><span>{targetType==="url"?"WEBSITE TARGET":"NETWORK TARGET"}</span><strong className="mono">{normalized}</strong><small>{profile} security scan</small></div><Status tone="info">Ready</Status></div>
        <div className="scan-review-grid">{[["Target type",targetType==="url"?"Website URL":"IP address"],["Scan profile",profile],["Target",normalized],["Crawl depth",String(depth)],["Timeout",`${timeout} seconds`],["Scanner engines",useNuclei?"Sentinal + Nuclei":"Sentinal"]].map(([label,value])=><div key={label}><span>{label}</span><strong className={label==="Target"?"mono":""}>{value}</strong></div>)}</div>
        <div className="scan-authorization"><input type="checkbox" id="scan-authorization" checked={authorized} onChange={event=>setAuthorized(event.target.checked)}/><label htmlFor="scan-authorization"><strong>I confirm that I am authorized to scan this target.</strong><span>Unauthorized security testing may be illegal and disruptive.</span></label></div>
        <div className="scan-submit-note"><Icon name="activity" size={17}/><span>The scan request will use the configured Sentinal scan service. No target is saved as an asset.</span></div>
        {startError&&<ApiMessage>{startError}</ApiMessage>}
        <div className="normal-scan-actions"><Button onClick={()=>{setReviewing(false);setStartError("")}}>Edit Target</Button><Button variant="primary" icon="scan" disabled={!authorized||starting} onClick={()=>void startScan()}>{starting?"Starting…":"Start Scan"}</Button></div></>}
    </DetailSection></div>
  </>;
}

function NucleiMark({ size = 34 }: { size?: number }) {
  return <svg className="nuclei-mark" width={size} height={size} viewBox="0 0 48 48" fill="none" aria-hidden="true"><circle cx="24" cy="24" r="4" fill="currentColor"/><ellipse cx="24" cy="24" rx="20" ry="8" stroke="currentColor" strokeWidth="1.7"/><ellipse cx="24" cy="24" rx="20" ry="8" stroke="currentColor" strokeWidth="1.7" transform="rotate(60 24 24)"/><ellipse cx="24" cy="24" rx="20" ry="8" stroke="currentColor" strokeWidth="1.7" transform="rotate(120 24 24)"/><circle cx="43" cy="24" r="2.5" fill="currentColor"/><circle cx="14" cy="7" r="2.5" fill="currentColor"/><circle cx="14" cy="41" r="2.5" fill="currentColor"/></svg>;
}

function NucleiScannerPage() {
  const cachedOverview = peekApiReadCache<ScanOverview>("/api/overview");
  const cachedNuclei = peekApiReadCache<{ ok?: boolean }>("/api/integrations/nuclei/status");
  const cachedCompleted = (cachedOverview?.active_scans?.recent || []).filter(scan => scan.status === "completed");
  const [scans, setScans] = useState<ScanStatus[]>(cachedCompleted);
  const [scanId, setScanId] = useState(cachedCompleted[0]?.scan_id || "");
  const [severities, setSeverities] = useState(["critical", "high", "medium"]);
  const [available, setAvailable] = useState<boolean | null>(cachedNuclei ? Boolean(cachedNuclei.ok) : null);
  const [authorized, setAuthorized] = useState(false);
  const [loading, setLoading] = useState(!cachedOverview);
  const [running, setRunning] = useState(false);
  const [error, setError] = useState("");
  const [result, setResult] = useState<NucleiRunResult | null>(null);
  useEffect(() => {
    let mounted = true;
    Promise.all([api.overview(), api.nucleiStatus()])
      .then(([overview, status]) => {
        if (!mounted) return;
        const completed = (overview.active_scans?.recent || []).filter(scan => scan.status === "completed");
        setScans(completed);
        setScanId(current => current || completed[0]?.scan_id || "");
        setAvailable(Boolean(status.ok));
      })
      .catch(reason => mounted && setError(reason instanceof Error ? reason.message : "Could not load Nuclei status."))
      .finally(() => mounted && setLoading(false));
    return () => { mounted = false; };
  }, []);
  const selectedScan = scans.find(scan => scan.scan_id === scanId);
  const toggleSeverity = (level: string) => setSeverities(current =>
    current.includes(level) ? current.filter(item => item !== level) : [...current, level],
  );
  const run = async () => {
    if (!selectedScan || !authorized || !severities.length || !available) return;
    setRunning(true);
    setError("");
    setResult(null);
    try {
      setResult(await api.runNuclei({
        scan_id: scanId,
        severity: severities,
        policy_profile: "safe",
        policy_acknowledged: true,
        allow_private_targets: false,
      }));
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "The backend could not run Nuclei.");
    } finally {
      setRunning(false);
    }
  };
  return <div className="nuclei-workspace">
    <header className="nuclei-heading">
      <div className="nuclei-heading-copy">
        <div className="nuclei-overline"><NucleiMark size={18}/> EXPOSURE VALIDATION <i/> TEMPLATE ENGINE</div>
        <h1>Verify known exposures.</h1>
        <p>Run the existing Nuclei adapter against targets from a completed Sentinal scan, using the backend’s trusted-template and safe-mode policy.</p>
      </div>
      <div className={`nuclei-engine-card ${available === false ? "unavailable" : ""}`}>
        <span>NUCLEI ENGINE</span>
        <strong><i/>{available === null ? "Checking availability" : available ? "Ready to run" : "Not available"}</strong>
        <small>{available ? "Backend integration connected" : available === false ? "Configure the backend integration to continue" : "Checking backend integration"}</small>
      </div>
    </header>
    {error && <ApiMessage>{error}</ApiMessage>}
    <div className="nuclei-workbench">
      <section className="nuclei-scope-card" aria-labelledby="nuclei-scope-title">
        <div className="nuclei-section-heading">
          <div><span>01 <i/> SCAN CONTEXT</span><h2 id="nuclei-scope-title">Choose the authorized scan</h2><p>Template checks inherit targets from this completed scan.</p></div>
          <div className="nuclei-mode-badge"><i/> SAFE MODE</div>
        </div>
        <label className="nuclei-scan-picker"><span>COMPLETED SENTINAL SCAN</span><select value={scanId} onChange={event => { setScanId(event.target.value); setResult(null); setAuthorized(false); }} disabled={loading || !scans.length}><option value="">{loading ? "Loading completed scans…" : "Select a completed scan"}</option>{scans.map(scan => <option key={scan.scan_id} value={scan.scan_id}>{scan.target} · {scan.scan_id.slice(0,8)}</option>)}</select></label>
        <div className={`nuclei-target-summary ${selectedScan ? "has-target" : ""}`}>
          <span className="nuclei-target-icon"><Icon name="globe" size={18}/></span>
          <div><small>IN-SCOPE TARGET</small><strong>{selectedScan?.target || (loading ? "Loading scan context…" : "Select a completed scan to view its target")}</strong></div>
          {selectedScan && <Status tone="success">From completed scan</Status>}
        </div>
        <fieldset className="nuclei-severity-scope">
          <legend>02 <i/> SEVERITY FILTER</legend>
          <p>Choose which template severities to include.</p>
          <div className="nuclei-severity-options">{["critical","high","medium","low","info"].map(level=><label className={`nuclei-severity-option severity-option-${level} ${severities.includes(level) ? "selected" : ""}`} key={level}><input type="checkbox" checked={severities.includes(level)} onChange={() => toggleSeverity(level)}/><i/>{level}</label>)}</div>
        </fieldset>
        <label className="nuclei-authorization">
          <input type="checkbox" checked={authorized} onChange={event => setAuthorized(event.target.checked)}/>
          <span><strong>Confirm authorization</strong><small>I have permission to assess the selected target using the configured safe Nuclei policy.</small></span>
        </label>
        <div className="nuclei-run-footer">
          <span><Icon name="shield" size={15}/> This page cannot add targets or enable private-target scanning.</span>
          <Button variant="primary" icon="scan" disabled={!available || !selectedScan || !authorized || !severities.length || running} onClick={() => void run()}>{running ? "Checking templates…" : "Run template checks"}</Button>
        </div>
      </section>
      <aside className="nuclei-policy-card" aria-label="Nuclei scan policy">
        <div className="nuclei-policy-head"><span>EXECUTION POLICY</span><NucleiMark size={24}/></div>
        <div className="nuclei-policy-orbit"><div className="nuclei-orbit orbit-outer"/><div className="nuclei-orbit orbit-inner"/><div className="nuclei-orbit-core"><NucleiMark size={34}/><strong>SAFE</strong></div><i className="nuclei-orbit-point point-one"/><i className="nuclei-orbit-point point-two"/></div>
        <div className="nuclei-policy-list">
          <div><i className="policy-allow"><Icon name="check" size={13}/></i><span><strong>Trusted templates</strong><small>Backend template trust policy applies</small></span></div>
          <div><i className="policy-allow"><Icon name="check" size={13}/></i><span><strong>Existing scan scope</strong><small>Targets come from the selected scan</small></span></div>
          <div><i className="policy-block"><Icon name="shield" size={13}/></i><span><strong>Private targets blocked</strong><small>No scope expansion from this page</small></span></div>
        </div>
        <div className="nuclei-policy-foot"><span>PIPELINE</span><strong>Scan targets <b>→</b> Safe templates <b>→</b> Evidence</strong></div>
      </aside>
    </div>
    <section className="nuclei-run-plan" aria-label="Nuclei run plan">
      <div className="nuclei-run-plan-heading"><div><span>BEFORE EXECUTION</span><h2>A scoped, evidence-led check</h2><p>Each run uses the selected scan’s authorized target scope and the backend’s safe template policy.</p></div><span className="nuclei-plan-status"><i/>{selectedScan ? "Scan selected" : "Waiting for scan"}</span></div>
      <div className="nuclei-run-plan-grid">
        <article><span>01 / TARGET</span><strong>{selectedScan?.target || "No target selected"}</strong><small>{selectedScan ? `Scan ${selectedScan.scan_id.slice(0, 8)} · scope inherited` : "Choose a completed scan above to set the scope."}</small></article>
        <article><span>02 / SEVERITY FILTER</span><strong>{severities.length ? severities.map(level => level[0].toUpperCase() + level.slice(1)).join(" · ") : "No severities selected"}</strong><small>{severities.length} of 5 severity levels included in the request.</small></article>
        <article><span>03 / RESULT EVIDENCE</span><strong>Matches become findings</strong><small>Returned findings retain template and matched-target evidence when provided by the scanner.</small></article>
      </div>
      <div className="nuclei-boundary-note"><Icon name="shield" size={16}/><span><strong>Scope stays fixed.</strong> This page does not accept arbitrary targets or enable private-target scanning.</span></div>
    </section>
    {available === false && <ApiMessage tone="neutral">The Nuclei integration is unavailable. Configure it on the backend; Sentinal scans remain available without it.</ApiMessage>}
    {scans.length === 0 && !loading && <div className="nuclei-empty-scope"><Icon name="scan" size={19}/><div><strong>No completed scans to select</strong><span>Complete a Sentinal scan first. Nuclei checks use its discovered target scope.</span></div></div>}
    {result && <DetailSection title="TEMPLATE CHECK RESULTS" className="nuclei-results"><MetricStrip items={[{label:"RAW MATCHES",value:String(result.raw_count ?? 0)},{label:"NORMALIZED FINDINGS",value:String(result.findings?.length ?? 0)},{label:"ENGINE STATUS",value:result.available ? "Available" : "Unavailable"}]}/>{result.errors?.length ? result.errors.map((item,index)=><ApiMessage key={index}>{item}</ApiMessage>) : null}{result.findings?.length ? <FindingsTable items={result.findings}/> : <div className="nuclei-no-results"><NucleiMark size={27}/><strong>No template matches returned</strong><span>No findings were reported for the selected scan and severity filter.</span></div>}</DetailSection>}
  </div>;
}

function AttackSurfacePage({ navigate, motionEnabled }: { navigate: (page: string) => void; motionEnabled: boolean }) {
  const cachedSurface = peekApiReadCache<AttackSurfaceSnapshot>("/api/attack-surface");
  const [snapshot, setSnapshot] = useState<AttackSurfaceSnapshot | null>(cachedSurface);
  const [view, setView] = useState<"list" | "graph" | "3d">("list");
  const [target, setTarget] = useState("");
  const [assetType, setAssetType] = useState("");
  const [severity, setSeverity] = useState("");
  const [scanId, setScanId] = useState("");
  const [technology, setTechnology] = useState("");
  const [loading, setLoading] = useState(!cachedSurface);
  const [error, setError] = useState("");
  const [refreshCount, setRefreshCount] = useState(0);
  const [listPage, setListPage] = useState(0);
  const [graphPage, setGraphPage] = useState(0);
  const pageSize = 50;

  useEffect(() => {
    setListPage(0);
    setGraphPage(0);
  }, [target, assetType, severity, scanId, technology]);

  useEffect(() => {
    let mounted = true;
    setLoading(true);
    api.attackSurface({
      target,
      type: assetType,
      severity,
      scan_id: scanId,
      technology,
    }).then(result => {
      if (mounted) {
        setSnapshot(result);
        setError("");
      }
    }).catch(reason => {
      if (mounted) setError(reason instanceof Error ? reason.message : "Could not load discovered attack surface.");
    }).finally(() => {
      if (mounted) setLoading(false);
    });
    return () => { mounted = false; };
  }, [target, assetType, severity, scanId, technology, refreshCount]);

  useEffect(() => {
    let refreshTimer = 0;
    const socket = connectProgress(event => {
      const phase = scanProgressPhase(event);
      if (phase !== "completed" && phase !== "failed") return;
      window.clearTimeout(refreshTimer);
      refreshTimer = window.setTimeout(() => setRefreshCount(value => value + 1), 500);
    }, () => {});
    return () => {
      window.clearTimeout(refreshTimer);
      socket?.disconnect();
    };
  }, []);

  const nodes = snapshot?.nodes || [];
  const graphNodes = snapshot?.graph_nodes || nodes;
  const nodeById = useMemo(() => new Map(graphNodes.map(node => [node.id, node])), [graphNodes]);
  const relationships = snapshot?.relationships || [];
  const visibleNodes = nodes.slice(listPage * pageSize, (listPage + 1) * pageSize);
  const visibleRelationships = relationships.slice(graphPage * pageSize, (graphPage + 1) * pageSize);
  const summary = snapshot?.summary;
  const severityTone = (value: string): "success" | "warning" | "info" | "neutral" =>
    value === "critical" || value === "high" ? "warning" : value === "medium" ? "info" : value === "low" ? "success" : "neutral";
  const displayValue = (node: AttackSurfaceNode) => String(node.value || node.label || "");
  const renderNode = (node: AttackSurfaceNode) => <div className="attack-surface-node" key={node.id}>
    <span className="attack-surface-node-type">{node.type.replace(/_/g, " ")}</span>
    <strong title={node.label}>{node.label}</strong>
    {displayValue(node) !== node.label && <code title={displayValue(node)}>{displayValue(node)}</code>}
    <small>SCAN {node.scan_id.slice(0, 8)}</small>
    {node.severity && <Status tone={severityTone(node.severity)}>{node.severity}</Status>}
  </div>;

  return <div className="attack-surface-page">
    <div className="page-heading">
      <div><div className="eyebrow">DISCOVERED ASSETS · SCANNER EVIDENCE</div><div className="page-title">Attack Surface</div><div className="page-subtitle">Applications, domains, routes, APIs, parameters, services and findings observed by Sentinal scans.</div></div>
      <div className="heading-actions"><Button icon="scan" onClick={() => navigate("Scans")}>View scans</Button><Button variant="primary" icon="radar" disabled={loading} onClick={() => { clearApiReadCache(); setRefreshCount(value => value + 1); }}>Refresh surface</Button></div>
    </div>
    {error && <ApiMessage>{error}</ApiMessage>}
    <div className="attack-surface-metrics">
      {summary && [
        ["TOTAL TARGETS", summary.total_targets],
        ["DOMAINS", summary.domains],
        ["SUBDOMAINS", summary.subdomains],
        ["ENDPOINTS", summary.endpoints],
        ["APIS", summary.apis],
        ["FORMS", summary.forms],
        ["WEBSOCKET ENDPOINTS", summary.websocket_endpoints],
        ["TECHNOLOGIES", summary.technologies],
        ["FINDINGS", summary.findings],
        ["CRITICAL EXPOSURE", summary.critical_exposure],
      ].map(([label, value]) => <div key={String(label)}><span>{label}</span><strong className={label === "CRITICAL EXPOSURE" && value ? "critical-text" : ""}>{String(value)}</strong></div>)}
    </div>
    <div className="attack-surface-controls">
      <label><span>Target</span><select value={target} onChange={event => setTarget(event.target.value)}><option value="">All targets</option>{(snapshot?.filters.targets || []).map(item => <option key={item} value={item}>{item}</option>)}</select></label>
      <label><span>Type</span><select value={assetType} onChange={event => setAssetType(event.target.value)}><option value="">All types</option>{(snapshot?.filters.types || []).map(item => <option key={item} value={item}>{item.replace(/_/g, " ")}</option>)}</select></label>
      <label><span>Severity</span><select value={severity} onChange={event => setSeverity(event.target.value)}><option value="">All severities</option>{(snapshot?.filters.severities || []).map(item => <option key={item} value={item}>{item}</option>)}</select></label>
      <label><span>Scan</span><select value={scanId} onChange={event => setScanId(event.target.value)}><option value="">All scans</option>{(snapshot?.filters.scans || []).map(item => <option key={item} value={item}>{item.slice(0, 12)}</option>)}</select></label>
      <label><span>Technology</span><select value={technology} onChange={event => setTechnology(event.target.value)}><option value="">All technologies</option>{(snapshot?.filters.technologies || []).map(item => <option key={item} value={item.toLowerCase()}>{item}</option>)}</select></label>
      <div className="attack-surface-view-toggle" role="group" aria-label="Attack surface view"><button className={view === "list" ? "active" : ""} onClick={() => setView("list")}>List</button><button className={view === "graph" ? "active" : ""} onClick={() => setView("graph")}>Graph</button><button className={view === "3d" ? "active" : ""} onClick={() => setView("3d")}>3D</button></div>
    </div>
    {loading && !snapshot ? <div className="tab-context-state"><Icon name="radar" size={24}/><strong>Loading discovered assets…</strong></div>
      : !nodes.length ? <div className="tab-context-state"><Icon name="assets" size={24}/><strong>{snapshot?.summary.scans ? "No discovered assets match these filters" : "No scan discovery data yet"}</strong><p>{snapshot?.summary.scans ? "Adjust filters to see assets observed in this scan scope." : "Run a Sentinal scan to populate domains, endpoints, forms, APIs and findings from actual crawler output."}</p></div>
      : view === "list" ? <section className="attack-surface-list" aria-label="Discovered attack surface assets">
        <header><strong>Observed assets</strong><span>{nodes.length} records · {relationships.length} observed relationships</span></header>
        <div className="attack-surface-node-grid">{visibleNodes.map(renderNode)}</div>
        {nodes.length > pageSize && <div className="attack-surface-pagination"><span>Showing {listPage * pageSize + 1}–{Math.min((listPage + 1) * pageSize, nodes.length)} of {nodes.length} assets</span><button disabled={listPage === 0} onClick={() => setListPage(value => Math.max(0, value - 1))}>Previous</button><button disabled={(listPage + 1) * pageSize >= nodes.length} onClick={() => setListPage(value => value + 1)}>Next</button></div>}
      </section> : view === "graph" ? <section className="attack-surface-graph" aria-label="Observed attack surface relationships">
        <header><strong>Observed relationships</strong><span>{graphNodes.length} nodes · {relationships.length} edges from scan evidence</span></header>
        {relationships.length ? <div className="attack-surface-edge-list">{visibleRelationships.map((edge, index) => {
          const source = nodeById.get(edge.source);
          const destination = nodeById.get(edge.target);
          if (!source || !destination) return null;
          return <article key={`${edge.source}-${edge.target}-${edge.type}-${graphPage * pageSize + index}`}>
            <div>{renderNode(source)}</div><span className="attack-surface-edge-label">{edge.label || edge.type}<b>→</b></span><div>{renderNode(destination)}</div>
          </article>;
        })}</div> : <p className="attack-surface-no-edges">No relationships connect the selected asset types and filters.</p>}
        {relationships.length > pageSize && <div className="attack-surface-pagination"><span>Showing {graphPage * pageSize + 1}–{Math.min((graphPage + 1) * pageSize, relationships.length)} of {relationships.length} relationships</span><button disabled={graphPage === 0} onClick={() => setGraphPage(value => Math.max(0, value - 1))}>Previous</button><button disabled={(graphPage + 1) * pageSize >= relationships.length} onClick={() => setGraphPage(value => value + 1)}>Next</button></div>}
      </section> : <Suspense fallback={<div className="tab-context-state"><Icon name="assets" size={24}/><strong>Loading 3D attack surface…</strong></div>}><AttackSurface3D nodes={graphNodes} relationships={relationships} motionEnabled={motionEnabled} onFallback={() => setView("graph")}/></Suspense>}
    <footer className="attack-surface-footnote">{snapshot ? `Source: ${summary?.scans || 0} accessible persisted scan${summary?.scans === 1 ? "" : "s"} · refreshed ${new Date(snapshot.generated_at).toLocaleString()}` : "Source: persisted Sentinal scan discovery data"} · No inferred or placeholder assets</footer>
  </div>;
}

function AttackPathState({ state }: { state: "empty" | "loading" | "error" }) {
  if (state === "loading") return <div className="path-state loading"><div className="skeleton-path"><i/><span/><i/><span/><i/></div><strong>Analyzing attack surface...</strong><p>Scanning observed relationships<br/>Building attack graph<br/>Calculating path risk</p></div>;
  if (state === "error") return <div className="path-state error"><Icon name="exception" size={24}/><strong>Attack path analysis failed</strong><p>Unable to calculate attack paths.</p><Button icon="scan">Retry analysis</Button></div>;
  return <div className="path-state empty"><Icon name="route" size={24}/><strong>No attack paths detected</strong><p>No exploitable relationship has been identified from the currently observed attack surface.</p><Button variant="primary" icon="scan">Run analysis</Button></div>;
}

function AttackPathsPage({ scanId, navigate, onSelectPath }: { scanId: string | null; navigate: (page: string) => void; onSelectPath: (path: AttackPath) => void }) {
  const cachedPaths = scanId
    ? peekApiReadCache<{ scan_id: string; attack_paths: AttackPath[] }>(`/api/scan/${encodeURIComponent(scanId)}/attack-paths`)
    : null;
  const [paths, setPaths] = useState<AttackPath[]>(cachedPaths?.attack_paths || []);
  const [selectedPathId, setSelectedPathId] = useState(cachedPaths?.attack_paths?.[0]?.path_id || "");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [refreshCount, setRefreshCount] = useState(0);
  useEffect(() => {
    if (!scanId) {
      setPaths([]);
      return;
    }
    const cached = peekApiReadCache<{ scan_id: string; attack_paths: AttackPath[] }>(`/api/scan/${encodeURIComponent(scanId)}/attack-paths`);
    let mounted = true;
    setLoading(!cached);
    if (cached) {
      const nextPaths = cached.attack_paths || [];
      setPaths(nextPaths);
      setSelectedPathId(current =>
        nextPaths.some(path => path.path_id === current) ? current : nextPaths[0]?.path_id || "",
      );
    }
    api.attackPaths(scanId).then(result => {
      if (mounted) {
        const nextPaths = result.attack_paths || [];
        setPaths(nextPaths);
        setSelectedPathId(current =>
          nextPaths.some(path => path.path_id === current) ? current : nextPaths[0]?.path_id || "",
        );
        setError("");
      }
    }).catch(reason => {
      if (mounted) setError(reason instanceof Error ? reason.message : "Could not load attack paths.");
    }).finally(() => {
      if (mounted) setLoading(false);
    });
    return () => { mounted = false; };
  }, [scanId, refreshCount]);
  const selectedPath = paths.find(path => path.path_id === selectedPathId) || paths[0];
  const highRiskCount = paths.filter(path => ["CRITICAL", "HIGH"].includes(String(path.risk_level || "").toUpperCase())).length;
  const linkedFindingCount = new Set(paths.flatMap(path => path.finding_ids || [])).size;
  const supportedStatus = (path: AttackPath) => String(path.status || "POTENTIAL").toUpperCase();
  const statusTone = (path: AttackPath): "success" | "warning" | "info" =>
    supportedStatus(path) === "CONFIRMED" ? "warning" : "info";
  return <div className="attack-investigation">
    <header className="attack-investigation-heading">
      <div>
        <div className="attack-investigation-overline"><Icon name="route" size={15}/> ATTACK PATH INVESTIGATION <i/> SCAN EVIDENCE</div>
        <h1>Trace how findings connect.</h1>
        <p>Review backend-generated relationships between observed entry points and linked findings. A potential path is a lead for investigation, not proof of exploitability.</p>
      </div>
      <div className="attack-investigation-actions">
        <Button icon="scan" disabled={!scanId || loading} onClick={() => setRefreshCount(value => value + 1)}>{loading ? "Updating…" : "Refresh paths"}</Button>
        <Button variant="primary" onClick={() => navigate("Scans")}>Choose scan</Button>
      </div>
    </header>
    {!scanId ? <div className="tab-context-state"><Icon name="route" size={24}/><strong>Choose a completed scan</strong><p>Attack paths are generated from evidence recorded for a specific scan.</p><Button variant="primary" onClick={() => navigate("Scans")}>Browse scans</Button></div>
      : loading ? <AttackPathState state="loading"/>
      : error ? <div className="path-state error"><Icon name="exception" size={24}/><strong>Attack path data unavailable</strong><p>{error}</p><Button icon="scan" onClick={() => setRefreshCount(value => value + 1)}>Retry</Button></div>
      : paths.length === 0 ? <div className="path-state empty"><Icon name="route" size={24}/><strong>No evidence-linked paths found</strong><p>This scan did not produce relationships supported by its recorded evidence.</p><Button onClick={() => navigate("Scan Detail")}>Review scan evidence</Button></div>
      : <>
        <div className="attack-path-summary">
          <div><span>PATHS IN THIS SCAN</span><strong>{paths.length}</strong></div>
          <div><span>HIGH / CRITICAL RISK</span><strong>{highRiskCount}</strong></div>
          <div><span>LINKED FINDINGS</span><strong>{linkedFindingCount}</strong></div>
          <div><span>SELECTED CONFIDENCE</span><strong>{selectedPath?.confidence ?? 0}<small>%</small></strong></div>
        </div>
        <div className="attack-path-workspace">
          <section className="attack-path-catalog" aria-labelledby="attack-path-catalog-title">
            <div className="attack-path-catalog-head"><div><span>SCAN {scanId.slice(0, 8)}</span><h2 id="attack-path-catalog-title">Evidence-linked paths</h2></div><small>{paths.length} {paths.length === 1 ? "path" : "paths"}</small></div>
            <div className="attack-path-list">
              {paths.map((path, index) => <button type="button" key={path.path_id} aria-pressed={selectedPath?.path_id === path.path_id} className={`attack-path-row ${selectedPath?.path_id === path.path_id ? "selected" : ""}`} onClick={() => setSelectedPathId(path.path_id)}>
                <span className="attack-path-index">{String(index + 1).padStart(2, "0")}</span>
                <span className="attack-path-row-main"><strong>{path.title}</strong><small>{path.entry_point?.method || "GET"} · {path.entry_point?.url || "Entry point not reported"}</small><span className="attack-path-row-meta"><Status tone={statusTone(path)}>{supportedStatus(path)}</Status><span>{path.finding_ids?.length || 0} linked findings</span></span></span>
                <Icon name="chevron" size={16}/>
              </button>)}
            </div>
            <div className="attack-path-catalog-foot"><Icon name="shield" size={14}/><span>Relationships are presented from scan evidence; validate impact before acting.</span></div>
          </section>
          {selectedPath && <article className="attack-path-inspector">
            <header className="attack-path-inspector-head">
              <div><span>PATH {selectedPath.path_id.slice(0, 12)}</span><h2>{selectedPath.title}</h2><p>{selectedPath.description || "Review the observed chain and its supporting evidence."}</p></div>
              <Status tone={statusTone(selectedPath)}>{supportedStatus(selectedPath)}</Status>
            </header>
            <div className="attack-path-facts">
              <div><span>ENTRY POINT</span><strong>{selectedPath.entry_point?.method || "GET"} {selectedPath.entry_point?.url || "—"}</strong>{selectedPath.entry_point?.parameter && <small>Parameter: {selectedPath.entry_point.parameter}</small>}</div>
              <div><span>RISK ASSESSMENT</span><strong>{selectedPath.risk_score == null ? "Not assessed" : `${selectedPath.risk_score} / 100`} <i/> {selectedPath.risk_level || "Unrated"}</strong><small>Priority: {selectedPath.priority || "Not assigned"} · Confidence: {selectedPath.confidence ?? 0}%</small></div>
            </div>
            <section className="attack-path-chain-section">
              <div className="attack-path-section-label"><span>OBSERVED RELATIONSHIP</span><small>{selectedPath.nodes?.length || 0} {selectedPath.nodes?.length === 1 ? "step" : "steps"}</small></div>
              {(selectedPath.nodes || []).length ? <div className="attack-path-chain">{(selectedPath.nodes || []).map((node, index) => <div className="attack-path-chain-step" key={node.node_id || `${selectedPath.path_id}-${index}`}><span>{String(index + 1).padStart(2, "0")}</span><i/><strong>{node.label || node.type || "Observed step"}</strong>{index < (selectedPath.nodes || []).length - 1 && <b>→</b>}</div>)}</div> : <p className="attack-path-muted">No node sequence was included with this path.</p>}
            </section>
            <div className="attack-path-impact-grid">
              <section><span>WHY IT MATTERS</span><p>{selectedPath.impact || selectedPath.description || "Impact has not been established by the available evidence."}</p></section>
              <section><span>RECOMMENDED REVIEW</span><p>{selectedPath.remediation_summary || "Review the linked findings and validate each step before remediation."}</p></section>
            </div>
            <section className="attack-path-evidence">
              <div className="attack-path-section-label"><span>SUPPORTING EVIDENCE</span><small>{selectedPath.evidence?.length || 0} records</small></div>
              {(selectedPath.evidence || []).length ? (selectedPath.evidence || []).map((item, index) => <div className="attack-path-evidence-row" key={`${item.finding_id || "evidence"}-${index}`}><i/><p>{item.excerpt || "Evidence excerpt not available."}</p><code>{displaySourceEngine(item.source_engine) || "Scanner"}</code></div>) : <p className="attack-path-muted">No evidence excerpts were attached to this path.</p>}
            </section>
            <footer className="attack-path-inspector-foot"><span><Icon name="shield" size={14}/> Potential paths are leads, not exploit confirmation.</span><Button variant="primary" onClick={() => { onSelectPath(selectedPath); navigate("Attack Path Detail"); }}>Open investigation</Button></footer>
          </article>}
        </div>
      </>}
    <section className="attack-path-review-guide" aria-label="Attack path investigation guide">
      <div className="attack-path-review-guide-head">
        <div><span>INVESTIGATION GUIDE</span><h2>Turn an observed relationship into a verified review</h2><p>Use the recorded scan evidence to decide what to investigate next. A generated path does not establish exploitability on its own.</p></div>
        <div className={`attack-path-review-state ${error ? "unavailable" : ""}`}><i/>{error ? "Evidence unavailable" : !scanId ? "Choose a scan" : loading ? "Loading evidence" : paths.length ? `${paths.length} paths in this scan` : "No paths in this scan"}</div>
      </div>
      <div className="attack-path-review-steps">
        <article><span>01 / ENTRY POINT</span><i><Icon name="globe" size={17}/></i><strong>{selectedPath?.entry_point?.url || "No entry point selected"}</strong><p>{selectedPath ? `${selectedPath.entry_point?.method || "GET"} request${selectedPath.entry_point?.parameter ? ` · parameter ${selectedPath.entry_point.parameter}` : ""}` : "Select an evidence-linked path to inspect its recorded starting point."}</p></article>
        <article><span>02 / RELATIONSHIPS</span><i><Icon name="route" size={17}/></i><strong>{selectedPath ? `${selectedPath.nodes?.length || 0} observed steps` : "No path selected"}</strong><p>{selectedPath ? `${selectedPath.finding_ids?.length || 0} linked findings connect the available observations.` : "Review each connection and confirm it is supported by the scan's recorded evidence."}</p></article>
        <article><span>03 / VALIDATION</span><i><Icon name="shield" size={17}/></i><strong>{selectedPath ? `${selectedPath.evidence?.length || 0} evidence records` : "Validate before action"}</strong><p>{selectedPath ? selectedPath.remediation_summary || "Compare the recorded evidence with the affected system before prioritizing remediation." : "Confirm impact in an authorized environment; potential paths are not exploit confirmation."}</p></article>
      </div>
      <footer className="attack-path-review-guide-foot"><span><Icon name="shield" size={15}/><strong>Evidence first.</strong> Risk and confidence summarize observed data; they do not replace validation.</span><Button onClick={() => navigate(scanId ? "Scan Detail" : "Scans")}>{scanId ? "Review scan evidence" : "Choose a scan"} <Icon name="chevron" size={13}/></Button></footer>
    </section>
  </div>;
}

function DetailHeader({ parent, eyebrow, title, identifier, badges, actions, onBack }: { parent: string; eyebrow: string; title: string; identifier?: string; badges?: ReactNode; actions: ReactNode; onBack: () => void }) {
  return <div className="detail-header"><div className="detail-navigation"><button className="back-button" onClick={onBack}><span>←</span>Back to {parent}</button><div className="detail-breadcrumb"><span>{parent}</span><b>/</b><strong>{title}</strong></div></div><div className="detail-header-main"><div><div className="eyebrow">{eyebrow}</div><div className="detail-title-row"><div className="page-title">{title}</div>{badges}</div>{identifier && <code>{identifier}</code>}</div><div className="detail-actions">{actions}</div></div></div>;
}

function MetricStrip({ items }: { items: { label: string; value: string; note?: string; tone?: string }[] }) {
  return <div className="detail-metric-strip">{items.map(item=><div key={item.label}><span>{item.label}</span><strong className={item.tone === "critical" ? "critical-text" : ""}>{item.value}</strong>{item.note && <small>{item.note}</small>}</div>)}</div>;
}

function TabNavigation({ tabs, active, onChange }: { tabs: string[]; active: string; onChange: (tab: string) => void }) {
  return <div className="detail-tabs">{tabs.map(tab=><button className={active===tab?"active":""} onClick={()=>onChange(tab)} key={tab}>{tab}</button>)}</div>;
}

function DetailSection({ title, action, children, className="" }: { title: string; action?: ReactNode; children: ReactNode; className?: string }) {
  return <section className={`detail-section ${className}`}><div className="detail-section-head"><strong>{title}</strong>{action}</div>{children}</section>;
}

function EvidenceViewer() {
  const [expanded,setExpanded] = useState(false);
  const request = `POST /api/v1/users HTTP/1.1\nHost: api.arcfield.io\nContent-Type: application/json\nAuthorization: Bearer [REDACTED]\n\n{\n  "id": "1' OR '1'='1"\n}`;
  const response = `HTTP/1.1 500 Internal Server Error\nContent-Type: application/json\n\n{\n  "error": "database query failed",\n  "request_id": "req_8f31ac"\n}`;
  return <div className="evidence-viewer"><div className="evidence-toolbar"><span>Sanitized scanner evidence</span><div><Button variant="ghost" onClick={()=>setExpanded(!expanded)}>{expanded?"Show less":"Show more"}</Button><Button variant="ghost">Copy</Button></div></div><div className={`evidence-panes ${expanded?"expanded":""}`}><div><span>REQUEST</span><code>{request}</code></div><div><span>RESPONSE</span><code>{response}</code></div></div></div>;
}

function ActivityTimeline({ items }: { items: [string,string,string][] }) {
  return <div className="detail-timeline">{items.map(([time,title,detail])=><div key={`${time}${title}`}><time>{time}</time><i/><div><strong>{title}</strong><span>{detail}</span></div></div>)}</div>;
}

function AssetDetailPage({ navigate }: { navigate: (page: string) => void }) {
  const [tab,setTab] = useState("Overview");
  const services = [["443","TCP","HTTPS","Envoy 1.29","Open"],["80","TCP","HTTP","Nginx 1.24","Redirected"],["22","TCP","SSH","OpenSSH 9.3","Restricted"]];
  const endpoints = [["POST","/api/v1/users","Critical"],["POST","/api/v1/login","High"],["GET","/api/v1/search","High"],["GET","/api/v1/export","Medium"]];
  const overview = <div className="detail-two-column"><div><DetailSection title="RISK POSTURE"><div className="fact-grid">{[["Risk score","97 / 100"],["Internet exposure","Yes"],["Monitoring","Healthy"],["Environment","Production"]].map(([a,b])=><div key={a}><span>{a}</span><strong className={a==="Risk score"?"critical-text":""}>{b}</strong></div>)}</div><div className="technology-list">{["Node.js","Express","React"].map(x=><span key={x}>{x}</span>)}</div></DetailSection>
    <DetailSection title="SERVICES" action={<Button variant="ghost" onClick={()=>setTab("Services")}>View all</Button>}><div className="compact-table"><div className="compact-head"><span>Port</span><span>Protocol</span><span>Service</span><span>Version</span><span>State</span></div>{services.map(r=><div key={r[0]}>{r.map((x,i)=><span className={i===0||i===3?"mono":""} key={x}>{x}</span>)}</div>)}</div></DetailSection>
    <DetailSection title="RECENT CHANGES"><ActivityTimeline items={[["14:21","Technology changed","Node.js 18.18 → 20.11"],["13:08","Port exposed","TCP :8443 observed externally"],["Yesterday","Finding reopened","Insecure CORS configuration"]]}/></DetailSection></div>
    <div><DetailSection title="TOP FINDINGS" action={<Button variant="ghost" onClick={()=>navigate("Finding Detail")}>View all findings</Button>}><div className="finding-cards"><div><Severity level="Critical"/><div><strong>SQL Injection</strong><code>CVSS 9.8</code></div></div><div><Severity level="High"/><div><strong>Insecure CORS</strong><code>CVSS 7.5</code></div></div></div></DetailSection>
    <DetailSection title="ATTACK PATHS" action={<Button variant="ghost" onClick={()=>navigate("Attack Path Detail")}>View attack paths</Button>}><div className="related-path"><strong>2 active paths</strong><div><Severity level="Critical"/><span>External → API → Database</span></div><div><Severity level="High"/><span>Internet → Gateway → API</span></div></div></DetailSection></div></div>;
  return <><DetailHeader parent="Assets" eyebrow="ASSET DETAIL" title="api-prod-01" identifier="10.20.4.18 · api.arcfield.io" badges={<><Status tone="info">API</Status><Status tone="warning">Production</Status><Status tone="success">Monitored</Status></>} actions={<><Button icon="scan">Run Scan</Button><Button icon="settings">Edit Asset</Button><Button variant="icon" icon="more"/></>} onBack={()=>navigate("Assets")}/>
    <MetricStrip items={[{label:"RISK",value:"97 / 100",note:"Critical",tone:"critical"},{label:"FINDINGS",value:"37"},{label:"SERVICES",value:"4"},{label:"ATTACK PATHS",value:"2"},{label:"LAST SCAN",value:"2m",note:"minutes ago"}]}/>
    <TabNavigation tabs={["Overview","Services","Endpoints","Findings","Attack Paths","Scan History","Changes"]} active={tab} onChange={setTab}/>
    {tab==="Overview" ? overview : tab==="Services" ? <DetailSection title="SERVICES"><div className="compact-table"><div className="compact-head"><span>Port</span><span>Protocol</span><span>Service</span><span>Version</span><span>State</span></div>{services.map(r=><div key={r[0]}>{r.map((x,i)=><span className={i===0||i===3?"mono":""} key={x}>{x}</span>)}</div>)}</div></DetailSection> : tab==="Endpoints" ? <DetailSection title="ENDPOINTS"><div className="endpoint-list">{endpoints.map(([method,path,risk])=><div key={path}><code>{method}</code><strong className="mono">{path}</strong><Severity level={risk as any}/></div>)}</div></DetailSection> : <div className="tab-context-state"><Icon name={tab==="Findings"?"bug":tab==="Attack Paths"?"route":tab==="Changes"?"drift":"scan"} size={24}/><strong>{tab}</strong><p>Related {tab.toLowerCase()} for <code>api-prod-01</code>.</p></div>}
  </>;
}

function buildCurlCommand(finding: FindingRecord): string {
  const url = findingUrl(finding);
  if (!url) return "";
  const method = (fieldText(finding.method) || "GET").toUpperCase();
  const payload = fieldText(finding.payload);
  const param = findingParameter(finding);
  const parts = ["curl", "-i"];
  if (method !== "GET") parts.push("-X", method);
  if (payload && method !== "GET") {
    const body = param ? `${param}=${payload}` : payload;
    parts.push("-d", `'${body.replace(/'/g, "'\\''")}'`);
  }
  parts.push(`'${url.replace(/'/g, "'\\''")}'`);
  return parts.join(" ");
}

function FindingDetailPage({ navigate, finding }: { navigate: (page: string) => void; finding: FindingRecord | null }) {
  const [aiAnalysis, setAiAnalysis] = useState<AIAnalysis | null>(null);
  const [aiState, setAiState] = useState<"idle" | "loading" | "disabled" | "unavailable" | "error">("idle");
  const [aiError, setAiError] = useState("");
  const [triageStatus, setTriageStatus] = useState<"open" | "triaged" | "fixed" | "false_positive" | "risk_accepted">("open");
  const [triageSaving, setTriageSaving] = useState(false);
  const [triageMessage, setTriageMessage] = useState("");
  const [curlCopied, setCurlCopied] = useState(false);
  useEffect(() => {
    const raw = String(finding?.status || "open").toLowerCase();
    if (raw === "triaged" || raw === "fixed" || raw === "false_positive" || raw === "risk_accepted") {
      setTriageStatus(raw);
    } else {
      setTriageStatus("open");
    }
    setTriageMessage("");
    setCurlCopied(false);
  }, [finding?.finding_id, finding?.id, finding?.status]);
  useEffect(() => {
    let mounted = true;
    const current = finding?.ai_analysis || null;
    setAiAnalysis(current);
    setAiState(current?.status === "disabled" ? "disabled" : current?.status === "unavailable" ? "unavailable" : "idle");
    setAiError("");
    const scanId = String(finding?.scan_id || "");
    if (current?.status === "available" || !scanId) {
      return () => { mounted = false; };
    }
    void api.scanAI(scanId).then(result => {
      if (!mounted) return;
      const fingerprint = String(finding?.fingerprint || "");
      const id = finding ? findingId(finding) : "";
      const saved = result.findings.find(item =>
        (fingerprint && item.fingerprint === fingerprint) ||
        (id && item.finding_id === id)
      )?.ai_analysis;
      if (saved?.status === "available") {
        setAiAnalysis(saved);
        setAiState("idle");
      } else if (saved?.status === "disabled" || result.ai_analysis.status === "disabled") {
        setAiState("disabled");
      } else if (saved?.status === "unavailable" || result.ai_analysis.status === "unavailable") {
        setAiState("unavailable");
      }
    }).catch(reason => {
      if (!mounted) return;
      setAiState("error");
      setAiError(reason instanceof Error ? reason.message : "Could not load saved AI analysis status.");
    });
    return () => { mounted = false; };
  }, [finding?.scan_id, finding?.fingerprint, finding?.finding_id, finding?.ai_analysis]);
  if (!finding) return <><DetailHeader parent="Findings" eyebrow="FINDING DETAIL" title="No finding selected" actions={<Button onClick={()=>navigate("Findings")}>Back to findings</Button>} onBack={()=>navigate("Findings")}/><ApiMessage tone="neutral">Select a finding from backend results to inspect its stored fields.</ApiMessage></>;
  const facts = [
    ["Vulnerability type", findingName(finding)],
    ["Severity", fieldText(finding.severity)],
    ["CVSS Score", fieldText(finding.cvss_score)],
    ["Risk Score", fieldText(finding.risk_score)],
    ["Risk Level", fieldText(finding.risk_level)],
    ["Priority", fieldText(finding.priority)],
    ["Risk Factors", fieldText(finding.risk_factors)],
    ["URL", findingUrl(finding)],
    ["Method", fieldText(finding.method)],
    ["Parameter", findingParameter(finding)],
    ["CWE", fieldText(finding.cwe)],
    ["OWASP category", findingOwasp(finding)],
  ].filter(([, value]) => value);
  const evidence = findingEvidence(finding);
  const curlCommand = buildCurlCommand(finding);
  const saveTriageStatus = async (nextStatus: "open" | "triaged" | "fixed" | "false_positive" | "risk_accepted") => {
    const id = findingId(finding);
    if (!id) {
      setTriageMessage("Finding ID unavailable for status update.");
      return;
    }
    setTriageSaving(true);
    setTriageMessage("");
    try {
      await api.updateFindingStatus(id, nextStatus);
      setTriageStatus(nextStatus);
      setTriageMessage(`Saved status: ${nextStatus.replace(/_/g, " ")}`);
    } catch (reason) {
      setTriageMessage(reason instanceof Error ? reason.message : "Could not update finding status.");
    } finally {
      setTriageSaving(false);
    }
  };
  const copyCurl = async () => {
    if (!curlCommand) return;
    try {
      await navigator.clipboard.writeText(curlCommand);
      setCurlCopied(true);
      window.setTimeout(() => setCurlCopied(false), 2000);
    } catch {
      setCurlCopied(false);
    }
  };
  const analyzeFinding = async () => {
    const scanId = String(finding.scan_id || "");
    const fingerprint = String(finding.fingerprint || finding.finding_id || finding.id || "");
    if (!scanId || !fingerprint) {
      setAiState("error");
      setAiError("This finding is missing its scan ID or fingerprint.");
      return;
    }
    setAiState("loading");
    setAiError("");
    try {
      const result = await api.analyzeFinding(scanId, fingerprint);
      const analysis = result.finding?.ai_analysis || result;
      setAiAnalysis(analysis);
      if (analysis.status === "disabled") setAiState("disabled");
      else if (analysis.status === "unavailable" || analysis.status === "not_requested") setAiState("unavailable");
      else setAiState("idle");
    } catch (reason) {
      setAiState("error");
      setAiError(reason instanceof Error ? reason.message : "AI analysis request failed.");
    }
  };
  const aiSections: Array<[string, string | undefined]> = [
    ["AI Summary", aiAnalysis?.summary],
    ["Why It Matters", aiAnalysis?.technical_explanation],
    ["Business Impact", aiAnalysis?.business_impact],
    ["Potential Exploit Scenario", aiAnalysis?.exploit_scenario],
    ["Remediation", aiAnalysis?.remediation],
    ["Developer Fix", aiAnalysis?.developer_fix],
  ];
  return <><DetailHeader parent="Findings" eyebrow="FINDING DETAIL" title={findingName(finding)} identifier={findingId(finding) || undefined} badges={displaySeverity(finding.severity)} actions={<Button onClick={()=>navigate("Findings")}>All findings</Button>} onBack={()=>navigate("Findings")}/>
    <div className="finding-detail-layout"><div>
      {fieldText(finding.description) && <DetailSection title="DESCRIPTION"><p className="detail-copy">{fieldText(finding.description)}</p></DetailSection>}
      {evidence && <DetailSection title="EVIDENCE"><pre className="api-evidence">{evidence}</pre></DetailSection>}
      {curlCommand && <DetailSection title="REPRODUCTION (CURL)" action={<Button onClick={() => void copyCurl()}>{curlCopied ? "Copied" : "Copy curl"}</Button>}><pre className="api-evidence">{curlCommand}</pre></DetailSection>}
      {fieldText(finding.remediation) && <DetailSection title="REMEDIATION"><p className="detail-copy">{fieldText(finding.remediation)}</p></DetailSection>}
      <DetailSection title="AI-GENERATED ANALYSIS" className="finding-ai-analysis" action={<Button onClick={()=>void analyzeFinding()} disabled={aiState === "loading"}>{aiState === "loading" ? "Analyzing…" : "Analyze finding"}</Button>}>
        {aiAnalysis?.status === "available" ? <>
          <div className="ai-generated-banner"><Icon name="spark" size={17}/><div><strong>AI-generated analysis — advisory only</strong><span>Scanner severity, CVSS, and risk values remain authoritative.</span></div></div>
          <div className="finding-ai-content">
            {aiSections.filter(([, value])=>value).map(([label,value])=><section key={label}><strong>{label}</strong><p>{value}</p></section>)}
            {!!aiAnalysis.validation_steps?.length && <section><strong>Validation Steps</strong><ol>{aiAnalysis.validation_steps.map((step,index)=><li key={`${index}-${step}`}>{step}</li>)}</ol></section>}
            {aiAnalysis.false_positive_assessment && <section><strong>Advisory Evidence Assessment</strong><p>{aiAnalysis.false_positive_assessment} · AI confidence {aiAnalysis.ai_confidence ?? "N/A"}%</p></section>}
          </div>
        </> : aiState === "loading" ? <ApiMessage tone="neutral">Requesting advisory analysis from the configured AI provider…</ApiMessage>
          : aiState === "disabled" ? <ApiMessage tone="neutral">AI analysis is disabled. Deterministic scan and risk results are unchanged.</ApiMessage>
          : aiState === "unavailable" ? <ApiMessage tone="neutral">AI analysis is unavailable. Check provider configuration; the scanner results remain available.</ApiMessage>
          : aiState === "error" ? <ApiMessage>{aiError}</ApiMessage>
          : <ApiMessage tone="neutral">AI analysis is on demand and is not generated while viewing a finding.</ApiMessage>}
      </DetailSection>
    </div><div><DetailSection title="TRIAGE STATUS"><div className="finding-triage-bar">{(["open", "triaged", "fixed", "false_positive", "risk_accepted"] as const).map(status => <button key={status} type="button" disabled={triageSaving} className={triageStatus === status ? "active" : ""} onClick={() => void saveTriageStatus(status)}>{status.replace(/_/g, " ").replace(/\b\w/g, c => c.toUpperCase())}</button>)}</div>{triageMessage && <p className="finding-triage-note">{triageMessage}</p>}</DetailSection><DetailSection title="BACKEND FINDING DATA"><div className="fact-list">{facts.map(([label, value])=><div key={label}><span>{label}</span><strong className={label === "URL" ? "mono" : ""}>{value}</strong></div>)}</div></DetailSection></div></div>
  </>;
}

function ApiScanPage({ navigate, onScanStarted }: { navigate: (page: string) => void; onScanStarted: (scanId: string) => void }) {
  const [target, setTarget] = useState("");
  const [websocketUrl, setWebsocketUrl] = useState("");
  const [uploads, setUploads] = useState<Record<string, File[]>>({});
  const [profile, setProfile] = useState<"quick" | "standard" | "deep" | "api" | "full">("api");
  const [timeout, setTimeout] = useState("10");
  const [sequenceDefinition, setSequenceDefinition] = useState("");
  const [authDefinition, setAuthDefinition] = useState("");
  const [nucleiEnabled, setNucleiEnabled] = useState(false);
  const [authorized, setAuthorized] = useState(false);
  const [starting, setStarting] = useState(false);
  const [error, setError] = useState("");
  const validTarget = isValidScanTarget(target, "url");
  const setFiles = (kind: string, files: FileList | null) =>
    setUploads(current => ({ ...current, [kind]: Array.from(files || []) }));
  const start = async () => {
    if (!validTarget || !authorized) return;
    setStarting(true);
    setError("");
    try {
      const parseJson = (source: string, label: string): unknown => {
        if (!source.trim()) return undefined;
        try {
          return JSON.parse(source) as unknown;
        } catch {
          throw new Error(`${label} must contain valid JSON.`);
        }
      };
      const sequence = parseJson(sequenceDefinition, "Sequence workflows");
      const auth = parseJson(authDefinition, "Authentication");
      const isRecord = (value: unknown): value is Record<string, unknown> =>
        Boolean(value) && typeof value === "object" && !Array.isArray(value);
      if (sequence !== undefined && (
        !Array.isArray(sequence)
        || !sequence.every(item => isRecord(item) && Array.isArray(item.steps) && item.steps.length > 0)
      )) {
        throw new Error("Sequence workflows must be a JSON array of objects containing non-empty steps arrays.");
      }
      if (auth !== undefined && !isRecord(auth)) {
        throw new Error("Authentication configuration must be a JSON object.");
      }
      if (!Number.isInteger(Number(timeout)) || Number(timeout) < 1 || Number(timeout) > 60) {
        throw new Error("Timeout must be a whole number from 1 to 60 seconds.");
      }
      const form = new FormData();
      form.append("url", normalizeScanTarget(target, "url"));
      form.append("depth", "3");
      form.append("timeout", timeout);
      form.append("profile", profile);
      form.append("safety_mode", "safe");
      form.append("nuclei", String(nucleiEnabled));
      if (sequence !== undefined) form.append("sequence_workflows", JSON.stringify(sequence));
      if (auth !== undefined) form.append("auth", JSON.stringify(auth));
      for (const kind of ["openapi", "postman", "har", "graphql"]) {
        for (const file of uploads[kind] || []) form.append(kind, file);
      }
      if (websocketUrl.trim()) form.append("websocket_url", websocketUrl.trim());
      const result = await api.createApiScan(form);
      onScanStarted(result.scan_id);
      navigate("Scan Orbit");
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "The backend could not start the API scan.");
    } finally {
      setStarting(false);
    }
  };
  const uploadFields: Array<[string, string, string, string, IconName]> = [
    ["openapi", "OpenAPI contract", "Swagger / OpenAPI", ".yaml,.yml,.json", "report"],
    ["postman", "Postman collection", "Collection export", ".json", "code"],
    ["har", "HTTP archive", "Captured API traffic", ".har,.json", "activity"],
    ["graphql", "GraphQL schema", "Schema definition", ".graphql,.gql,.json", "package"],
  ];
  const scanProfiles = [
    ["quick", "Quick", "Lightweight checks"],
    ["standard", "Standard", "Balanced coverage"],
    ["deep", "Deep", "Browser-led discovery"],
    ["api", "API", "API-focused checks"],
    ["full", "Full", "Broadest scan coverage"],
  ] as const;
  const hasDefinition = Object.values(uploads).some(files => files.length > 0);
  const canStart = authorized && validTarget && !starting && (hasDefinition || Boolean(websocketUrl.trim()));
  return <div className="api-scan-workspace">
    <header className="api-scan-heading">
      <div className="api-scan-heading-copy">
        <div className="api-scan-overline"><Icon name="route" size={15}/> API ASSURANCE <i/> CONTRACT + TRAFFIC</div>
        <h1>Map the contract. Test the interface.</h1>
        <p>Bring an API definition or captured traffic into Sentinal’s existing scanner. The scan uses your authorized base URL and follows the configured safe-scan policy.</p>
      </div>
      <button className="api-scan-history" type="button" onClick={() => navigate("Scans")}><Icon name="scan" size={16}/><span>Scan history</span><Icon name="chevron" size={14}/></button>
    </header>
    <div className="api-scan-workbench">
      <div className="api-scan-main">
        <section className="api-scan-panel api-target-panel" aria-labelledby="api-target-title">
          <div className="api-scan-panel-heading"><span>01 <i/> TARGET</span><h2 id="api-target-title">Where does the API live?</h2><p>Use the base address where Sentinal is authorized to send requests.</p></div>
          <label className="api-base-field"><span>API BASE URL</span><div className={!validTarget && target ? "invalid" : ""}><Icon name="globe" size={17}/><input value={target} onChange={event => setTarget(event.target.value)} placeholder="https://api.example.test" autoComplete="url" aria-label="API base URL"/></div>{target && !validTarget && <small>Enter a valid HTTP or HTTPS API URL.</small>}</label>
        </section>
        <section className="api-scan-panel api-definition-panel" aria-labelledby="api-definitions-title">
          <div className="api-scan-panel-heading"><span>02 <i/> INPUTS</span><h2 id="api-definitions-title">Add API context</h2><p>Choose one or more files. Sentinal combines imported definitions with the target above.</p></div>
          <div className="api-definition-grid">
            {uploadFields.map(([kind, label, detail, accept, icon]) => {
              const files = uploads[kind] || [];
              return <label className={`api-definition-card ${files.length ? "has-files" : ""}`} key={kind}>
                <span className="api-definition-icon"><Icon name={icon} size={17}/></span>
                <span className="api-definition-copy"><strong>{label}</strong><small>{detail}</small></span>
                <span className="api-definition-select">{files.length ? `${files.length} selected` : "Choose file"}</span>
                <input type="file" multiple accept={accept} onChange={event => setFiles(kind, event.target.files)} aria-label={`Choose ${label} files`}/>
                {files.length > 0 && <span className="api-definition-files">{files.map(file => file.name).join(", ")}</span>}
              </label>;
            })}
          </div>
          <label className="api-websocket-field"><span><Icon name="activity" size={15}/><span>WebSocket endpoint <small>OPTIONAL</small></span></span><input value={websocketUrl} onChange={event => setWebsocketUrl(event.target.value)} placeholder="wss://api.example.test/socket" autoComplete="url"/></label>
        </section>
        <section className="api-scan-panel api-profile-panel" aria-labelledby="api-profile-title">
          <div className="api-scan-panel-heading"><span>03 <i/> COVERAGE</span><h2 id="api-profile-title">Choose scan depth</h2><p>API is selected by default for this workflow. Profile controls coverage, not authorization.</p></div>
          <div className="api-profile-options" role="group" aria-label="Scan profile">
            {scanProfiles.map(([value, label, description])=><button type="button" key={value} className={profile === value ? "selected" : ""} aria-pressed={profile === value} onClick={() => setProfile(value)}><span>{label}</span><small>{description}</small>{profile === value && <i><Icon name="check" size={12}/></i>}</button>)}
          </div>
          <div className="api-runtime-options">
            <label><span>REQUEST TIMEOUT</span><div><input type="number" min={1} max={60} value={timeout} onChange={event => setTimeout(event.target.value)}/><small>seconds · 1–60</small></div></label>
            <label className={`api-nuclei-option ${nucleiEnabled ? "enabled" : ""}`}><input type="checkbox" checked={nucleiEnabled} onChange={event => setNucleiEnabled(event.target.checked)}/><span><strong>Include safe Nuclei templates</strong><small>Uses the backend safe-template policy. The request is rejected if Nuclei is unavailable.</small></span></label>
          </div>
        </section>
        <details className="api-scan-panel api-advanced-panel">
          <summary><span><b>04</b> Advanced request options</span><small>Authentication and multi-step workflows</small><Icon name="chevron" size={15}/></summary>
          <div className="api-advanced-grid">
            <label className="api-json-field"><span>SEQUENCE WORKFLOWS <small>OPTIONAL JSON</small></span><textarea value={sequenceDefinition} onChange={event => setSequenceDefinition(event.target.value)} placeholder={'[{"name":"read-resource","steps":[{"method":"GET","url":"/api/resource"}]}]'} rows={5}/><small>Provide an array of named workflows, each with a non-empty steps array.</small></label>
            <label className="api-json-field api-auth-field"><span>AUTHENTICATION CONFIGURATION <small>OPTIONAL JSON</small></span><textarea value={authDefinition} onChange={event => setAuthDefinition(event.target.value)} placeholder='{"type":"bearer","token":"<enter locally>"}' rows={5} autoComplete="off" spellCheck={false}/><small><Icon name="shield" size={13}/> Credentials are sent to the backend for this scan only. Do not save them in source control.</small></label>
          </div>
        </details>
        {error && <ApiMessage>{error}</ApiMessage>}
        <section className="api-authorization-panel">
          <label><input type="checkbox" checked={authorized} onChange={event => setAuthorized(event.target.checked)}/><span><strong>Confirm authorization and scope</strong><small>I am permitted to assess this API and the supplied definitions are within scope.</small></span></label>
          <Button variant="primary" icon="scan" disabled={!canStart} onClick={() => void start()}>{starting ? "Preparing API scan…" : "Start API scan"}</Button>
        </section>
      </div>
      <aside className="api-scan-aside" aria-label="API scan workflow">
        <div className="api-aside-head"><span>REQUEST PATH</span><Icon name="route" size={16}/></div>
        <div className="api-flow">
          <div><b>01</b><i className="flow-contract"><Icon name="report" size={15}/></i><span><strong>Import context</strong><small>Contract, collection, traffic, or schema</small></span></div>
          <div><b>02</b><i className="flow-explore"><Icon name="globe" size={15}/></i><span><strong>Discover operations</strong><small>Use the declared API target and profile</small></span></div>
          <div><b>03</b><i className="flow-verify"><Icon name="shield" size={15}/></i><span><strong>Assess safely</strong><small>Existing scanner controls remain enforced</small></span></div>
          <div><b>04</b><i className="flow-report"><Icon name="activity" size={15}/></i><span><strong>Review evidence</strong><small>Open scan detail and generated reports</small></span></div>
        </div>
        <div className="api-boundary-note"><Icon name="shield" size={16}/><p><strong>Backend policy stays in force</strong><span>Discovered operations remain subject to Sentinal’s target validation and safe-scan controls.</span></p></div>
        <div className="api-aside-footer"><span>SCAN ENGINE</span><strong>SentinalPI scanner <i/> Safe policy</strong></div>
      </aside>
    </div>
  </div>;
}

function ScanDetailPage({ navigate, scanId, onSelectFinding, withinOrbit = false }: { navigate: (page: string) => void; scanId: string | null; onSelectFinding: (finding: FindingRecord) => void; withinOrbit?: boolean }) {
  const [scan, setScan] = useState<ScanDetail | null>(null);
  const [riskAssessment, setRiskAssessment] = useState<RiskAssessment | null>(null);
  const [riskError, setRiskError] = useState("");
  const [findingsForScan, setFindingsForScan] = useState<FindingRecord[]>([]);
  const [events, setEvents] = useState<ScanProgressEvent[]>([]);
  const [error, setError] = useState("");
  const [findingsError, setFindingsError] = useState("");
  const [socketConnected, setSocketConnected] = useState(false);
  const [clock, setClock] = useState(Date.now());
  useEffect(() => {
    if (!scanId) return;
    let mounted = true;
    setScan(null);
    setRiskAssessment(null);
    setFindingsForScan([]);
    setEvents([]);
    setError("");
    setFindingsError("");
    const refresh = async () => {
      try {
        const result = await api.scan(scanId);
        if (!mounted) return;
        setScan(result);
        if (result.status.toLowerCase() === "completed") {
          try {
            const assessment = await api.scanRisk(scanId);
            if (mounted) {
              setRiskAssessment(assessment);
              setRiskError("");
            }
          } catch (reason) {
            if (mounted) {
              setRiskAssessment(null);
              setRiskError(reason instanceof Error ? reason.message : "Could not load the scan risk assessment.");
            }
          }
        } else {
          setRiskAssessment(null);
          setRiskError("");
        }
        setEvents(current => {
          const merged = [...current, ...(result.events || [])];
          return merged.filter((event, index) => merged.findIndex(item => item.timestamp === event.timestamp && item.message === event.message) === index).slice(-100);
        });
        setError("");
      } catch (reason) {
        if (mounted) setError(reason instanceof Error ? reason.message : "Could not load scan status.");
      }
      try {
        const result = await api.scanFindings(scanId);
        if (mounted) {
          setFindingsForScan(result.findings || []);
          setFindingsError("");
        }
      } catch (reason) {
        if (mounted) setFindingsError(reason instanceof Error ? reason.message : "Could not load scan findings.");
      }
    };
    void refresh();
    const timer = window.setInterval(() => void refresh(), 3000);
    const socket = connectProgress(event => {
      if (event.scan_id === scanId) {
        setEvents(current => mergeScanEvents(current, event, 100));
        if (event.type === "phase" || scanProgressPhase(event)) void refresh();
      }
    }, connected => {
      if (!mounted) return;
      setSocketConnected(connected);
      if (connected) void refresh();
    });
    return () => {
      mounted = false;
      window.clearInterval(timer);
      socket?.disconnect();
    };
  }, [scanId]);
  useEffect(() => {
    if (scan && isTerminalScanStatus(scan.status)) return;
    const timer = window.setInterval(() => setClock(Date.now()), 1000);
    return () => window.clearInterval(timer);
  }, [scan?.status]);
  if (!scanId) return <><DetailHeader parent={withinOrbit ? "Scan Orbit" : "Scans"} eyebrow="SCAN DETAIL" title="No scan selected" actions={<Button onClick={()=>navigate(withinOrbit ? "Scan Orbit" : "Scans")}>Back to {withinOrbit ? "Scan Orbit" : "scans"}</Button>} onBack={()=>navigate(withinOrbit ? "Scan Orbit" : "Scans")}/><ApiMessage tone="neutral">Select a scan from the backend scan list.</ApiMessage></>;
  if (error && !scan) return <><DetailHeader parent={withinOrbit ? "Scan Orbit" : "Scans"} eyebrow="SCAN DETAIL" title={scanId} actions={<Button onClick={()=>navigate(withinOrbit ? "Scan Orbit" : "Scans")}>Back to {withinOrbit ? "Scan Orbit" : "scans"}</Button>} onBack={()=>navigate(withinOrbit ? "Scan Orbit" : "Scans")}/><ApiMessage>{error}</ApiMessage></>;
  const status = scan?.status || "Loading";
  const isComplete = isTerminalScanStatus(status);
  const phaseEvent = [...events].reverse().find(event => event.type === "phase" || Boolean(event.stage));
  const phase = scan?.current_stage || scan?.current_phase || phaseEvent?.stage || phaseEvent?.message || (isComplete ? status.replace(/_/g, " ").replace(/\b\w/g, c => c.toUpperCase()) : "Not reported");
  const startedAt = scan?.started_at ? Date.parse(scan.started_at) : Number.NaN;
  const completedAt = scan?.completed_at ? Date.parse(scan.completed_at) : clock;
  const elapsedSeconds = Number.isFinite(startedAt) ? Math.max(0, Math.floor((completedAt - startedAt) / 1000)) : null;
  const elapsedText = elapsedSeconds == null ? "Not reported" : `${Math.floor(elapsedSeconds / 60)}m ${elapsedSeconds % 60}s`;
  const performance = scan?.scan_performance || {};
  const urlTelemetry: URLTelemetry = scan?.url_telemetry || scan?.scan_performance?.url_telemetry || {};
  const skipReasons = Object.entries(urlTelemetry.skip_reasons || {});
  const failureReasons = Object.entries(urlTelemetry.failure_reasons || {});
  const moduleMetrics = scan?.module_metrics || {};
  return <><DetailHeader parent={withinOrbit ? "Scan Orbit" : "Scans"} eyebrow={withinOrbit ? "END-TO-END SCAN TRACE" : "SCAN DETAIL"} title={scan?.target || scanId} identifier={scanId} badges={<Status tone={status === "completed" ? "success" : status === "failed" ? "warning" : "info"}>{status}</Status>} actions={<><Button onClick={()=>navigate("Findings")}>View findings</Button>{scan?.report_ready && <Button onClick={()=>navigate("Reports")}>Reports</Button>}</>} onBack={()=>navigate(withinOrbit ? "Scan Orbit" : "Scans")}/>
    {error && <ApiMessage>{error}</ApiMessage>}
    <div className="scan-progress-panel"><div className="scan-progress-value"><span>SCANNER PROGRESS</span><strong>{isComplete ? status : "In progress"}</strong><Status tone={socketConnected ? "success" : "warning"}>{socketConnected ? "Socket.IO connected" : "Socket.IO disconnected"}</Status></div><MetricStrip items={[{label:"PROFILE",value:scan?.profile || "Not reported"},{label:"CURRENT PHASE",value:phase},{label:"STATUS",value:status},{label:"ELAPSED",value:elapsedText},{label:"URLS",value:String(scan?.urls?.length ?? "—")},{label:"FORMS",value:String(scan?.forms?.length ?? "—")},{label:"REQUESTS",value:String(performance.http_request_count ?? "—")},{label:"API CALLS",value:String(performance.api_request_count ?? "—")},{label:"FINDINGS",value:String(findingsForScan.length)},{label:"ENGINES",value:displaySourceEngine(scan?.scanner_engines) || "Not reported"},{label:"REPORT",value:scan?.report_ready?"Ready":"Not ready"}]}/></div>
    {urlTelemetry.discovered_url_count != null && <DetailSection title="URL OUTCOME TELEMETRY" className="url-telemetry-section">
      <MetricStrip items={[
        {label:"DISCOVERED",value:String(urlTelemetry.discovered_url_count)},
        {label:"ATTEMPTED",value:String(urlTelemetry.attempted_url_count ?? 0)},
        {label:"NAVIGATED",value:String(urlTelemetry.navigated_url_count ?? 0)},
        {label:"SUCCESSFULLY TESTED",value:String(urlTelemetry.successfully_tested_url_count ?? 0)},
        {label:"SKIPPED",value:String(urlTelemetry.skipped_url_count ?? 0)},
        {label:"FAILED",value:String(urlTelemetry.failed_url_count ?? 0)},
      ]}/>
      {Object.keys(urlTelemetry.definitions || {}).length > 0 && <div className="fact-list telemetry-definitions">
        {Object.entries(urlTelemetry.definitions || {}).map(([name,definition])=><div key={name}>
          <span>{name.replace(/_url_count$/,"").replace(/_/g," ")}</span>
          <strong>{definition}</strong>
        </div>)}
      </div>}
      {(skipReasons.length > 0 || failureReasons.length > 0) && <div className="telemetry-reasons">
        {skipReasons.length > 0 && <section><h3>Skip reasons</h3><ul>{skipReasons.map(([reason,count])=><li key={reason}><span>{reason.replace(/_/g," ")}</span><strong>{count}</strong></li>)}</ul></section>}
        {failureReasons.length > 0 && <section><h3>Failure reasons</h3><ul>{failureReasons.map(([reason,count])=><li key={reason}><span>{reason.replace(/_/g," ")}</span><strong>{count}</strong></li>)}</ul></section>}
      </div>}
    </DetailSection>}
    {scan?.urls?.length ? <DetailSection title={`CRAWLER URL LIST (${urlTelemetry.discovered_url_count ?? scan.urls.length} discovered)`}>
      <details className="scan-data-disclosure">
        <summary>View discovered URLs</summary>
        <div className="crawler-url-list">{scan.urls.slice(0,100).map((url,index)=><div className="crawler-url-row" key={`${url}-${index}`}>
        <span>{String(index+1).padStart(3,"0")}</span>
        <code>{url}</code>
      </div>)}</div>
        {scan.urls.length>100&&<p className="empty-data crawler-url-note">Showing the first 100 of {scan.urls.length} returned crawler URLs.</p>}
      </details>
    </DetailSection> : null}
    {scan?.forms?.length ? <DetailSection title={`DISCOVERED FORMS (${scan.forms.length})`}><details className="scan-data-disclosure"><summary>View structured form data</summary><pre className="scan-structured-data">{JSON.stringify(scan.forms, null, 2)}</pre></details></DetailSection> : null}
    {scan?.api_imports && Object.keys(scan.api_imports).length ? <DetailSection title="API IMPORT COVERAGE"><details className="scan-data-disclosure"><summary>View API import details</summary><pre className="scan-structured-data">{JSON.stringify(scan.api_imports, null, 2)}</pre></details></DetailSection> : null}
    {scan?.nuclei_summary?.enabled && <DetailSection title="NUCLEI COVERAGE"><MetricStrip items={[{label:"STATUS",value:scan.nuclei_summary.available ? "Available" : "Not available"},{label:"RAW MATCHES",value:String(scan.nuclei_summary.raw_count ?? 0)},{label:"FINDINGS",value:String(scan.nuclei_summary.findings ?? 0)},{label:"VERSION",value:scan.nuclei_summary.version || "Not reported"}]}/>{scan.nuclei_summary.errors?.map((message,index)=><ApiMessage key={index}>{message}</ApiMessage>)}</DetailSection>}
    {Object.keys(moduleMetrics).length > 0 && <DetailSection title="MODULE EXECUTION COVERAGE"><div className="table-scroll"><table className="data-table"><thead><tr><th>Module</th><th>Status</th><th>Executions</th><th>Duration (s)</th><th>Findings</th><th>Errors</th><th>Skipped reason</th></tr></thead><tbody>{Object.entries(moduleMetrics).map(([name,metric])=>{ const mod = typeof metric === "object" && metric ? metric : {}; const st = formatModuleStatus(mod.status, mod); return <tr key={name}><td>{name}</td><td><Status tone={st.tone}>{st.label}</Status></td><td>{mod.execution_count ?? 0}</td><td>{mod.duration_seconds ?? 0}</td><td>{mod.findings_generated ?? 0}</td><td>{mod.errors ?? 0}</td><td>{mod.skipped_reason || "—"}</td></tr>; })}</tbody></table></div></DetailSection>}
    {performance.stage_seconds && <DetailSection title="SCAN PERFORMANCE"><div className="fact-list">{[["Total scan seconds",performance.total_scan_seconds],["Maximum async concurrency",performance.max_concurrent_requests],["Browser launches",performance.browser_launch_count],...Object.entries(performance.stage_seconds).map(([name,value])=>[`Stage: ${name}`,value])].map(([label,value])=><div key={String(label)}><span>{label}</span><strong>{value == null ? "Not reported" : String(value)}</strong></div>)}</div></DetailSection>}
    {riskError && isComplete && <ApiMessage>{riskError}</ApiMessage>}
    {riskAssessment && <DetailSection title="SECURITY RISK OVERVIEW" className="scan-risk-overview">
      <div className="scan-risk-score">
        <div><span>SECURITY SCORE</span><strong>{riskAssessment.security_score ?? "Not assessed"}{riskAssessment.security_score != null && <small>/100</small>}</strong></div>
        <div><span>PHASE 3 OVERALL RISK</span><Status tone={riskAssessment.overall_risk === "CRITICAL" || riskAssessment.overall_risk === "HIGH" ? "warning" : "info"}>{riskAssessment.overall_risk}</Status></div>
      </div>
      <div className="scan-risk-distribution">{["critical","high","medium","low","info","not_assessed"].map(level=><div key={level}><span>{level.replace("_"," ").toUpperCase()}</span><strong>{riskAssessment.risk_distribution[level] ?? 0}</strong></div>)}</div>
      <div className="scan-top-risks"><strong>TOP RISKS</strong>{riskAssessment.top_risks.length ? riskAssessment.top_risks.slice(0,5).map((risk,index)=><div key={risk.finding_id || `${risk.finding_name}-${index}`}><span>{index+1}</span><strong>{risk.finding_name}</strong><code>{risk.risk_score} · {risk.risk_level} · {risk.priority}</code></div>) : <p className="empty-data">No findings were assessed.</p>}</div>
    </DetailSection>}
    <DetailSection title="SCANNER MESSAGES"><div className="detail-timeline">{events.slice(-30).reverse().map((event,index)=><div key={`${event.timestamp}-${index}`}><time>{event.timestamp}</time><i/><div><strong>{event.type}</strong><span>{event.message}</span></div></div>)}{events.length===0&&<p className="empty-data">Waiting for scanner progress messages…</p>}</div></DetailSection>
    {findingsError && <ApiMessage>{findingsError}</ApiMessage>}
    <DetailSection title={`STORED FINDINGS (${findingsForScan.length})`}><FindingsTable items={findingsForScan} onSelect={onSelectFinding}/>{findingsForScan.length===0&&!findingsError&&<p className="empty-data">No stored findings for this scan.</p>}</DetailSection>
    {scan?.warnings && scan.warnings.length > 0 && <ApiMessage tone="neutral">Scan warnings: {scan.warnings.join(" · ")}</ApiMessage>}
    {scan?.error && <ApiMessage>{scan.error}</ApiMessage>}
  </>;
}

function AttackPathDetailPage({ navigate, path }: { navigate: (page: string) => void; path: AttackPath | null }) {
  if (!path) return <div className="tab-context-state"><Icon name="route" size={24}/><strong>No path selected</strong><p>Choose a backend-generated path from the Attack Paths page.</p><Button onClick={() => navigate("Attack Paths")}>Back to attack paths</Button></div>;
  return <><DetailHeader parent="Attack Paths" eyebrow="EVIDENCE-BASED ANALYSIS" title={path.title} identifier={path.path_id} badges={<Status tone={path.status === "CONFIRMED" ? "warning" : "info"}>{path.status || "POTENTIAL"}</Status>} actions={<Button onClick={() => navigate("Attack Paths")}>Back to paths</Button>} onBack={() => navigate("Attack Paths")}/>
    <MetricStrip items={[
      { label: "RISK", value: path.risk_score == null ? "Not assessed" : `${path.risk_score} / 100`, tone: path.risk_level === "CRITICAL" ? "critical" : undefined },
      { label: "CONFIDENCE", value: `${path.confidence ?? 0}%` },
      { label: "ENTRY POINT", value: `${path.entry_point?.method || "GET"} ${path.entry_point?.url || "—"}` },
      { label: "FINDINGS", value: String(path.finding_ids?.length || 0) },
      { label: "PRIORITY", value: path.priority || "—" },
      { label: "IMPACT", value: path.impact || "Not established" },
    ]}/>
    <DetailSection title="EVIDENCE-SUPPORTED CHAIN" className="detail-attack-graph"><div className="relationship-chain">{(path.nodes || []).map((node, index) => <div key={node.node_id || index}><span>{index + 1}</span><strong>{node.label || node.type || "Observed step"}</strong>{index < (path.nodes || []).length - 1 && <b>↓</b>}</div>)}</div></DetailSection>
    <div className="detail-two-column"><div>
      <DetailSection title="FINDINGS INVOLVED"><div className="fact-list">{(path.finding_ids || []).map(id => <div key={id}><span>Finding ID</span><strong className="mono">{id}</strong></div>)}{!path.finding_ids?.length && <p className="empty-data">No finding identifiers recorded.</p>}</div></DetailSection>
      <DetailSection title="RECORDED EVIDENCE">{(path.evidence || []).map((item, index) => <div className="selected-path-section" key={`${item.finding_id}-${index}`}><code>{item.finding_id || "Finding"}</code><p>{item.excerpt || "No excerpt recorded."}</p><small>Source: {displaySourceEngine(item.source_engine) || "Not recorded"}</small></div>)}</DetailSection>
    </div><div>
      <DetailSection title="IMPACT"><p>{path.impact || path.description || "Impact has not been established."}</p></DetailSection>
      <DetailSection title="REMEDIATION"><p>{path.remediation_summary || "Review the remediation guidance for the linked finding."}</p></DetailSection>
      <DetailSection title="PATH METADATA"><div className="fact-list"><div><span>Status</span><strong>{path.status || "POTENTIAL"}</strong></div><div><span>Risk level</span><strong>{path.risk_level || "Not assessed"}</strong></div><div><span>Priority</span><strong>{path.priority || "—"}</strong></div></div></DetailSection>
    </div></div>
  </>;
}

function ExposureAssetDetailPage({ navigate }: { navigate: (page: string) => void }) {
  return <><DetailHeader parent="Attack Surface" eyebrow="EXPOSURE DETAIL" title="api-prod-01" identifier="10.20.4.18 · api.arcfield.io" badges={<><Status tone="warning">Internet Exposed</Status><Status tone="warning">Production</Status></>} actions={<><Button icon="scan">Run Scan</Button><Button icon="settings">Edit Asset</Button></>} onBack={()=>navigate("Attack Surface")}/>
    <MetricStrip items={[{label:"RISK",value:"97",tone:"critical"},{label:"INTERNET EXPOSURE",value:"Yes"},{label:"PUBLIC SERVICES",value:"3"},{label:"ENDPOINTS",value:"42"},{label:"TECHNOLOGIES",value:"6"},{label:"FINDINGS",value:"37"}]}/>
    <DetailSection title="EXTERNAL REACHABILITY"><div className="reachability-flow">{[["globe","Internet","External"],["radar","Public IP","185.42.18.73"],["monitor","443 HTTPS","Open"],["route","API Gateway","api.arcfield.io"],["command","Application","users-api"]].map(([icon,name,id],i)=><div key={name}><span><Icon name={icon as IconName} size={18}/></span><strong>{name}</strong><code>{id}</code>{i<4&&<b>→</b>}</div>)}</div></DetailSection>
    <div className="detail-two-column exposure-detail-grid"><div><DetailSection title="PUBLIC SERVICES"><div className="service-cards">{[["443","HTTPS","Open"],["80","HTTP","Open"],["22","SSH","Restricted"]].map(([port,service,state])=><div key={port}><code>:{port}</code><strong>{service}</strong><Status tone={state==="Open"?"warning":"neutral"}>{state}</Status></div>)}</div></DetailSection>
    <DetailSection title="PUBLIC ENDPOINTS"><div className="endpoint-list">{[["POST","/api/v1/users","Critical"],["POST","/api/v1/login","High"],["GET","/api/v1/search","High"],["GET","/api/v1/export","Medium"]].map(([method,path,risk])=><div key={path}><code>{method}</code><strong className="mono">{path}</strong><Severity level={risk as any}/></div>)}</div></DetailSection></div>
    <div><DetailSection title="SECURITY FINDINGS"><div className="severity-counts">{[["Critical","2"],["High","8"],["Medium","19"],["Low","8"]].map(([s,n])=><div key={s}><Severity level={s as any}/><strong>{n}</strong></div>)}</div></DetailSection>
    <DetailSection title="CHANGES"><ActivityTimeline items={[["Today","New endpoint","/api/v1/search"],["Today","New port",":8443"],["Yesterday","Technology change","Node.js version updated"]]}/></DetailSection>
    <DetailSection title="RELATED ATTACK PATHS"><div className="related-path"><strong>2 active paths</strong><p>Internet exposure is part of two validated attack paths.</p><Button onClick={()=>navigate("Attack Path Detail")}>View Attack Paths</Button></div></DetailSection></div></div>
  </>;
}

function SecurityMetrics({ items }: { items: [string,string,string?][] }) {
  return <div className="analysis-metrics">{items.map(([label,value,note])=><div key={label}><span>{label}</span><strong>{value}</strong>{note&&<small>{note}</small>}</div>)}</div>;
}

type CveRecord = {
  id: string;
  title: string;
  severity: "Critical"|"High"|"Medium"|"Low";
  cvss: string;
  category: string;
  product: string;
  kev: "Confirmed"|"Unknown";
  epss: string;
  fixed: string;
};

const cveRecords: CveRecord[] = [
  {id:"CVE-2024-3094",title:"XZ Utils supply-chain compromise",severity:"Critical",cvss:"10.0",category:"Supply Chain",product:"XZ Utils",kev:"Confirmed",epss:"Feed required",fixed:"Vendor-fixed package"},
  {id:"CVE-2023-4863",title:"WebP heap buffer overflow",severity:"High",cvss:"8.8",category:"Memory Safety",product:"libwebp",kev:"Confirmed",epss:"Feed required",fixed:"Vendor-fixed release"},
  {id:"CVE-2024-3400",title:"PAN-OS command injection",severity:"Critical",cvss:"10.0",category:"Command Injection",product:"PAN-OS",kev:"Confirmed",epss:"Feed required",fixed:"Vendor hotfix / fixed release"},
  {id:"CVE-2021-44228",title:"Log4j remote code execution",severity:"Critical",cvss:"10.0",category:"Remote Code Execution",product:"Apache Log4j",kev:"Confirmed",epss:"Feed required",fixed:"2.17.1 or vendor guidance"},
  {id:"CVE-2022-23529",title:"jsonwebtoken security vulnerability",severity:"High",cvss:"Unavailable",category:"Dependency",product:"jsonwebtoken",kev:"Unknown",epss:"Feed required",fixed:"9.0.0 or vendor guidance"},
  {id:"CVE-2023-32681",title:"Python Requests proxy credential exposure",severity:"Medium",cvss:"Unavailable",category:"Information Exposure",product:"Python Requests",kev:"Unknown",epss:"Feed required",fixed:"2.31.0 or vendor guidance"},
];

function CVEIntelligencePage() {
  const [query,setQuery] = useState("");
  const [severity,setSeverity] = useState("All");
  const [kevOnly,setKevOnly] = useState(false);
  const [selectedId,setSelectedId] = useState(cveRecords[0].id);
  const selected = cveRecords.find(record=>record.id===selectedId) || cveRecords[0];
  const visible = cveRecords.filter(record=>{
    const matchesQuery = `${record.id} ${record.title} ${record.product} ${record.category}`.toLowerCase().includes(query.toLowerCase());
    return matchesQuery && (severity==="All"||record.severity===severity) && (!kevOnly||record.kev==="Confirmed");
  });
  const counts = {
    Critical:cveRecords.filter(record=>record.severity==="Critical").length,
    High:cveRecords.filter(record=>record.severity==="High").length,
    Medium:cveRecords.filter(record=>record.severity==="Medium").length,
    KEV:cveRecords.filter(record=>record.kev==="Confirmed").length,
  };
  return <><div className="page-heading"><div><div className="eyebrow">VULNERABILITY INTELLIGENCE</div><div className="page-title">CVE Intelligence</div><div className="page-subtitle">Central vulnerability catalog with severity, affected products, remediation references and environment correlation.</div></div><div className="heading-actions"><Button icon="report">Export Catalog</Button><Button variant="primary" icon="intel">Sync Intelligence</Button></div></div>
    <div className="cve-source-banner"><Icon name="shield" size={17}/><div><strong>Public vulnerability reference catalog</strong><span>CVE metadata is kept separate from Sentinal findings. A CVE is not marked as affecting your environment without scanner correlation.</span></div><Status tone="info">Reference data</Status></div>
    <div className="cve-metrics">{[["CATALOG ENTRIES",String(cveRecords.length),"intel"],["CRITICAL",String(counts.Critical),"exception"],["HIGH",String(counts.High),"bug"],["MEDIUM",String(counts.Medium),"clock"],["CISA KEV",String(counts.KEV),"shield"]].map(([label,value,icon],index)=><div key={label}><span><Icon name={icon as IconName} size={16}/>{label}</span><strong className={index===1?"critical-text":""}>{value}</strong><small>{label==="CATALOG ENTRIES"?"CURRENT REFERENCE SET":"REFERENCE RECORDS"}</small></div>)}</div>
    <div className="cve-toolbar"><div className="cve-search"><Icon name="search" size={17}/><input value={query} onChange={event=>setQuery(event.target.value)} placeholder="Search CVE, product, category or vulnerability..."/></div><div className="cve-severity-filter">{["All","Critical","High","Medium","Low"].map(option=><button className={severity===option?"active":""} onClick={()=>setSeverity(option)} key={option}>{option}</button>)}</div><button className={`kev-toggle ${kevOnly?"active":""}`} onClick={()=>setKevOnly(!kevOnly)}><Icon name="shield" size={15}/>KEV only</button></div>
    <div className="cve-workspace"><DetailSection title={`${visible.length} VULNERABILITY RECORDS`} className="cve-catalog"><div className="cve-table-scroll"><div className="cve-table"><div className="cve-table-head"><span>CVE</span><span>Vulnerability</span><span>Severity</span><span>CVSS</span><span>Product</span><span>KEV</span><span>Environment</span></div>{visible.map(record=><button className={selected.id===record.id?"selected":""} onClick={()=>setSelectedId(record.id)} key={record.id}><code>{record.id}</code><div><strong>{record.title}</strong><small>{record.category}</small></div><Severity level={record.severity}/><b>{record.cvss}</b><span>{record.product}</span><Status tone={record.kev==="Confirmed"?"warning":"neutral"}>{record.kev}</Status><span className="environment-unknown">Not correlated</span></button>)}</div></div>{visible.length===0&&<div className="cve-empty"><Icon name="search" size={23}/><strong>No matching vulnerabilities</strong><span>Adjust the search or severity filters.</span></div>}</DetailSection>
    <DetailSection title="CVE DETAIL" className="cve-detail"><div className="cve-detail-title"><code>{selected.id}</code><Severity level={selected.severity}/><strong>{selected.title}</strong><span>{selected.product} · {selected.category}</span></div>
      <div className="cve-score-grid"><div><span>CVSS</span><strong>{selected.cvss}</strong></div><div><span>CISA KEV</span><strong>{selected.kev}</strong></div><div><span>EPSS</span><strong>{selected.epss}</strong></div><div><span>Exploit availability</span><strong>Unknown</strong></div></div>
      <div className="cve-detail-section"><span>ENVIRONMENT CORRELATION</span><div className="cve-correlation-empty"><Icon name="route" size={18}/><div><strong>No affected findings correlated</strong><p>Sentinal will only show assets and findings when scanner evidence links this CVE to the environment.</p></div></div></div>
      <div className="cve-detail-section"><span>REMEDIATION REFERENCE</span><strong>{selected.fixed}</strong><p>Validate the affected product and version before applying vendor remediation guidance.</p></div>
      <div className="cve-detail-section"><span>INTELLIGENCE STATUS</span><div className="cve-status-list"><div><span>NVD information</span><b>Reference available</b></div><div><span>EPSS probability</span><b>Live feed required</b></div><div><span>Exploit evidence</span><b>Unknown</b></div><div><span>Affected assets</span><b>Not correlated</b></div></div></div>
      <Button variant="primary">Open Vulnerability Investigation</Button>
    </DetailSection></div>
  </>;
}

function SASTPage({ navigate, onScanStarted }: { navigate: (page: string) => void; onScanStarted: (scanId: string) => void }) {
  const [sourceType, setSourceType] = useState<"github" | "local">("github");
  const [repository, setRepository] = useState("");
  const [branch, setBranch] = useState("");
  const [localPath, setLocalPath] = useState("");
  const [scanId, setScanId] = useState("");
  const [scan, setScan] = useState<ScanDetail | null>(null);
  const [events, setEvents] = useState<ScanProgressEvent[]>([]);
  const [error, setError] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const running = Boolean(scanId && scan && !["completed", "failed", "cancelled", "timed_out"].includes(scan.status.toLowerCase()));

  useEffect(() => {
    if (!scanId) return;
    let mounted = true;
    const refresh = () => api.scan(scanId)
      .then(result => {
        if (!mounted) return;
        setScan(result);
        if (result.events) setEvents(result.events);
      })
      .catch(reason => {
        if (mounted) setError(reason instanceof Error ? reason.message : "Could not load SAST scan status.");
      });
    void refresh();
    const timer = window.setInterval(() => void refresh(), 2000);
    const socket = connectProgress(event => {
      if (event.scan_id === scanId) {
        setEvents(current => [...current.filter(item => item.timestamp !== event.timestamp || item.message !== event.message), event].slice(-100));
      }
    }, () => {});
    return () => {
      mounted = false;
      window.clearInterval(timer);
      socket?.disconnect();
    };
  }, [scanId]);

  const startScan = async () => {
    if (submitting || running) return;
    setSubmitting(true);
    setError("");
    setScan(null);
    setEvents([]);
    try {
      const created = await api.createSastScan(sourceType === "github"
        ? { source_type: "github", repository: repository.trim(), ...(branch.trim() ? { branch: branch.trim() } : {}) }
        : { source_type: "local", local_path: localPath.trim() });
      setScanId(created.scan_id);
      setScan({
        scan_id: created.scan_id,
        status: created.status || "running",
        target: sourceType === "github" ? repository.trim() : localPath.trim(),
      });
      onScanStarted(created.scan_id);
      navigate("Scan Orbit");
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not start the SAST scan.");
    } finally {
      setSubmitting(false);
    }
  };

  const metadata = scan?.repository_metadata || {};
  const findings = scan?.canonical_findings || [];
  const status = scan?.status || "not started";
  return <div className="sast-workspace">
    <header className="sast-heading">
      <div className="sast-heading-copy">
        <div className="sast-overline"><Icon name="code" size={14}/> REPOSITORY SECURITY <i/> STATIC ANALYSIS</div>
        <h1>Find risk where it is written.</h1>
        <p>Inspect source code with Sentinal’s existing analyzers. Your repository is treated as data — <strong>application code is never executed.</strong></p>
      </div>
      <div className="sast-assurance">
        <span>ANALYSIS BOUNDARY</span>
        <strong><i/> Static only</strong>
        <small>No build, install, or application launch</small>
      </div>
    </header>
    {error && <ApiMessage>{error}</ApiMessage>}
    <div className="sast-workbench">
      <section className="sast-source-card" aria-labelledby="sast-source-title">
        <div className="sast-source-card-head">
          <div>
            <span className="sast-step-label">01 <i/> SOURCE</span>
            <h2 id="sast-source-title">Choose a repository</h2>
            <p>Start with a GitHub URL or a path available to the scanner.</p>
          </div>
          <div className="sast-source-switch" role="radiogroup" aria-label="Repository source">
            <button type="button" role="radio" aria-checked={sourceType === "github"} className={sourceType === "github" ? "selected" : ""} onClick={() => setSourceType("github")}><Icon name="external" size={15}/> GitHub</button>
            <button type="button" role="radio" aria-checked={sourceType === "local"} className={sourceType === "local" ? "selected" : ""} onClick={() => setSourceType("local")}><Icon name="server" size={15}/> Local path</button>
          </div>
        </div>
        <div className="sast-source-fields">
          {sourceType === "github" ? <>
            <label className="sast-field sast-field-wide"><span>REPOSITORY URL</span><input value={repository} onChange={event => setRepository(event.target.value)} placeholder="https://github.com/owner/repository" autoComplete="url"/></label>
            <label className="sast-field"><span>BRANCH <small>OPTIONAL</small></span><input value={branch} onChange={event => setBranch(event.target.value)} placeholder="Repository default"/></label>
            <div className="sast-source-guidance"><Icon name="shield" size={17}/><p><strong>Private repository?</strong> Configure <code>SENTINAL_GITHUB_TOKEN</code> on the backend. Credentials are not sent to the browser.</p></div>
          </> : <>
            <label className="sast-field sast-field-wide"><span>SCANNER-HOST PATH</span><input value={localPath} onChange={event => setLocalPath(event.target.value)} placeholder="C:\\src\\repository" autoComplete="off"/></label>
            <div className="sast-source-guidance"><Icon name="shield" size={17}/><p>Local paths must be inside a directory allowed by <code>SENTINAL_SAST_LOCAL_ROOTS</code> on the backend.</p></div>
          </>}
        </div>
        <div className="sast-source-card-foot">
          <span><i/> Temporary scan workspace is removed when analysis finishes.</span>
          <Button variant="primary" icon="scan" disabled={submitting || running || (sourceType === "github" ? !repository.trim() : !localPath.trim())} onClick={() => void startScan()}>{submitting ? "Preparing…" : running ? "Analysis running…" : "Analyze repository"}</Button>
        </div>
      </section>
      <aside className="sast-analysis-card" aria-label="SAST analysis stages">
        <div className="sast-analysis-head"><span>THE REVIEW PATH</span><Icon name="route" size={16}/></div>
        <div className="sast-stage-list">
          <div><b>01</b><i className="sast-stage-source"><Icon name="code" size={16}/></i><section><strong>Stage source</strong><span>GitHub checkout or approved local copy</span></section></div>
          <div><b>02</b><i className="sast-stage-analyze"><Icon name="scan" size={16}/></i><section><strong>Run analyzers</strong><span>Code, secrets, dependencies, and configuration</span></section></div>
          <div><b>03</b><i className="sast-stage-findings"><Icon name="shield" size={16}/></i><section><strong>Prioritize evidence</strong><span>Normalized findings, risk assessment, and reports</span></section></div>
        </div>
        <div className="sast-analysis-foot"><span>ONE PIPELINE</span><strong>Existing Sentinal SAST engine</strong></div>
      </aside>
    </div>
    <section className="sast-coverage" aria-label="SAST analyzer coverage">
      <div className="sast-coverage-heading"><div><span>ANALYSIS COVERAGE</span><h2>One source review, multiple security lenses</h2><p>Execution details and any skipped optional tools are reported with the scan.</p></div><span className="sast-coverage-tag"><Icon name="shield" size={14}/> Source is analyzed, never launched</span></div>
      <div className="sast-coverage-grid">
        <article><i className="coverage-code"><Icon name="code" size={17}/></i><div><strong>Code patterns</strong><span>Semgrep AST rules, when the optional executable is installed.</span></div><small>OPTIONAL TOOL</small></article>
        <article><i className="coverage-flow"><Icon name="route" size={17}/></i><div><strong>Data flow</strong><span>Cross-file taint analysis for source-to-sink paths.</span></div><small>TAINT</small></article>
        <article><i className="coverage-secret"><Icon name="shield" size={17}/></i><div><strong>Secrets</strong><span>Repository and supported cloud-configuration secret patterns.</span></div><small>REDACTED</small></article>
        <article><i className="coverage-dependency"><Icon name="assets" size={17}/></i><div><strong>Dependencies</strong><span>Package and version inventory from recognized lockfiles.</span></div><small>LOCKFILES</small></article>
        <article><i className="coverage-config"><Icon name="server" size={17}/></i><div><strong>Infrastructure config</strong><span>Terraform and Kubernetes manifest checks.</span></div><small>IaC / K8S</small></article>
      </div>
      <div className="sast-evidence-strip"><span>SCAN OUTPUT</span><div><i/>Normalized findings</div><div><i/>Analyzer timing &amp; status</div><div><i/>JSON · PDF · SARIF · JUnit reports</div></div>
    </section>
    {scanId && <DetailSection title="REPOSITORY ANALYSIS" className="sast-run-results">
      <MetricStrip items={[
        {label:"RUN STATUS",value:status},
        {label:"REPOSITORY",value:metadata.repository || scan?.repository || (sourceType === "github" ? repository : localPath) || "Resolving…"},
        {label:"BRANCH",value:metadata.branch || "—"},
        {label:"COMMIT",value:metadata.commit ? metadata.commit.slice(0,12) : "—"},
        {label:"FILES REVIEWED",value:metadata.files_scanned || "—"},
        {label:"FINDINGS",value:String(findings.length)},
        {label:"SECURITY SCORE",value:scan?.risk_assessment ? `${scan.risk_assessment.security_score}/100` : running ? "Calculating…" : "—"},
      ]}/>
      {Object.keys(scan?.module_metrics || {}).length > 0 && <div className="table-scroll"><table className="data-table"><thead><tr><th>Analyzer</th><th>Duration</th><th>Findings</th><th>Errors</th><th>Skipped reason</th></tr></thead><tbody>{Object.entries(scan?.module_metrics || {}).map(([name, metric])=><tr key={name}><td>{name}</td><td>{metric.duration_seconds ?? "—"} s</td><td>{metric.findings_generated ?? metric.findings ?? "—"}</td><td>{metric.errors ?? "—"}</td><td>{metric.skipped_reason || "—"}</td></tr>)}</tbody></table></div>}
      <div className="detail-timeline">{events.slice(-20).reverse().map((event,index)=><div key={`${event.timestamp}-${index}`}><time>{event.timestamp}</time><i/><div><strong>{event.type}</strong><span>{event.message}</span></div></div>)}{events.length === 0 && <p className="empty-data">Waiting for backend progress events…</p>}</div>
      {scan?.risk_assessment && <div className="detail-actions"><Button onClick={() => void api.download(scanId, "json")}>JSON Report</Button><Button onClick={() => void api.download(scanId, "pdf")}>PDF Report</Button><Button onClick={() => void api.download(scanId, "sarif")}>SARIF</Button><Button onClick={() => void api.download(scanId, "junit")}>JUnit</Button></div>}
      {scan?.warnings && scan.warnings.length > 0 && <ApiMessage tone="neutral">Scan warnings: {scan.warnings.join(" · ")}</ApiMessage>}
    {scan?.error && <ApiMessage>{scan.error}</ApiMessage>}
    </DetailSection>}
    {findings.length > 0 && <DetailSection title={`SAST FINDINGS (${findings.length})`}><FindingsTable items={findings}/></DetailSection>}
  </div>;
}

function DASTPage() {
  const [selectedResult,setSelectedResult] = useState("/api/v1/users");
  const results = [["/api/v1/users","POST","SQL Injection","500 · 842ms","Critical","Reproduced"],["/files/export","GET","Path Traversal","200 · 214ms","High","Reproduced"],["/auth/callback","GET","Open Redirect","302 · 91ms","Medium","Confirmed"]];
  return <><div className="page-heading"><div><div className="eyebrow">DYNAMIC APPLICATION SECURITY</div><div className="page-title">Runtime Attack Validation</div><div className="page-subtitle">Validate exploitable behavior across live applications and APIs.</div></div><div className="heading-actions"><Button icon="settings">Policies</Button><Button variant="primary" icon="scan">Run Analysis</Button></div></div>
    <SecurityMetrics items={[["ENDPOINTS TESTED","3,842"],["REQUESTS","128K"],["FINDINGS","94"],["CRITICAL","7","Validated"]]}/>
    <div className="dast-primary"><DetailSection title="RUNTIME VALIDATION" className="runtime-validation"><div className="runtime-target"><div><span>TARGET</span><code>/api/v1/users</code></div><div><span>METHOD</span><strong>POST</strong></div></div><div className="runtime-exchange"><div className="runtime-pane"><span>REQUEST</span><code>POST /api/v1/users</code><pre>{`{\n  "id": "1'"\n}`}</pre></div><div className="runtime-direction">→</div><div className="runtime-pane response"><span>RESPONSE</span><strong>500 Internal Server Error</strong><code>842 ms</code><pre>{`{\n  "error": "database query failed"\n}`}</pre></div><div className="runtime-direction">→</div><div className="runtime-verdict"><span>VALIDATION</span><Status tone="warning">Reproduced</Status><strong>CVSS 9.8</strong><small>Behavior reproduced by DAST</small></div></div></DetailSection>
    <div><DetailSection title="ACTIVE TESTING STATUS"><div className="dast-pipeline">{[["Discovery","complete"],["Endpoint Inventory","complete"],["Active Testing","active"],["Finding Processing","pending"],["Verification","pending"]].map(([n,s])=><div className={s} key={n}><i>{s==="complete"?"✓":s==="active"?"●":"○"}</i><span>{n}</span></div>)}</div></DetailSection>
    <DetailSection title="PRIORITY RESULTS"><div className="priority-results">{results.map(r=><button className={selectedResult===r[0]?"selected":""} onClick={()=>setSelectedResult(r[0])} key={r[0]}><code>{r[0]}</code><strong>{r[2]}</strong><Severity level={r[4] as any}/></button>)}</div></DetailSection></div></div>
    <DetailSection title="DAST FINDINGS"><div className="analysis-table-scroll"><div className="analysis-table dast-table"><div className="analysis-table-head"><span>Endpoint</span><span>Method</span><span>Plugin</span><span>Response</span><span>Severity</span><span>Validation</span></div>{results.map(r=><button className={selectedResult===r[0]?"selected":""} onClick={()=>setSelectedResult(r[0])} key={r[0]}><code>{r[0]}</code><code>{r[1]}</code><strong>{r[2]}</strong><code>{r[3]}</code><Severity level={r[4] as any}/><Status tone="success">{r[5]}</Status></button>)}</div></div></DetailSection>
  </>;
}

function SCAPage() {
  const [selectedPackage,setSelectedPackage] = useState("log4j-core");
  const dependencies = [["Application","sentinel-api","1.8.4","direct"],["Direct","spring-boot","3.1.2","direct"],["Transitive","log4j-core","2.14.1","critical"],["Advisory","CVE-2021-44228","Fixed 2.17.1","cve"]];
  const rows = [["log4j-core","2.14.1","2.17.1","Maven","CVE-2021-44228","Critical"],["xz-utils","5.6.0","5.6.2","Debian","CVE-2024-3094","Critical"],["jsonwebtoken","8.5.0","9.0.0","npm","CVE-2022-23529","High"],["requests","2.28.0","2.31.0","PyPI","CVE-2023-32681","Medium"]];
  return <><div className="page-heading"><div><div className="eyebrow">SOFTWARE COMPOSITION ANALYSIS</div><div className="page-title">Dependency Intelligence</div><div className="page-subtitle">Prioritize vulnerable dependencies by reachability and exploit intelligence.</div></div><div className="heading-actions"><Button icon="settings">Policies</Button><Button variant="primary" icon="scan">Run Analysis</Button></div></div>
    <SecurityMetrics items={[["DEPENDENCIES","12,486"],["VULNERABLE","214"],["KEV / EXPLOITED","18"],["REQUIRES ACTION","176"]]}/>
    <div className="sca-primary"><DetailSection title="DEPENDENCY GRAPH" className="dependency-graph-section"><div className="dependency-scroll"><div className="dependency-graph">{dependencies.map((d,i)=><div className="dependency-step" key={d[1]}><button className={`dependency-node dep-${d[3]} ${selectedPackage===d[1]?"selected":""}`} onClick={()=>setSelectedPackage(d[1])}><span>{d[0]}</span><strong>{d[1]}</strong><code>{d[2]}</code></button>{i<dependencies.length-1&&<b>→</b>}</div>)}</div></div><div className="dependency-legend"><span><i/>Direct</span><span><i className="transitive"/>Transitive</span><span><i className="vulnerable"/>Vulnerable</span><span><i className="critical"/>Critical</span></div></DetailSection>
    <div><DetailSection title="DEPENDENCY RISK"><div className="dependency-risk">{[["Critical","18",92],["High","47",74],["Medium","96",56],["Low","53",34]].map(([s,n,w])=><div key={s}><span>{s}</span><i><b className={`spectrum-${String(s).toLowerCase()}`} style={{width:`${w}%`}}/></i><strong>{n}</strong></div>)}</div></DetailSection>
    <DetailSection title="SBOM"><div className="sbom-summary"><div><span>Format</span><strong>CycloneDX</strong></div><div><span>Components</span><strong>12,486</strong></div><div><span>Last generated</span><strong>2 minutes ago</strong></div><div><Button>View SBOM</Button><Button>Export SBOM</Button></div></div></DetailSection></div></div>
    <DetailSection title="PRIORITY RESULTS"><div className="analysis-table-scroll"><div className="analysis-table sca-table"><div className="analysis-table-head"><span>Package</span><span>Installed</span><span>Fixed version</span><span>Ecosystem</span><span>CVE / Advisory</span><span>Risk</span></div>{rows.map(r=><button className={selectedPackage===r[0]?"selected":""} onClick={()=>setSelectedPackage(r[0])} key={r[0]}><strong className="mono">{r[0]}</strong><code>{r[1]}</code><code>{r[2]}</code><span>{r[3]}</span><code>{r[4]}</code><Severity level={r[5] as any}/></button>)}</div></div></DetailSection>
  </>;
}

function ThreatIntelligencePhase2Page() {
  const [selectedCve,setSelectedCve] = useState("CVE-2024-3094");
  const watched = [["CVE-2024-3094","XZ Utils supply-chain compromise","94.2%","14","Critical"],["CVE-2023-4863","WebP heap buffer overflow","88.1%","7","High"],["CVE-2024-3400","PAN-OS command injection","97.0%","2","High"]];
  return <><div className="page-heading"><div><div className="eyebrow">EXTERNAL RISK INTELLIGENCE</div><div className="page-title">Threat Intelligence</div><div className="page-subtitle">Correlate active threats, exploited vulnerabilities and affected Sentinal assets.</div></div><Button icon="settings">Manage Feeds</Button></div>
    <div className="intel-search phase2-search"><Icon name="search"/><div><span>INTELLIGENCE SEARCH</span><strong>Search CVE, package, vendor, campaign or indicator...</strong></div><kbd>CTRL + /</kbd></div>
    <div className="threat-phase2-layout"><DetailSection title="ACTIVE INTELLIGENCE SIGNAL" className="threat-signal"><div className="threat-signal-main"><div><code>{selectedCve}</code><Severity level="Critical"/></div><div className="threat-signal-title">XZ Utils supply-chain compromise</div><p>Malicious code was introduced into specific upstream release archives. Sentinal has identified affected dependencies in the observed software inventory.</p><div className="threat-facts">{[["EPSS","94.2%"],["KEV","Confirmed"],["Affected Assets","14"],["Affected Dependencies","8"],["Exploit Availability","Unknown"]].map(([a,b])=><div key={a}><span>{a}</span><strong className={b==="Unknown"?"unknown":""}>{b}</strong></div>)}</div></div></DetailSection>
    <DetailSection title="ORGANIZATION EXPOSURE"><div className="org-exposure"><div className="exposure-total"><strong>14</strong><span>Affected Assets</span></div><div className="exposure-breakdown"><div><Severity level="Critical"/><b>3</b></div><div><Severity level="High"/><b>8</b></div><div><span>KEV</span><b>Yes</b></div></div></div></DetailSection></div>
    <div className="threat-detail-layout"><DetailSection title="WATCHED VULNERABILITIES"><div className="intelligence-table"><div className="intelligence-head"><span>CVE</span><span>Title</span><span>EPSS</span><span>Affected Assets</span><span>Severity</span></div>{watched.map(r=><button className={selectedCve===r[0]?"selected":""} onClick={()=>setSelectedCve(r[0])} key={r[0]}><code>{r[0]}</code><strong>{r[1]}</strong><span>{r[2]}</span><span>{r[3]}</span><Severity level={r[4] as any}/></button>)}</div></DetailSection>
    <DetailSection title="INTELLIGENCE DETAIL"><div className="intelligence-detail"><p>Backdoored release archives may alter authentication behavior on affected Linux systems. Package presence alone does not confirm exploitation.</p><div className="fact-list">{[["Affected products","XZ Utils 5.6.0–5.6.1"],["Affected Sentinal assets","14 observed"],["Affected dependencies","8 packages"],["EPSS","94.2%"],["KEV","Confirmed"],["Vendor remediation","Upgrade to 5.6.2 or vendor-fixed package"],["Source","CISA KEV · Vendor advisory"],["Last updated","14:28:43 UTC"],["Confidence","High"]].map(([a,b])=><div key={a}><span>{a}</span><strong className={a==="Last updated"||a==="Source"?"mono":""}>{b}</strong></div>)}</div></div></DetailSection></div>
  </>;
}

function AISecurityAnalystPhase2Page({
  initialScanId,
  initialFinding,
  onSelectScan,
}: {
  initialScanId: string | null;
  initialFinding: FindingRecord | null;
  onSelectScan: (scanId: string) => void;
}) {
  const [serviceStatus, setServiceStatus] = useState<"loading"|"disabled"|"ready"|"error">("loading");
  const [aiEnabled, setAiEnabled] = useState(false);
  const [savingConfig, setSavingConfig] = useState(false);
  const [testingConnection, setTestingConnection] = useState(false);
  const [provider, setProvider] = useState<"gemini"|"ollama"|"">("");
  const [model, setModel] = useState("");
  const [serviceMessage, setServiceMessage] = useState("");
  const [availableScans, setAvailableScans] = useState<ScanStatus[]>([]);
  const [scanId, setScanId] = useState(
    initialScanId || String(initialFinding?.scan_id || ""),
  );
  const [scan, setScan] = useState<ScanDetail | null>(null);
  const [scanLoading, setScanLoading] = useState(false);
  const [scanError, setScanError] = useState("");
  const [findingKey, setFindingKey] = useState("");
  const [analysis, setAnalysis] = useState<AIAnalysis | null>(null);
  const [scanAnalysis, setScanAnalysis] = useState<AIAnalysis | null>(null);
  const [requestState, setRequestState] = useState<"ready"|"analyzing"|"error">("ready");
  const [analysisError, setAnalysisError] = useState("");
  const [reportQuestion, setReportQuestion] = useState("");
  const [reportAnswer, setReportAnswer] = useState<AIReportAnswer | null>(null);
  const [askingReport, setAskingReport] = useState(false);
  const [reportQuestionError, setReportQuestionError] = useState("");

  const scanSummaryClearKey = (id: string) => `sentinal.aiAnalyst.cleared.scan.${encodeURIComponent(id)}`;
  const findingClearKey = (id: string, identity: string) =>
    `sentinal.aiAnalyst.cleared.finding.${encodeURIComponent(id)}.${encodeURIComponent(identity)}`;
  const isScanSummaryCleared = (id: string) => sessionStorage.getItem(scanSummaryClearKey(id)) === "1";
  const isFindingCleared = (id: string, identity: string) =>
    Boolean(identity) && sessionStorage.getItem(findingClearKey(id, identity)) === "1";

  useEffect(() => {
    let mounted = true;
    void api.aiAnalystStatus().then(result => {
      if (!mounted) return;
      setServiceStatus(result.status);
      setAiEnabled(result.enabled);
      setProvider(result.provider || "");
      setModel(result.model || "");
      setServiceMessage(result.reason || "");
    }).catch(reason => {
      if (!mounted) return;
      setServiceStatus("error");
      setServiceMessage(reason instanceof Error ? reason.message : "Could not read AI service status.");
    });
    void api.overview().then(result => {
      if (!mounted) return;
      const completedScans = (result.active_scans?.recent || [])
        .filter(item => item.status?.toLowerCase() === "completed" && item.scan_id);
      setAvailableScans(completedScans);
      const preferredScanId = initialScanId
        || String(initialFinding?.scan_id || "")
        || completedScans[0]?.scan_id
        || "";
      setScanId(current => current || preferredScanId);
    }).catch(reason => {
      if (!mounted) return;
      setScanError(reason instanceof Error ? reason.message : "Could not load completed scans.");
    });
    return () => { mounted = false; };
  }, [initialScanId, initialFinding?.scan_id]);

  useEffect(() => {
    if (initialScanId && initialScanId !== scanId) setScanId(initialScanId);
  }, [initialScanId, scanId]);

  useEffect(() => {
    if (!scanId) {
      setScan(null);
      setFindingKey("");
      setAnalysis(null);
      return;
    }
    let mounted = true;
    setScanLoading(true);
    setScanError("");
    setAnalysisError("");
    void api.scan(scanId).then(result => {
      if (!mounted) return;
      setScan(result);
      setScanAnalysis(isScanSummaryCleared(scanId) ? null : result.ai_analysis || null);
      const findings = result.canonical_findings || result.findings || [];
      const preferredKey = initialFinding?.scan_id === scanId
        ? String(initialFinding.fingerprint || initialFinding.finding_id || initialFinding.id || "")
        : "";
      const selected = findings.find(item =>
        preferredKey && [item.fingerprint, item.finding_id, item.id].some(
          value => value !== undefined && String(value) === preferredKey,
        )
      ) || findings[0];
      const key = selected
        ? String(selected.fingerprint || selected.finding_id || selected.id || "")
        : "";
      setFindingKey(key);
      setAnalysis(selected && !isFindingCleared(scanId, key) ? selected.ai_analysis || null : null);
      setRequestState("ready");
    }).catch(reason => {
      if (!mounted) return;
      setScan(null);
      setScanAnalysis(null);
      setScanError(reason instanceof Error ? reason.message : "Could not load scan findings.");
    }).finally(() => {
      if (mounted) setScanLoading(false);
    });
    return () => { mounted = false; };
  }, [scanId, initialFinding]);

  const findings = scan?.canonical_findings || scan?.findings || [];
  const selectedFinding = findings.find(item =>
    [item.fingerprint, item.finding_id, item.id].some(
      value => value !== undefined && String(value) === findingKey,
    )
  ) || null;

  useEffect(() => {
    setAnalysis(selectedFinding && !isFindingCleared(scanId, findingKey)
      ? selectedFinding.ai_analysis || null
      : null);
    setAnalysisError("");
    setRequestState("ready");
  }, [findingKey, scanId]);

  const displayedStatus = serviceStatus === "disabled"
    ? "Disabled"
    : serviceStatus === "error"
    ? "Error"
    : serviceStatus === "loading"
    ? "Checking"
    : requestState === "analyzing"
    ? "Analyzing"
    : requestState === "error"
    ? "Error"
    : analysis?.status === "available" || scanAnalysis?.status === "available"
    ? "Completed"
    : "Ready";

  const selectFinding = (value: string) => {
    setFindingKey(value);
    const nextFinding = findings.find(item =>
      [item.fingerprint, item.finding_id, item.id].some(
        candidate => candidate !== undefined && String(candidate) === value,
      )
    );
    setAnalysis(nextFinding && !isFindingCleared(scanId, value)
      ? nextFinding.ai_analysis || null
      : null);
    setRequestState("ready");
    setAnalysisError("");
  };

  const analyze = async () => {
    if (serviceStatus !== "ready" || !scanId || !findingKey || requestState === "analyzing" || askingReport) return;
    setRequestState("analyzing");
    setAnalysisError("");
    try {
      const result = await api.analyzeFinding(scanId, findingKey);
      const nextAnalysis = result.finding?.ai_analysis || result;
      setAnalysis(nextAnalysis);
      if (nextAnalysis.status === "disabled") {
        setServiceStatus("disabled");
      } else if (nextAnalysis.status !== "available") {
        setRequestState("error");
        setAnalysisError(nextAnalysis.reason || "The AI provider did not return an analysis.");
      } else {
        sessionStorage.removeItem(findingClearKey(scanId, findingKey));
        setScan(current => {
          if (!current) return current;
          const canonical = current.canonical_findings || current.findings || [];
          const updated = canonical.map(item =>
            findingIdentity(item) === findingKey
              ? { ...item, ai_analysis: nextAnalysis }
              : item
          );
          return { ...current, canonical_findings: updated };
        });
        setRequestState("ready");
      }
    } catch (reason) {
      setRequestState("error");
      setAnalysisError(reason instanceof Error ? reason.message : "AI analysis request failed.");
    }
  };

  const analyzeScan = async () => {
    if (serviceStatus !== "ready" || !scanId || requestState === "analyzing" || askingReport) return;
    setRequestState("analyzing");
    setAnalysisError("");
    try {
      const result = await api.analyzeScan(scanId);
      setScanAnalysis(result);
      if (result.status === "disabled") {
        setServiceStatus("disabled");
      } else if (result.status !== "available") {
        setRequestState("error");
        setAnalysisError(result.reason || "The AI provider did not return a scan summary.");
      } else {
        sessionStorage.removeItem(scanSummaryClearKey(scanId));
        setScan(current => current ? { ...current, ai_analysis: result } : current);
        setRequestState("ready");
      }
    } catch (reason) {
      setRequestState("error");
      setAnalysisError(reason instanceof Error ? reason.message : "AI scan summary request failed.");
    }
  };

  const clearResults = () => {
    if (scanId) {
      sessionStorage.setItem(scanSummaryClearKey(scanId), "1");
      if (findingKey) sessionStorage.setItem(findingClearKey(scanId, findingKey), "1");
    }
    setAnalysis(null);
    setScanAnalysis(null);
    setAnalysisError("");
    setReportAnswer(null);
    setReportQuestionError("");
    setRequestState("ready");
    setScan(current => {
      if (!current) return current;
      const { ai_analysis: _clearedAnalysis, ...scanWithoutAnalysis } = current;
      return scanWithoutAnalysis;
    });
  };

  const toggleAI = async () => {
    setSavingConfig(true);
    setServiceMessage("");
    try {
      const result = await api.updateAIAnalystConfig(!aiEnabled);
      setServiceStatus(result.status);
      setAiEnabled(result.enabled);
      setProvider(result.provider || "");
      setModel(result.model || "");
      setServiceMessage(result.reason || "");
    } catch (reason) {
      setServiceStatus("error");
      setServiceMessage(reason instanceof Error ? reason.message : "Could not update AI service configuration.");
    } finally {
      setSavingConfig(false);
    }
  };

  const testAIConnection = async () => {
    setTestingConnection(true);
    setServiceMessage("");
    try {
      const result = await api.aiAnalystStatus();
      setServiceStatus(result.status);
      setAiEnabled(result.enabled);
      setProvider(result.provider || "");
      setModel(result.model || "");
      setServiceMessage(result.reason || "");
    } catch (reason) {
      setServiceStatus("error");
      setServiceMessage(reason instanceof Error ? reason.message : "Could not test the AI connection.");
    } finally {
      setTestingConnection(false);
    }
  };

  const askReportQuestion = async () => {
    const question = reportQuestion.trim();
    if (
      serviceStatus !== "ready"
      || !scanId
      || !question
      || question.length > 500
      || requestState === "analyzing"
      || askingReport
    ) return;
    setAskingReport(true);
    setReportQuestionError("");
    setReportAnswer(null);
    try {
      const result = await api.askAIReportQuestion(scanId, question);
      setReportAnswer(result);
      if (result.status !== "available") {
        setReportQuestionError(result.reason || "The report question could not be answered.");
      }
    } catch (reason) {
      setReportQuestionError(reason instanceof Error ? reason.message : "The report question failed.");
    } finally {
      setAskingReport(false);
    }
  };

  const findingIdentity = (finding: FindingRecord) =>
    String(finding.fingerprint || finding.finding_id || finding.id || "");
  const statusTone = displayedStatus === "Completed" || displayedStatus === "Ready"
    ? "success"
    : displayedStatus === "Analyzing"
    ? "info"
    : "warning";
  const configError = serviceMessage === "gemini_api_key_missing"
    ? "Gemini is enabled, but GEMINI_API_KEY is not configured on the backend."
    : serviceMessage === "ollama_unavailable"
    ? "Ollama is not reachable at OLLAMA_BASE_URL. Start Ollama and verify the configured URL before requesting analysis."
    : serviceMessage === "ollama_model_not_installed"
    ? `The configured Ollama model "${model}" is not installed. Run "ollama pull ${model}" on the Ollama host.`
    : serviceMessage === "ollama_invalid_response"
    ? "Ollama returned an unexpected response. Check OLLAMA_BASE_URL and the local Ollama service."
    : serviceMessage === "model_not_configured"
    ? "The AI model is not configured on the backend."
    : serviceMessage;
  const analysisErrorMessage: Record<string, string> = {
    invalid_api_key: "Gemini rejected the configured API key. Check the backend key configuration.",
    provider_access_denied: "The AI provider denied access to the configured model.",
    provider_timeout: "The AI provider request timed out. You can retry the analysis.",
    ollama_unavailable: "Ollama is not reachable at OLLAMA_BASE_URL. Start Ollama and verify the configured URL before retrying.",
    invalid_response: "The AI provider returned a response that did not match the required schema.",
    provider_error: "The AI provider could not complete the request. Scanner results are unchanged.",
  };
  const formatFactLabel = (value: string) =>
    value.replace(/_/g, " ").toLowerCase().replace(/\b\w/g, letter => letter.toUpperCase());
  const riskFacts = selectedFinding ? ([
    ["Scanner confidence", selectedFinding.confidence === undefined
      ? "Not supplied"
      : `${fieldText(selectedFinding.confidence)}%`],
    ["Severity", formatFactLabel(fieldText(selectedFinding.severity))],
    ["CVSS", fieldText(selectedFinding.cvss_score)],
    ["CVSS assessment", formatFactLabel(fieldText(selectedFinding.cvss_assessment_status))],
    ["CVSS assessment reason", fieldText(selectedFinding.cvss_assessment_reason)],
    ["Risk score", fieldText(selectedFinding.risk_score)],
    ["Risk level", formatFactLabel(fieldText(selectedFinding.risk_level))],
    ["Priority", fieldText(selectedFinding.priority)],
    ["Occurrences", fieldText(selectedFinding.occurrence_count)],
    ["Fingerprint", fieldText(selectedFinding.fingerprint)],
    ["Endpoint", findingUrl(selectedFinding)],
  ] as const).filter(([, value]) => value) : [];
  const scanOptions = scan && !availableScans.some(item => item.scan_id === scanId)
    ? [...availableScans, {
      scan_id: scan.scan_id,
      status: scan.status,
      target: scan.target,
    }]
    : availableScans;

  return <>
    <div className="page-heading">
      <div><div className="eyebrow">AI-ASSISTED SECURITY ANALYSIS</div><div className="page-title">AI Security Analyst</div><div className="page-subtitle">Provider: {provider || "not configured"} · Model: {model || "not configured"}. Scanner facts remain authoritative and separate.</div></div>
      <div className="heading-actions">
        <Button variant="secondary" onClick={() => void testAIConnection()} disabled={testingConnection || savingConfig || serviceStatus === "loading" || requestState === "analyzing" || askingReport}>
          {testingConnection ? "Checking…" : "Test connection"}
        </Button>
        <Button variant={aiEnabled ? "secondary" : "primary"} onClick={() => void toggleAI()} disabled={serviceStatus === "loading" || savingConfig || testingConnection}>
          {savingConfig ? "Updating…" : aiEnabled ? "Disable AI" : "Enable AI"}
        </Button>
        <Status tone={statusTone}>{displayedStatus}</Status>
      </div>
    </div>
    <div className="ai-phase2-workspace">
      <DetailSection title="INVESTIGATION CONTEXT" className="ai-context-panel">
        <label className="ai-selection-field"><span>COMPLETED SCAN</span>
          <select value={scanId} disabled={requestState === "analyzing" || askingReport} onChange={event => {
            setReportAnswer(null);
            setReportQuestionError("");
            setScanId(event.target.value);
            onSelectScan(event.target.value);
          }}>
            {!scanId && <option value="">Choose a completed scan</option>}
            {scanOptions.map(item => <option key={item.scan_id} value={item.scan_id}>{item.target || item.scan_id} · {item.scan_id}</option>)}
          </select>
        </label>
        <label className="ai-selection-field"><span>NORMALIZED FINDING</span>
          <select value={findingKey} onChange={event => selectFinding(event.target.value)} disabled={!findings.length || requestState === "analyzing" || askingReport}>
            {!findings.length && <option value="">No findings in this scan</option>}
            {findings.map((item, index) => {
              const identity = findingIdentity(item);
              return <option key={`${identity}-${index}`} value={identity}>{findingName(item)} · {item.severity || "Unknown"}</option>;
            })}
          </select>
        </label>
        {scanLoading && <ApiMessage tone="neutral">Loading persisted findings and risk data…</ApiMessage>}
        {scanError && <ApiMessage>{scanError}</ApiMessage>}
        {serviceStatus === "disabled" && <ApiMessage tone="neutral">AI Security Analyst is disabled. Enable it here to update the backend runtime configuration. This toggle resets when the backend restarts; set SECPROBE_AI_ENABLED in backend/.env to persist the default.</ApiMessage>}
        {serviceStatus === "error" && <ApiMessage>{configError}</ApiMessage>}
        <div className="ai-context-actions">
          <Button onClick={()=>void analyzeScan()} disabled={serviceStatus !== "ready" || !scanId || requestState === "analyzing" || askingReport}>
            {scanAnalysis?.status === "available" ? "Refresh scan summary" : "Analyze scan"}
          </Button>
          <Button variant="primary" onClick={()=>void analyze()} disabled={serviceStatus !== "ready" || !selectedFinding || requestState === "analyzing" || askingReport}>
            {requestState === "analyzing" ? "Analyzing…" : analysis?.status === "available" ? "Refresh analysis" : "Analyze finding"}
          </Button>
        </div>
      </DetailSection>

      <DetailSection title="AI-GENERATED ANALYSIS" className="ai-generated-panel">
        <div className="ai-context-actions ai-result-actions">
          <Button
            variant="secondary"
            onClick={clearResults}
            disabled={requestState === "analyzing" || askingReport || (!analysis && !scanAnalysis && !analysisError && !reportAnswer && !reportQuestionError)}
          >
            Clear results
          </Button>
        </div>
        {analysis?.status === "available" || scanAnalysis?.status === "available" ? <>
          <div className="ai-generated-banner"><Icon name="spark" size={16}/><div><strong>AI-GENERATED ADVISORY — NOT VERIFIED EVIDENCE</strong><span>This interpretation does not change scanner findings or risk scores.</span></div></div>
          {scanAnalysis?.status === "available" && <>
            <div className="generated-section"><span>EXECUTIVE SUMMARY</span><p>{scanAnalysis.executive_summary}</p></div>
            <div className="generated-section"><span>SCAN SECURITY POSTURE</span><p>{scanAnalysis.security_posture}</p></div>
            {!!scanAnalysis.key_risks?.length && <div className="generated-section"><span>KEY RISKS FROM RISK ENGINE OUTPUT</span><ul>{scanAnalysis.key_risks.map((risk, index)=><li key={`${index}-${risk}`}>{risk}</li>)}</ul></div>}
            {!!scanAnalysis.priority_actions?.length && <div className="generated-section"><span>PRIORITY ACTIONS</span><ul>{scanAnalysis.priority_actions.map((action, index)=><li key={`${index}-${action}`}>{action}</li>)}</ul></div>}
            {!!scanAnalysis.recommended_actions?.length && <div className="generated-section"><span>RECOMMENDED ACTIONS</span><ul>{scanAnalysis.recommended_actions.map((action, index)=><li key={`${index}-${action}`}>{action}</li>)}</ul></div>}
            {!!scanAnalysis.overall_observations?.length && <div className="generated-section"><span>OBSERVATIONS</span><ul>{scanAnalysis.overall_observations.map((observation, index)=><li key={`${index}-${observation}`}>{observation}</li>)}</ul></div>}
          </>}
          {analysis?.status === "available" && <>
          {[
            ["AI SUMMARY", analysis.summary],
            ["TECHNICAL ANALYSIS", analysis.technical_explanation],
            ["BUSINESS IMPACT", analysis.business_impact],
            ["EXPLOIT SCENARIO", analysis.exploit_scenario],
            ["REMEDIATION", analysis.remediation],
            ["DEVELOPER FIX", analysis.developer_fix],
          ].map(([title, copy]) => copy ? <div className="generated-section" key={title}><span>{title}</span><p>{copy}</p></div> : null)}
          <div className="generated-section"><span>AI CONFIDENCE</span><p>{analysis.ai_confidence ?? "Not provided"}% · AI-generated assessment, separate from scanner confidence.</p></div>
          <div className="generated-section"><span>FALSE-POSITIVE ASSESSMENT</span><p>{analysis.false_positive_assessment || "Not provided"} · Advisory only; verify against the scanner evidence.</p></div>
          {!!analysis.validation_steps?.length && <div className="generated-section"><span>VALIDATION</span><ol>{analysis.validation_steps.map((step, index)=><li key={`${index}-${step}`}>{step}</li>)}</ol></div>}
          {!!analysis.references?.length && <div className="generated-section"><span>REFERENCES</span><ul>{analysis.references.map((reference, index)=><li key={`${index}-${reference}`}>{reference}</li>)}</ul></div>}
          </>}
        </> : requestState === "analyzing"
        ? <div className="ai-analysis-state"><Icon name="activity" size={24}/><strong>Analyzing</strong><p>{provider || "The configured AI provider"} is interpreting the selected normalized finding and its redacted evidence.</p></div>
        : requestState === "error"
        ? <div className="ai-analysis-state state-failed"><Icon name="exception" size={24}/><strong>Analysis error</strong><p>{analysisErrorMessage[analysisError] || analysisError || `${provider || "AI provider"} analysis failed. Scanner data remains unchanged.`}</p></div>
        : serviceStatus === "disabled"
        ? <div className="ai-analysis-state"><Icon name="intel" size={24}/><strong>Disabled</strong><p>Enable the analyst above. To keep the setting after a backend restart, set SECPROBE_AI_ENABLED in backend configuration.</p></div>
        : serviceStatus === "error"
        ? <div className="ai-analysis-state state-failed"><Icon name="exception" size={24}/><strong>Not ready</strong><p>{configError}</p></div>
        : !selectedFinding
        ? <div className="ai-analysis-state"><Icon name="intel" size={24}/><strong>Select a finding</strong><p>Choose a completed scan with normalized findings to start an on-demand analysis.</p></div>
        : <div className="ai-analysis-state"><Icon name="intel" size={24}/><strong>Ready</strong><p>Analysis is on demand. Request it to generate an advisory from this finding's actual evidence.</p></div>}
        <div className="ai-report-question">
          <label><span>ASK ABOUT THIS REPORT</span>
            <textarea
              value={reportQuestion}
              maxLength={500}
              rows={3}
              placeholder="Ask about recorded findings, CVSS, remediation, or assessment limitations."
              disabled={serviceStatus !== "ready" || requestState === "analyzing" || askingReport}
              onChange={event => setReportQuestion(event.target.value)}
            />
          </label>
          <div className="ai-report-question-controls">
            <span>{reportQuestion.length}/500 · Uses saved assessment evidence only</span>
            <Button
              variant="secondary"
              onClick={() => void askReportQuestion()}
              disabled={serviceStatus !== "ready" || !scanId || !reportQuestion.trim() || requestState === "analyzing" || askingReport}
            >
              {askingReport ? "Asking…" : "Ask report"}
            </Button>
          </div>
          {reportQuestionError && <ApiMessage>{analysisErrorMessage[reportQuestionError] || reportQuestionError}</ApiMessage>}
          {reportAnswer?.status === "available" && <div className="ai-report-answer">
            <div className="generated-section"><span>{reportAnswer.answer_source === "saved_evidence" ? "SAVED ASSESSMENT FACTS" : "REPORT ANSWER · AI ADVISORY"}</span><p>{reportAnswer.answer}</p></div>
            {!!reportAnswer.supporting_findings?.length && <div className="generated-section"><span>SUPPORTING FINDINGS</span><ul>{reportAnswer.supporting_findings.map((name, index) => <li key={`${name}-${index}`}>{name}</li>)}</ul></div>}
            {!!reportAnswer.recorded_cvss?.length && <div className="generated-section"><span>RECORDED CVSS · SCANNER DATA, NOT AI-GENERATED</span><ul>{reportAnswer.recorded_cvss.map((fact, index) => <li key={`${fact.finding_name}-${index}`}><strong>{fact.finding_name}</strong> · CVSS {fact.score} ({fact.severity}){fact.components.length > 0 && <span> · {fact.components.map(component => `${component.metric}: ${component.value}`).join("; ")}</span>}{fact.vector && <small className="mono"> · {fact.vector}</small>}</li>)}</ul></div>}
            {reportAnswer.limitations && <div className="generated-section"><span>ASSESSMENT LIMITATIONS</span><p>{reportAnswer.limitations}</p></div>}
          </div>}
        </div>
      </DetailSection>

      <DetailSection title="VERIFIED SCANNER FACTS" className="verified-facts-panel">
        <div className="verified-banner"><Icon name="shield" size={15}/>Authoritative scanner output · not AI-generated</div>
        {selectedFinding ? <>
          <div className="verified-fact"><span>Finding</span><strong>{findingName(selectedFinding)}</strong></div>
          {riskFacts.map(([label, value])=><div className="verified-fact" key={label}><span>{label}</span><strong className={["Endpoint","Fingerprint"].includes(label)?"mono":""}>{value}</strong></div>)}
          {!!findingEvidence(selectedFinding) && <div className="verified-fact"><span>Evidence</span><strong>{findingEvidence(selectedFinding)}</strong></div>}
        </> : <ApiMessage tone="neutral">No finding selected.</ApiMessage>}
      </DetailSection>
    </div>
    <div className="ai-trust-footer"><Icon name="shield" size={16}/><div><strong>AI analysis cannot alter severity, CVSS, scanner confidence, fingerprint, risk, priority, occurrences, or source engine.</strong><span>All generated text is advisory and must not be treated as verified evidence.</span></div></div>
  </>;
}

function AnalysisWorkspace({ type }: { type: "SAST" | "DAST" | "SCA / Dependencies" }) {
  const configs = {
    SAST: {
      eyebrow: "STATIC APPLICATION SECURITY",
      title: "Source Risk Analysis",
      subtitle: "Trace exploitable code paths from source to production.",
      metrics: [["Projects","42"],["Files analyzed","184K"],["Open findings","386"],["Critical","12"]],
      columns: ["RULE / FINDING","LANGUAGE","LOCATION","CWE","SEVERITY","FLOW STATUS"],
      rows: [
        ["Hardcoded cloud credentials","TypeScript","src/config/aws.ts:42","CWE-798","Critical","Reachable"],
        ["SQL query from user input","Java","UserRepository.java:118","CWE-89","Critical","Exploitable"],
        ["Weak cryptographic algorithm","Python","crypto/legacy.py:71","CWE-327","High","Confirmed"],
        ["Unvalidated redirect target","Go","handler/auth.go:204","CWE-601","Medium","Review"],
      ],
    },
    DAST: {
      eyebrow: "DYNAMIC APPLICATION SECURITY",
      title: "Runtime Attack Validation",
      subtitle: "Validate exploitable behavior across live applications and APIs.",
      metrics: [["Endpoints","3,842"],["Requests / 24h","128K"],["Validated","94"],["Errors","7"]],
      columns: ["ENDPOINT","METHOD","PLUGIN","RESPONSE","SEVERITY","VALIDATION"],
      rows: [
        ["/api/v1/users","POST","SQL Injection","500 · 842ms","Critical","Reproduced"],
        ["/files/export","GET","Path Traversal","200 · 214ms","High","Reproduced"],
        ["/oauth/callback","GET","Open Redirect","302 · 91ms","Medium","Confirmed"],
        ["/graphql","POST","Introspection Enabled","200 · 180ms","Low","Observed"],
      ],
    },
    "SCA / Dependencies": {
      eyebrow: "SOFTWARE COMPOSITION ANALYSIS",
      title: "Dependency Intelligence",
      subtitle: "Prioritize vulnerable packages by reachability and exploit intelligence.",
      metrics: [["Dependencies","12,486"],["Vulnerable","214"],["KEV linked","18"],["Fix available","176"]],
      columns: ["PACKAGE","INSTALLED","FIXED VERSION","ECOSYSTEM","CVE / ADVISORY","RISK"],
      rows: [
        ["log4j-core","2.14.1","2.17.1","Maven","CVE-2021-44228","Critical"],
        ["xz-utils","5.6.0","5.6.2","Debian","CVE-2024-3094","Critical"],
        ["jsonwebtoken","8.5.0","9.0.0","npm","CVE-2022-23529","High"],
        ["requests","2.28.0","2.31.0","PyPI","CVE-2023-32681","Medium"],
      ],
    },
  } as const;
  const config = configs[type];
  return <><div className="page-heading"><div><div className="eyebrow">{config.eyebrow}</div><div className="page-title">{config.title}</div><div className="page-subtitle">{config.subtitle}</div></div><div className="heading-actions"><Button icon="filter">Policies</Button><Button variant="primary" icon="scan">Run analysis</Button></div></div>
    <div className={`module-metric-row analysis-${type.split(" ")[0].toLowerCase()}`}>{config.metrics.map(([label,value],index)=><div key={label}><span>{label}</span><strong>{value}</strong><small>{index === 3 ? "REQUIRES ACTION" : index === 2 ? "+12 THIS WEEK" : "CURRENT SCOPE"}</small></div>)}</div>
    <div className="analysis-layout"><Panel title={type === "SAST" ? "EXPLOITABLE DATA FLOWS" : type === "DAST" ? "ENDPOINT COVERAGE" : "DEPENDENCY EXPOSURE"} className="analysis-visual">
      <div className={`analysis-diagram diagram-${type.split(" ")[0].toLowerCase()}`}>
        <div className="diagram-score"><strong>{type === "SAST" ? "68%" : type === "DAST" ? "84%" : "91%"}</strong><span>{type === "SAST" ? "REACHABLE FINDINGS" : type === "DAST" ? "ROUTE COVERAGE" : "FIX COVERAGE"}</span></div>
        {[["Critical",12,88],["High",46,69],["Medium",128,48],["Low",84,31]].map(([s,n,w])=><div className="analysis-bar" key={s}><span>{s}</span><i><b className={`spectrum-${String(s).toLowerCase()}`} style={{width:`${w}%`}}/></i><strong>{n}</strong></div>)}
      </div>
    </Panel><Panel title="PRIORITY RESULTS" className="analysis-context"><div className="context-list">{config.rows.slice(0,3).map((row,index)=><div key={row[0]}><span>0{index+1}</span><div><strong>{row[0]}</strong><small className="mono">{row[2]}</small></div><Severity level={row[row.length-1] === "Critical" ? "Critical" : row[row.length-1] === "High" ? "High" : "Medium"}/></div>)}</div></Panel></div>
    <Panel title={`${type.toUpperCase()} FINDINGS`} action={<Button icon="filter">Filter results</Button>}><div className="table-scroll"><table className="data-table"><thead><tr>{config.columns.map(c=><th key={c}>{c}</th>)}<th/></tr></thead><tbody>{config.rows.map(row=><tr key={row[0]}>{row.map((cell,index)=><td className={index === 0 || index === 2 || cell.startsWith("CVE") ? "mono" : ""} key={`${row[0]}${index}`}>{index === row.length-1 && ["Critical","High","Medium","Low"].includes(cell) ? <Severity level={cell as any}/> : cell}</td>)}<td><Icon name="chevron" size={13}/></td></tr>)}</tbody></table></div></Panel>
  </>;
}

function ThreatIntelligencePage() {
  return <><div className="page-heading"><div><div className="eyebrow">EXTERNAL RISK INTELLIGENCE</div><div className="page-title">Threat Intelligence</div><div className="page-subtitle">Correlate active threats, exploited vulnerabilities, and affected Sentinal assets.</div></div><Button icon="settings">Manage feeds</Button></div>
    <div className="intel-search"><Icon name="search"/><div><span>INTELLIGENCE SEARCH</span><strong>Search CVE, package, vendor, campaign, or indicator</strong></div><kbd>CTRL + /</kbd></div>
    <div className="intel-layout"><Panel title="ACTIVE INTELLIGENCE SIGNAL"><div className="intel-hero"><div className="intel-id mono">CVE-2024-3094</div><Severity level="Critical"/><div className="intel-title">XZ Utils supply-chain compromise</div><p>Malicious code introduced into upstream release tarballs may enable unauthorized access to affected Linux systems.</p><div className="intel-tags"><span>KEV CONFIRMED</span><span>EPSS 94.2%</span><span>EXPLOIT AVAILABLE</span></div><Button variant="primary">View affected assets</Button></div></Panel>
    <Panel title="ORGANIZATION EXPOSURE"><div className="exposure-ring"><strong>14</strong><span>AFFECTED ASSETS</span></div><div className="intel-facts"><div><span>Internet facing</span><b>3</b></div><div><span>Production</span><b>8</b></div><div><span>Fix available</span><b>YES</b></div></div></Panel></div>
    <Panel title="WATCHED VULNERABILITIES"><div className="intel-watch">{[["CVE-2024-3094","XZ Utils backdoor","94.2%","14 assets"],["CVE-2023-4863","WebP heap buffer overflow","88.1%","7 assets"],["CVE-2024-3400","PAN-OS command injection","97.0%","2 assets"]].map((i,n)=><div key={i[0]}><span className="mono">{i[0]}</span><strong>{i[1]}</strong><small>EPSS {i[2]}</small><b>{i[3]}</b><Severity level={n===0 ? "Critical":"High"}/></div>)}</div></Panel>
  </>;
}

function AIAnalystPage() {
  return <><div className="page-heading"><div><div className="eyebrow">AI-ASSISTED SECURITY ANALYSIS</div><div className="page-title">AI Security Analyst</div><div className="page-subtitle">Interpret security evidence while preserving clear separation between facts and generated analysis.</div></div><Status tone="success">Analysis service available</Status></div>
    <div className="ai-workspace"><Panel title="INVESTIGATION CONTEXT" className="ai-context"><div className="ai-selector"><span>ACTIVE FINDING</span><strong>SQL Injection in user search</strong><small className="mono">api-prod-01 · FND-2024-01842</small></div>{["Scanner evidence","Asset context","Threat intelligence","Attack path"].map((x,i)=><div className="context-source" key={x}><Icon name={i===0?"scan":i===1?"assets":i===2?"intel":"route"} size={14}/><span>{x}</span><Status tone="success">Included</Status></div>)}</Panel>
    <Panel title="AI-GENERATED INTERPRETATION" className="ai-analysis"><div className="ai-disclaimer"><Icon name="spark" size={15}/>Generated output is separate from verified scanner evidence</div><div className="analysis-empty"><Icon name="intel" size={22}/><strong>No analysis has been generated</strong><p>Select verified evidence and request an analysis when the Sentinal analysis service is connected.</p><Button variant="secondary">Analysis unavailable</Button></div></Panel>
    <Panel title="VERIFIED BACKEND FACTS" className="ai-facts">{[["CVSS","9.8"],["KEV","Confirmed"],["Endpoint","POST /api/v1/users"],["Asset","api-prod-01"],["Last verified","14:32:11 UTC"]].map(([a,b])=><div key={a}><span>{a}</span><strong className={["Endpoint","Asset","Last verified"].includes(a)?"mono":""}>{b}</strong></div>)}</Panel></div>
  </>;
}

function RemediationPage() {
  const columns = [
    ["NEW",[["SQL Injection","api-prod-01","Critical"],["XZ Utils backdoor","internal-git","Critical"]]],
    ["TRIAGED",[["Path Traversal","web-prod-01","High"],["Weak TLS cipher","legacy-gateway","Medium"]]],
    ["IN PROGRESS",[["Open redirect","auth-service","Medium"],["CORS policy","staging-api","High"]]],
    ["RESOLVED",[["Outdated OpenSSL","payments-worker","Medium"]]],
  ] as const;
  return <><div className="page-heading"><div><div className="eyebrow">RESPONSE ORCHESTRATION</div><div className="page-title">Remediation Queue</div><div className="page-subtitle">Coordinate ownership, SLA commitments, and security fixes across engineering teams.</div></div><Button variant="primary" icon="plus">Create work item</Button></div>
    <div className="remediation-summary"><div><span>OVERDUE</span><strong className="critical-text">12</strong></div><div><span>DUE SOON</span><strong>28</strong></div><div><span>IN PROGRESS</span><strong>47</strong></div><div><span>RESOLVED / 30D</span><strong>184</strong></div><div className="sla-progress"><span>SLA COMPLIANCE</span><strong>91.2%</strong><i><b style={{width:"91.2%"}}/></i></div></div>
    <div className="kanban-board">{columns.map(([title,cards])=><section key={title}><div className="kanban-head"><span>{title}</span><b>{cards.length}</b></div>{cards.map(([name,asset,severity])=><div className="remediation-card" key={name}><Severity level={severity as any}/><strong>{name}</strong><span className="mono">{asset}</span><div><small>{title==="NEW"?"UNASSIGNED":"M. CHEN"}</small><b>{severity==="Critical"?"4H":"2D"} SLA</b></div></div>)}</section>)}</div>
  </>;
}

function RiskPage() {
  return <><div className="page-heading"><div><div className="eyebrow">RISK PRIORITIZATION</div><div className="page-title">SLA & Risk</div><div className="page-subtitle">Prioritize remediation using exploitability, exposure, business impact, and contractual SLA.</div></div><Button icon="settings">Risk model</Button></div>
    <div className="risk-workspace"><Panel title="RISK PRIORITIZATION MATRIX"><div className="risk-matrix"><span className="matrix-y">BUSINESS IMPACT</span><span className="matrix-x">LIKELIHOOD</span>{[[82,15,"18"],[65,34,"74"],[44,57,"126"],[23,78,"84"]].map(([top,left,count],i)=><div className={`risk-bubble bubble-${i}`} style={{top:`${top}%`,left:`${left}%`}} key={count}><b>{count}</b><span>findings</span></div>)}</div></Panel>
    <Panel title="SLA PERFORMANCE"><div className="sla-rings">{[["CRITICAL","78%",78],["HIGH","89%",89],["MEDIUM","94%",94],["LOW","98%",98]].map(([s,v,n])=><div key={s}><i style={{background:`conic-gradient(var(--accent) ${n}%, var(--border) 0)`}}><b>{v}</b></i><span>{s}</span></div>)}</div><div className="breach-summary"><span>ACTIVE BREACHES</span><strong>12</strong><small>4 require escalation</small></div></Panel></div>
    <Panel title="RISK-ORDERED WORK QUEUE"><FindingsTable items={[]} onSelect={()=>{}}/></Panel>
  </>;
}

function OperationsWorkspace({ type }: { type: "Exceptions" | "Security Cases" | "Security Operations" }) {
  if (type === "Exceptions") return <><div className="page-heading"><div><div className="eyebrow">GOVERNANCE & ACCEPTANCE</div><div className="page-title">Security Exceptions</div><div className="page-subtitle">Review, approve, and audit time-bound risk acceptance decisions.</div></div><Button variant="primary" icon="plus">Request exception</Button></div><div className="approval-layout"><Panel title="AWAITING REVIEW"><div className="approval-count"><strong>8</strong><span>REQUESTS</span></div><div className="approval-list">{[["Weak TLS on legacy gateway","Infrastructure","Expires in 30d"],["Unsupported PostgreSQL version","Data Platform","Expires in 14d"],["Public admin interface","Corporate IT","Expires in 7d"]].map(i=><div key={i[0]}><Icon name="exception" size={15}/><div><strong>{i[0]}</strong><span>{i[1]} · {i[2]}</span></div><Button>Review</Button></div>)}</div></Panel><Panel title="EXCEPTION HEALTH"><div className="exception-health"><div><strong>42</strong><span>APPROVED</span></div><div><strong>6</strong><span>EXPIRING</span></div><div><strong>3</strong><span>EXPIRED</span></div></div><div className="exception-note">All exceptions require an owner, business justification, expiration date, and compensating control.</div></Panel></div></>;
  if (type === "Security Cases") return <><div className="page-heading"><div><div className="eyebrow">SECURITY INVESTIGATIONS</div><div className="page-title">Security Cases</div><div className="page-subtitle">Group evidence, findings, attack paths, and analyst decisions into auditable investigations.</div></div><Button variant="primary" icon="plus">Open case</Button></div><div className="case-layout"><Panel title="CASE QUEUE"><div className="case-list">{[["CASE-1042","Potential customer data exposure","Critical","Investigating","M. Chen"],["CASE-1041","Supply-chain compromise review","High","In progress","A. Rivera"],["CASE-1038","Suspicious external asset","Medium","Open","Unassigned"]].map((c,i)=><div className={i===0?"selected":""} key={c[0]}><span className="mono">{c[0]}</span><strong>{c[1]}</strong><Severity level={c[2] as any}/><small>{c[3]} · {c[4]}</small></div>)}</div></Panel><Panel title="CASE-1042 / INVESTIGATION"><div className="case-detail"><Severity level="Critical"/><div className="case-title">Potential customer data exposure</div><p>SQL injection and excessive database privileges form a validated path to the production customer datastore.</p><div className="case-evidence"><div><strong>3</strong><span>FINDINGS</span></div><div><strong>1</strong><span>ATTACK PATH</span></div><div><strong>6</strong><span>ASSETS</span></div></div><div className="case-timeline"><span>14:34</span><p>Case assigned to Maya Chen</p><span>14:32</span><p>Critical finding attached automatically</p></div></div></Panel></div></>;
  return <><div className="page-heading"><div><div className="eyebrow">SOC EVENT OPERATIONS</div><div className="page-title">Security Operations</div><div className="page-subtitle">Triage high-confidence security events with linked assets, findings, and cases.</div></div><div className="soc-live"><i/>LIVE EVENT STREAM</div></div><div className="soc-layout"><div className="soc-rail">{[["OPEN EVENTS","124"],["CRITICAL","7"],["UNASSIGNED","19"],["OVERDUE","8"]].map(i=><div key={i[0]}><span>{i[0]}</span><strong>{i[1]}</strong></div>)}</div><Panel title="PRIORITY EVENT QUEUE"><div className="event-queue">{[["P1","Exploit activity against user API","DAST","api-prod-01","14:36:08"],["P1","New exposed management port","Drift","legacy-gateway","14:31:04"],["P2","Known malware package detected","SCA","build-runner-02","14:22:51"],["P2","Multiple authentication failures","Monitoring","admin-portal","14:18:33"]].map((e,i)=><div className={i===0?"selected":""} key={e[1]}><b>{e[0]}</b><div><strong>{e[1]}</strong><span>{e[2]} · <i className="mono">{e[3]}</i></span></div><time>{e[4]}</time><Status tone={i===0?"warning":"info"}>{i===0?"Investigating":"Open"}</Status><Icon name="chevron" size={13}/></div>)}</div></Panel></div></>;
}

function RemediationPhasePage({ navigate }: { navigate: (page: string) => void }) {
  const [selected,setSelected] = useState("SQL Injection");
  const columns = [
    ["NEW",[["SQL Injection","api-prod-01","Critical","Maya Chen","4h overdue"],["XZ Utils backdoor","internal-git","Critical","A. Rivera","Today"]]],
    ["TRIAGED",[["Path Traversal","web-prod-01","High","J. Okafor","1d left"],["Weak TLS cipher","legacy-gateway","Medium","S. Park","3d left"]]],
    ["IN PROGRESS",[["Insecure CORS","staging-api","High","Maya Chen","2d left"],["Open Redirect","auth-service","Medium","A. Rivera","4d left"]]],
    ["RESOLVED",[["Outdated OpenSSL","payments-worker","Medium","S. Park","Resolved"]]],
  ] as const;
  return <><div className="page-heading"><div><div className="eyebrow">RESPONSE ORCHESTRATION</div><div className="page-title">Remediation Queue</div><div className="page-subtitle">Coordinate ownership, SLA commitments, and security fixes.</div></div><div className="heading-actions"><Button icon="filter">Filter</Button><Button variant="primary" icon="plus">Create Work Item</Button></div></div>
    <MetricStrip items={[{label:"CRITICAL",value:"12",tone:"critical"},{label:"OVERDUE",value:"28",tone:"critical"},{label:"IN PROGRESS",value:"47"},{label:"RESOLVED",value:"184"},{label:"SLA COMPLIANCE",value:"91.2%"}]}/>
    <div className="remediation-workspace"><div className="phase-kanban">{columns.map(([title,cards])=><section key={title}><div className="phase-kanban-head"><strong>{title}</strong><span>{cards.length}</span></div>{cards.map(([finding,asset,severity,assignee,sla])=><button className={`phase-work-card ${selected===finding?"selected":""}`} onClick={()=>setSelected(finding)} key={finding}><Severity level={severity as any}/><strong>{finding}</strong><code>{asset}</code><div><span>Assignee</span><b>{assignee}</b></div><div><span>Priority</span><b>{severity}</b></div><div><span>SLA</span><b className={sla.includes("overdue")?"critical-text":""}>{sla}</b></div></button>)}</section>)}</div>
    <DetailSection title="SELECTED WORK ITEM" className="remediation-detail"><div className="selected-work-title"><Severity level="Critical"/><strong>{selected}</strong><code>api-prod-01 · FND-2024-01842</code></div><div className="status-separation"><div><span>TECHNICAL STATUS</span><Status tone="warning">Open</Status><small>Scanner finding lifecycle</small></div><div><span>REMEDIATION STATUS</span><Status tone="info">In Progress</Status><small>Engineering work lifecycle</small></div></div><div className="fact-list">{[["Assignee","Maya Chen"],["Priority","Critical"],["Due date","Today 18:00"],["SLA","4h overdue"]].map(([a,b])=><div key={a}><span>{a}</span><strong className={a==="SLA"?"critical-text":""}>{b}</strong></div>)}</div><div className="work-notes"><span>NOTES</span><p>Parameterize the affected query and add a regression test before verification.</p></div><ActivityTimeline items={[["14:40","Assigned","Maya Chen"],["14:36","Status changed","Triaged → In Progress"],["14:32","Work item created","From critical finding"]]}/><Button variant="primary" onClick={()=>navigate("Finding Detail")}>Open Finding</Button></DetailSection></div>
  </>;
}

function SLARiskPhasePage() {
  const queue = [["P1","SQL Injection","api-prod-01","9.8","Internet","Active","4h overdue","Maya Chen"],["P1","XZ Utils backdoor","internal-git","10.0","Internal","Yes","8h left","A. Rivera"],["P2","Path Traversal","web-prod-01","8.6","Internet","No","1d left","J. Okafor"],["P2","Insecure CORS","staging-api","7.5","Staging","No","2d left","Unassigned"]];
  return <><div className="page-heading"><div><div className="eyebrow">RISK PRIORITIZATION</div><div className="page-title">SLA & Risk</div><div className="page-subtitle">Prioritize security work using risk, exposure and SLA pressure.</div></div><Button icon="settings">Risk Model</Button></div>
    <div className="risk-phase-layout"><DetailSection title="RISK PRIORITIZATION MATRIX"><div className="phase-risk-matrix"><span className="phase-matrix-y">Business Impact</span><span className="phase-matrix-x">Exploitability</span>{[["SQL Injection","api-prod-01","9.8","Internet","4h overdue","P1",78,20],["XZ Utils","internal-git","10.0","Internal","8h left","P1",68,35],["Path Traversal","web-prod-01","8.6","Internet","1d left","P2",52,55],["CORS","staging-api","7.5","Staging","2d left","P2",38,72]].map(([name,asset,cvss,exposure,sla,priority,left,top])=><button className={`matrix-finding ${priority==="P1"?"critical":""}`} style={{left:`${left}%`,top:`${top}%`}} title={`${name} · ${asset} · CVSS ${cvss} · ${exposure} · ${sla}`} key={String(name)}><strong>{priority}</strong><span>{name}</span></button>)}</div></DetailSection>
    <div><DetailSection title="SLA PERFORMANCE"><div className="sla-performance">{[["Critical","78%"],["High","89%"],["Medium","94%"],["Low","96%"]].map(([s,v])=><div key={s}><Severity level={s as any}/><i><b style={{width:v}}/></i><strong>{v}</strong></div>)}</div></DetailSection><DetailSection title="ESCALATION"><div className="escalation-total"><strong>12</strong><span>Require Escalation</span></div><div className="escalation-list"><span>4 Critical overdue</span><span>5 High overdue</span><span>3 approaching SLA</span></div></DetailSection></div></div>
    <DetailSection title="RISK QUEUE"><div className="phase-table-scroll"><div className="phase-table risk-queue"><div className="phase-table-head"><span>Priority</span><span>Finding</span><span>Asset</span><span>CVSS</span><span>Exposure</span><span>Attack Path</span><span>SLA</span><span>Assignee</span></div>{queue.map(r=><button key={r[1]}><b>{r[0]}</b><strong>{r[1]}</strong><code>{r[2]}</code><span>{r[3]}</span><span>{r[4]}</span><span>{r[5]}</span><span className={r[6].includes("overdue")?"critical-text":""}>{r[6]}</span><span>{r[7]}</span></button>)}</div></div></DetailSection>
  </>;
}

function ExceptionsPhasePage() {
  const [tab,setTab] = useState("Requested");
  const [selected,setSelected] = useState("Weak TLS on legacy gateway");
  const cards = [["Weak TLS on legacy gateway","Weak TLS Configuration","High","John Smith","12 days"],["Unsupported PostgreSQL version","Outdated Database","Medium","A. Rivera","30 days"],["Public admin interface","Exposed Service","High","Maya Chen","7 days"]];
  return <><div className="page-heading"><div><div className="eyebrow">GOVERNANCE & ACCEPTANCE</div><div className="page-title">Security Exceptions</div><div className="page-subtitle">Review and govern temporary acceptance of security risk.</div></div><Button variant="primary" icon="plus">Request Exception</Button></div>
    <TabNavigation tabs={["Requested","Approved","Rejected","Expired","Revoked"]} active={tab} onChange={setTab}/>
    <div className="exception-workspace"><div className="exception-card-list">{cards.map(([title,finding,severity,requester,expires])=><button className={selected===title?"selected":""} onClick={()=>setSelected(title)} key={title}><div><Severity level={severity as any}/><Status tone="warning">{tab}</Status></div><strong>{title}</strong><span>Finding: {finding}</span><span>Requested by: {requester}</span><span>Expires: {expires}</span><b>Review <Icon name="chevron" size={13}/></b></button>)}</div>
    <DetailSection title="EXCEPTION DETAIL" className="exception-detail"><div className="exception-warning"><Icon name="exception" size={16}/><span>This exception does not change finding severity or technical lifecycle.</span></div><div className="selected-work-title"><Severity level="High"/><strong>{selected}</strong><code>EXC-2024-0042</code></div><div className="fact-list">{[["Finding","Weak TLS Configuration"],["Business Justification","Legacy vendor integration requires TLS 1.1 during migration."],["Requested By","John Smith"],["Approver","Not assigned"],["Requested Expiration","12 days"],["Status","Requested"]].map(([a,b])=><div key={a}><span>{a}</span><strong>{b}</strong></div>)}</div><div className="approval-history">{[["Requested","Complete"],["Reviewed","Current"],["Approved","Pending"],["Expires","Pending"]].map(([a,b],i)=><div className={i===1?"current":""} key={a}><i>{i===0?"✓":i===1?"●":"○"}</i><strong>{a}</strong><span>{b}</span></div>)}</div><div className="detail-actions exception-actions"><Button variant="primary">Approve</Button><Button>Reject</Button><Button>Revoke</Button></div></DetailSection></div>
  </>;
}

function CasesPhasePage() {
  const [selected,setSelected] = useState("CASE-1842");
  const cases = [["CASE-1842","Potential customer data exposure","Critical","Investigating","Maya Chen","3","2m ago"],["CASE-1841","Supply-chain compromise review","High","In Progress","A. Rivera","4","18m ago"],["CASE-1838","Suspicious external asset","Medium","Open","Unassigned","2","1h ago"]];
  return <><div className="page-heading"><div><div className="eyebrow">SECURITY INVESTIGATIONS</div><div className="page-title">Security Cases</div><div className="page-subtitle">Group findings, evidence, attack paths and analyst decisions into investigations.</div></div><Button variant="primary" icon="plus">Open Case</Button></div>
    <div className="case-phase-layout"><DetailSection title="CASE QUEUE"><div className="case-queue">{cases.map(c=><button className={selected===c[0]?"selected":""} onClick={()=>setSelected(c[0])} key={c[0]}><code>{c[0]}</code><strong>{c[1]}</strong><Severity level={c[2] as any}/><Status tone="info">{c[3]}</Status><span>{c[4]}</span><span>{c[5]} findings</span><time>{c[6]}</time></button>)}</div></DetailSection>
    <DetailSection title={`${selected} · CASE WORKSPACE`} className="case-workspace"><div className="case-workspace-header"><div><code>{selected}</code><strong>Potential Customer Data Exposure</strong><div><Severity level="Critical"/><Status tone="info">Investigating</Status></div></div><div className="detail-actions"><Button>Assign</Button><Button>Add Note</Button><Button>Close Case</Button></div></div><MetricStrip items={[{label:"FINDINGS",value:"3"},{label:"ATTACK PATHS",value:"1"},{label:"ASSETS",value:"6"},{label:"EVIDENCE",value:"6"}]}/><div className="case-workspace-grid"><div><DetailSection title="INVESTIGATION TIMELINE"><ActivityTimeline items={[["14:34","Case assigned","Maya Chen"],["14:32","Critical finding attached","FND-2024-01842"],["14:28","Attack path linked","PATH-009"],["14:21","Investigation opened","Security Operations"]]}/></DetailSection><DetailSection title="CASE NOTES"><div className="case-note"><div><strong>Maya Chen</strong><time>14:38 UTC</time></div><p>Validated the linked DAST evidence. Engineering owner has been notified and remediation is in progress.</p></div></DetailSection></div><div><DetailSection title="LINKED FINDINGS"><div className="finding-cards"><div><Severity level="Critical"/><div><strong>SQL Injection</strong><code>FND-2024-01842</code></div></div><div><Severity level="High"/><div><strong>Excessive IAM Permissions</strong><code>FND-2024-01849</code></div></div></div></DetailSection><DetailSection title="LINKED ATTACK PATH"><div className="linked-path-flow"><span>External</span><b>→</b><span>API</span><b>→</b><span>Database</span></div></DetailSection></div></div></DetailSection></div>
  </>;
}

function SecurityOperationsPhasePage({ navigate }: { navigate: (page: string) => void }) {
  const [selected,setSelected] = useState("Exploit activity against user API");
  const events = [["P1","Exploit activity against user API","DAST","api-prod-01","14:36:08","Investigating","Maya Chen"],["P1","New exposed management port","Drift","api-gateway","14:31:04","Open","Unassigned"],["P2","Known vulnerable dependency","SCA","build-runner-02","14:22:51","Open","A. Rivera"],["P2","Security baseline drift","Monitoring","web-prod-01","14:18:33","Acknowledged","S. Park"]];
  return <><div className="page-heading"><div><div className="eyebrow">SOC EVENT OPERATIONS</div><div className="page-title">Security Operations</div><div className="page-subtitle">Prioritize and investigate security events across Sentinal.</div></div><div className="soc-live"><i/>LIVE EVENT STREAM</div></div>
    <MetricStrip items={[{label:"OPEN EVENTS",value:"124"},{label:"CRITICAL",value:"7",tone:"critical"},{label:"UNASSIGNED",value:"19"},{label:"ACTIVE CASES",value:"8"}]}/>
    <div className="operations-phase-layout"><DetailSection title="EVENT QUEUE"><div className="operations-event-queue"><div className="operations-event-head"><span>Priority</span><span>Event</span><span>Source</span><span>Asset</span><span>Timestamp</span><span>Status</span><span>Assignee</span></div>{events.map(e=><button className={selected===e[1]?"selected":""} onClick={()=>setSelected(e[1])} key={e[1]}><b>{e[0]}</b><strong>{e[1]}</strong><span>{e[2]}</span><code>{e[3]}</code><time>{e[4]}</time><Status tone={e[5]==="Investigating"?"info":"neutral"}>{e[5]}</Status><span>{e[6]}</span></button>)}</div></DetailSection>
    <DetailSection title="EVENT DETAIL" className="event-detail"><div className="event-detail-title"><b>P1</b><strong>{selected}</strong><Status tone="info">Investigating</Status></div><div className="fact-list">{[["Priority","P1"],["Source","DAST"],["Asset","api-prod-01"],["Finding","SQL Injection"],["Case","CASE-1842"],["Attack Path","PATH-009"],["Status","Investigating"]].map(([a,b])=><div key={a}><span>{a}</span><strong className={["Asset","Case","Attack Path"].includes(a)?"mono":""}>{b}</strong></div>)}</div><div className="event-actions"><Button>Acknowledge</Button><Button>Assign</Button><Button onClick={()=>navigate("Finding Detail")}>Open Finding</Button><Button onClick={()=>navigate("Security Cases")}>Open Case</Button><Button>Close</Button></div></DetailSection></div>
  </>;
}

function MonitoringPhasePage() {
  const [selected,setSelected] = useState("Production API Monitor");
  const monitors = [["Production API Monitor","api-prod-01","Every 15 minutes","2m ago","Healthy","2 changes","13m"],["External Surface Monitor","public-assets","Every 30 minutes","7m ago","Changed","4 changes","23m"],["Git Repository Monitor","internal-git","Hourly","18m ago","Running","0 changes","42m"],["Legacy Gateway Monitor","legacy-gateway","Every 15 minutes","31m ago","Failed","Unavailable","Retrying"]];
  return <><div className="page-heading"><div><div className="eyebrow">CONTINUOUS SECURITY MONITORING</div><div className="page-title">Continuous Monitoring</div><div className="page-subtitle">Detect meaningful changes across the security environment.</div></div><Button variant="primary" icon="plus">Create Monitor</Button></div>
    <MetricStrip items={[{label:"ACTIVE MONITORS",value:"12"},{label:"HEALTHY",value:"8"},{label:"CHANGED",value:"3"},{label:"FAILED",value:"1",tone:"critical"}]}/>
    <div className="monitoring-layout"><DetailSection title="MONITORS"><div className="phase-table-scroll"><div className="phase-table monitor-table"><div className="phase-table-head"><span>Monitor</span><span>Asset</span><span>Schedule</span><span>Last Run</span><span>Status</span><span>Changes</span><span>Next Run</span></div>{monitors.map(r=><button className={selected===r[0]?"selected":""} onClick={()=>setSelected(r[0])} key={r[0]}><strong>{r[0]}</strong><code>{r[1]}</code><span>{r[2]}</span><time>{r[3]}</time><Status tone={r[4]==="Healthy"?"success":r[4]==="Changed"?"warning":r[4]==="Failed"?"warning":"info"}>{r[4]}</Status><span>{r[5]}</span><span>{r[6]}</span></button>)}</div></div></DetailSection>
    <DetailSection title="CHANGE TIMELINE"><ActivityTimeline items={[["4m ago","New asset","api-new-prod"],["12m ago","Port exposed",":8443"],["32m ago","Technology changed","Node.js"],["48m ago","Endpoint changed","/api/v1/search"]]}/><div className="monitor-selection"><span>SELECTED MONITOR</span><strong>{selected}</strong></div></DetailSection></div>
  </>;
}

function BaselinesPhasePage() {
  return <><div className="page-heading"><div><div className="eyebrow">SECURITY BASELINES</div><div className="page-title">Security Baselines</div><div className="page-subtitle">Detect configuration drift against approved security baselines.</div></div></div>
    <DetailSection title="BASELINE ASSESSMENTS"><div className="code-empty-state"><Icon name="shield" size={25}/><strong>No baseline assessment data available</strong><p>Compliance and drift results are not reported until a real baseline assessment source is connected.</p></div></DetailSection>
  </>;
}

function CodeSecurityNotice() {
  return <div className="code-security-notice"><Icon name="shield" size={17}/><div><strong>Frontend experience preview</strong><span>GitHub and repository scanning APIs are not connected. Values and evidence remain unavailable until an authorized backend source is configured.</span></div><Status tone="warning">API required</Status></div>;
}

function GitHubRepositoriesPage({ navigate }: { navigate: (page: string) => void }) {
  const [screen,setScreen] = useState<"inventory"|"add"|"detail">("inventory");
  const [step,setStep] = useState(1);
  const [detailTab,setDetailTab] = useState("Overview");
  const stages = ["Connect GitHub","Select Repository","Configure Scan","Review"];
  if (screen==="add") return <><div className="page-heading"><div><div className="eyebrow">CODE SECURITY / REPOSITORY ONBOARDING</div><div className="page-title">Add GitHub Repository</div><div className="page-subtitle">Authorize repository access and configure code security analysis.</div></div><Button onClick={()=>setScreen("inventory")}>Cancel</Button></div><CodeSecurityNotice/><div className="repo-onboarding"><div className="repo-stepper">{stages.map((name,index)=><button className={step===index+1?"active":step>index+1?"complete":""} onClick={()=>setStep(index+1)} key={name}><i>{step>index+1?"✓":index+1}</i><span>{name}</span></button>)}</div><DetailSection title={`STEP ${step} · ${stages[step-1].toUpperCase()}`} className="repo-step-content">
      {step===1?<div className="github-connection"><div className="github-mark"><Icon name="code" size={30}/></div><div><span>GITHUB CONNECTION STATUS</span><strong>Not connected</strong><p>Connect an authorized GitHub account to enumerate organizations and repositories. OAuth tokens and credentials are never displayed.</p></div><Button variant="primary">Connect GitHub</Button></div>:
      step===2?<><div className="repo-selector-search"><Icon name="search" size={16}/><span>Search organization or repository</span></div><div className="code-empty-state"><Icon name="assets" size={25}/><strong>No repositories available</strong><p>Repository inventory becomes available after GitHub authorization and permission validation.</p></div></>:
      step===3?<><div className="scan-config-grid"><label><span>Branch</span><div>Default branch <Icon name="chevron" size={13}/></div></label><label><span>Scan depth</span><div>Current branch <Icon name="chevron" size={13}/></div></label></div><div className="scan-module-grid">{[["SAST","Source code analysis"],["SCA","Dependency analysis"],["Secret Detection","Redacted secret discovery"],["IaC Security","Terraform, Docker and Kubernetes"]].map(([name,copy])=><label key={name}><input type="checkbox" defaultChecked/><div><strong>{name}</strong><span>{copy}</span></div></label>)}</div><div className="history-warning"><Icon name="exception" size={17}/><div><strong>Historical commit scanning is off</strong><span>Enabling history can expose old secrets and sensitive repository data. Explicit authorization is required.</span></div></div></>:
      <div className="repo-review"><div className="review-summary">{[["Repository","Not selected"],["Branch","Default branch"],["Scan modules","SAST · SCA · Secrets · IaC"],["Estimated files","Calculated after connection"],["Estimated dependencies","Calculated after indexing"]].map(([a,b])=><div key={a}><span>{a}</span><strong>{b}</strong></div>)}</div><div className="review-blocker"><Icon name="shield" size={18}/><span>Connect GitHub and select a repository before starting a scan.</span></div></div>}
      <div className="repo-step-actions"><Button onClick={()=>setStep(Math.max(1,step-1))}>Back</Button>{step<4?<Button variant="primary" onClick={()=>setStep(step+1)}>Continue</Button>:<Button variant="primary" icon="scan" onClick={()=>navigate("Repository Scans")}>Start Repository Scan</Button>}</div>
    </DetailSection></div></>;
  if (screen==="detail") {
    const overview = <div className="repo-detail-layout"><DetailSection title="REPOSITORY SECURITY POSTURE"><div className="posture-categories">{[["SAST","Source findings","code"],["SCA","Vulnerable dependencies","package"],["Secrets","Potential credentials","shield"],["IaC","Configuration findings","baseline"]].map(([name,copy,icon])=><button onClick={()=>setDetailTab(name)} key={name}><Icon name={icon as IconName} size={21}/><strong>{name}</strong><span>{copy}</span><b>—</b></button>)}</div></DetailSection><DetailSection title="RUNTIME CORRELATION"><div className="correlation-flow">{["Source Code","SAST Finding","API Endpoint","DAST Finding","Runtime Asset","Attack Path"].map((x,i)=><div key={x}><span>{x}</span>{i<5&&<b>→</b>}</div>)}</div><div className="no-correlation">No runtime correlation found.</div></DetailSection></div>;
    const tabContent = detailTab==="Overview"?overview:detailTab==="Findings"||detailTab==="SAST"?<DetailSection title={detailTab==="SAST"?"SAST FINDINGS":"REPOSITORY FINDINGS"}><ReportTable columns={["Finding","Severity","File","Line","Rule","CWE","Confidence","Status"]}/><div className="repo-context-action"><span>Source evidence is available only from stored scan records.</span><Button onClick={()=>navigate("Code Findings")}>Open Code Findings</Button></div></DetailSection>:detailTab==="SCA"||detailTab==="Dependencies"?<><div className="detail-metric-strip code-metrics">{["Total Dependencies","Vulnerable","Critical","High","Outdated"].map(x=><div key={x}><span>{x.toUpperCase()}</span><strong>—</strong><small>No scan selected</small></div>)}</div><DetailSection title="DEPENDENCY SECURITY"><ReportTable columns={["Package","Version","Severity","CVE","Fixed Version","Dependency Path","Status"]}/></DetailSection></>:detailTab==="Secrets"?<DetailSection title="SECRET DETECTION"><div className="secret-safety"><Icon name="shield" size={17}/><div><strong>Secret values are always redacted</strong><span>Complete credentials are never exposed in repository views.</span></div><code>••••••••••••</code></div><ReportTable columns={["Secret Type","File","Line","Commit","Redacted Evidence","Confidence","Status"]}/><div className="repo-context-action"><span>No secret records are available.</span><Button onClick={()=>navigate("Secrets")}>Open Secrets Workspace</Button></div></DetailSection>:detailTab==="IaC"?<DetailSection title="INFRASTRUCTURE-AS-CODE SECURITY"><div className="iac-types">{["Terraform","Dockerfile","Docker Compose","Kubernetes YAML"].map(x=><span key={x}>{x}</span>)}</div><ReportTable columns={["File","Rule","Severity","Resource","Finding","Status"]}/></DetailSection>:detailTab==="Scan History"?<div className="repo-history-layout"><DetailSection title="REPOSITORY SCAN HISTORY"><ReportTable columns={["Scan ID","Commit","Branch","Started","Duration","Findings","Risk","Status","Actions"]}/></DetailSection><DetailSection title="SCAN COMPARISON"><div className="comparison-head"><div><span>CURRENT SCAN</span><strong>Not selected</strong></div><b>VS</b><div><span>PREVIOUS SCAN</span><strong>Not selected</strong></div></div><div className="comparison-grid">{["New findings","Resolved findings","Reopened findings","New dependencies","Removed dependencies","New secrets","Resolved secrets","Risk change"].map(x=><div key={x}><span>{x}</span><strong>—</strong></div>)}</div></DetailSection></div>:detailTab==="Commits"?<DetailSection title="COMMIT SECURITY"><ReportTable columns={["Commit","Author","Date","Files Changed","Lines Changed","SAST Impact","Dependency Impact","Secrets","Actions"]}/></DetailSection>:<DetailSection title="REPOSITORY SECURITY REPORT"><div className="repository-report"><Icon name="report" size={27}/><div><strong>Generate Repository Security Report</strong><p>Includes repository metadata, commit and branch context, scan configuration, SAST, SCA, secret and IaC findings, evidence, remediation and risk trends.</p><span>Report content is sourced from completed scans and connects to the main Sentinal Reports system.</span></div><Button variant="primary" onClick={()=>navigate("Reports")}>Open Reports</Button></div></DetailSection>;
    return <><div className="page-heading"><div><div className="eyebrow">CODE SECURITY / REPOSITORY DETAIL</div><div className="page-title">Repository Detail</div><div className="page-subtitle">Unified source, dependency, secret and infrastructure security posture.</div></div><div className="heading-actions"><Button onClick={()=>setScreen("inventory")}>Back to Repositories</Button><Button variant="primary" icon="scan" onClick={()=>navigate("Repository Scans")}>Scan Repository</Button></div></div><CodeSecurityNotice/><div className="repo-detail-hero"><div><span>REPOSITORY</span><strong>Not selected</strong><small>Owner · branch · language · visibility unavailable</small></div><RiskBadge score={0}/></div><TabNavigation tabs={["Overview","Findings","SAST","SCA","Secrets","IaC","Dependencies","Scan History","Commits","Reports"]} active={detailTab} onChange={setDetailTab}/>{tabContent}</>;
  }
  return <><div className="page-heading"><div><div className="eyebrow">CODE SECURITY ORCHESTRATION</div><div className="page-title">GitHub Repositories</div><div className="page-subtitle">Connected repositories and code security posture.</div></div><div className="heading-actions"><Button icon="scan" onClick={()=>navigate("Repository Scans")}>Scan Repository</Button><Button variant="primary" icon="plus" onClick={()=>setScreen("add")}>Add Repository</Button></div></div><CodeSecurityNotice/>
    <div className="detail-metric-strip code-metrics">{[{label:"REPOSITORIES",value:"—"},{label:"SCANNED TODAY",value:"—"},{label:"CRITICAL FINDINGS",value:"—",tone:"critical"},{label:"OPEN SECRETS",value:"—"},{label:"VULNERABLE DEPENDENCIES",value:"—"},{label:"IAC ISSUES",value:"—"}].map(x=><div key={x.label}><span>{x.label}</span><strong className={x.tone==="critical"?"critical-text":""}>{x.value}</strong><small>Awaiting source data</small></div>)}</div>
    <Toolbar placeholder="Search repositories..." filters={["Organization","Repository","Language","Branch","Last Scan","Risk","Status"]}/>
    <div className="repository-grid"><button className="repository-template-card" onClick={()=>setScreen("detail")}><div className="repo-card-head"><div className="repo-symbol"><Icon name="code" size={23}/></div><div><span>REPOSITORY TEMPLATE</span><strong>Repository not selected</strong><small>Connect GitHub to populate owner and visibility</small></div><Status tone="neutral">Not connected</Status></div><div className="repo-card-meta">{[["Language","—"],["Default branch","—"],["Last scan","Never"],["Risk","Unavailable"]].map(([a,b])=><div key={a}><span>{a}</span><strong>{b}</strong></div>)}</div><div className="repo-card-security">{[["Critical","—"],["High","—"],["Dependencies","—"],["Secrets","—"]].map(([a,b])=><div key={a}><span>{a}</span><strong>{b}</strong></div>)}</div><div className="repo-card-actions"><span>View</span><span>Scan</span><span>History</span></div></button><div className="code-empty-state repository-empty"><Icon name="assets" size={26}/><strong>No GitHub repositories connected.</strong><p>Connect GitHub to build a repository inventory and begin authorized code security scanning.</p><Button variant="primary" icon="plus" onClick={()=>setScreen("add")}>Add Repository</Button></div></div>
  </>;
}

function RepositoryScansPage({ navigate }: { navigate: (page: string) => void }) {
  const stages = ["Queued","Cloning","Indexing","SAST","SCA","Secret Detection","IaC Analysis","Correlation","Completed"];
  return <><div className="page-heading"><div><div className="eyebrow">CODE SECURITY / SCAN EXECUTION</div><div className="page-title">Repository Scans</div><div className="page-subtitle">Orchestrate source, dependency, secret and infrastructure analysis.</div></div><Button variant="primary" icon="scan">New Repository Scan</Button></div><CodeSecurityNotice/><div className="repo-scan-header"><div><span>REPOSITORY</span><strong>Not selected</strong></div><div><span>BRANCH</span><strong>—</strong></div><div><span>SCAN ID</span><code>Assigned on start</code></div><Status tone="neutral">Ready</Status></div><DetailSection title="REPOSITORY SCAN PROGRESS" className="repository-progress"><div className="repository-pipeline">{stages.map((x,i)=><div className={i===0?"ready":""} key={x}><i>{i+1}</i><strong>{x}</strong></div>)}</div><div className="repository-progress-track"><i/></div><div className="scan-live-counters">{["Files analyzed","Lines analyzed","Dependencies","Secrets","SAST findings","SCA findings","IaC findings","Evidence"].map(x=><div key={x}><span>{x}</span><strong>—</strong></div>)}</div></DetailSection><div className="repo-scan-results"><DetailSection title="SECURITY OVERVIEW"><div className="posture-categories">{[["SAST","Code Security","code"],["SCA","Dependency Security","package"],["Secrets","Secret Security","shield"],["IaC","Infrastructure Security","baseline"]].map(([name,copy,icon])=><button onClick={()=>name==="Secrets"?navigate("Secrets"):name==="SAST"?navigate("Code Findings"):undefined} key={name}><Icon name={icon as IconName} size={21}/><strong>{name}</strong><span>{copy}</span><b>—</b></button>)}</div></DetailSection><DetailSection title="SCAN HISTORY"><ReportTable columns={["Scan ID","Commit","Branch","Started","Duration","Findings","Risk","Status","Actions"]}/></DetailSection></div></>;
}

function CodeFindingsPage({ navigate }: { navigate: (page: string) => void }) {
  return <><div className="page-heading"><div><div className="eyebrow">CODE SECURITY / SOURCE FINDINGS</div><div className="page-title">Code Findings</div><div className="page-subtitle">Traceable SAST evidence and repository-level security analysis.</div></div><Button icon="filter">Filter Findings</Button></div><CodeSecurityNotice/><div className="detail-metric-strip code-metrics">{["Critical","High","Medium","Low","Confirmed"].map(x=><div key={x}><span>{x.toUpperCase()}</span><strong>—</strong><small>No scan selected</small></div>)}</div><DetailSection title="SOURCE CODE FINDINGS"><ReportTable columns={["Finding","Severity","Repository","File","Line","Rule","CWE","Confidence","Status"]}/></DetailSection><div className="code-evidence-layout"><DetailSection title="REPOSITORY TREE" className="repository-tree"><div className="code-empty-state"><Icon name="code" size={24}/><strong>No repository selected</strong><p>The authorized repository tree appears after indexing.</p></div></DetailSection><DetailSection title="SOURCE CODE EVIDENCE" className="source-evidence"><div className="evidence-filebar"><code>File path unavailable</code><span>Line —</span></div><div className="safe-code-placeholder"><Icon name="shield" size={23}/><strong>Evidence unavailable for this finding.</strong><span>Source content is displayed only from stored scan evidence and is never generated by the frontend.</span></div><div className="data-flow-empty">{["Source","Transformation","Sink"].map((x,i)=><div key={x}><span>{x}</span><strong>Unavailable</strong>{i<2&&<b>↓</b>}</div>)}</div></DetailSection><DetailSection title="FINDING DETAILS" className="code-finding-detail"><div className="fact-list">{["File Path","Line Number","Rule","Severity","CWE","Confidence","Verification","Evidence ID"].map(x=><div key={x}><span>{x}</span><strong>—</strong></div>)}</div><div className="no-correlation">No runtime correlation found.</div><Button variant="primary" onClick={()=>navigate("Findings")}>Open Global Findings</Button></DetailSection></div></>;
}

function SecretsPage() {
  return <><div className="page-heading"><div><div className="eyebrow">CODE SECURITY / SECRET DETECTION</div><div className="page-title">Secrets</div><div className="page-subtitle">Investigate potential repository credentials without exposing sensitive values.</div></div><Button icon="settings">Detection Policy</Button></div><CodeSecurityNotice/><div className="detail-metric-strip code-metrics">{["Potential Secrets","Confirmed Secrets","Resolved Secrets","Repositories Affected"].map(x=><div key={x}><span>{x.toUpperCase()}</span><strong>—</strong><small>No scan selected</small></div>)}</div><DetailSection title="SECRET FINDINGS"><div className="secret-safety"><Icon name="shield" size={17}/><div><strong>Secret values are always redacted</strong><span>The interface never requests or displays complete credentials, tokens, keys or session material.</span></div><code>••••••••••••••••</code></div><ReportTable columns={["Secret Type","Repository","File","Line","Commit","Redacted Evidence","Confidence","Status"]}/></DetailSection><div className="code-state-grid"><div className="code-empty-state"><Icon name="shield" size={24}/><strong>No security findings detected.</strong><p>This state appears when an authorized scan completes without secret findings.</p></div><div className="code-empty-state error"><Icon name="exception" size={24}/><strong>Repository access permission required.</strong><p>Reconnect GitHub or request organization access before scanning.</p></div></div></>;
}

function ReportsPhasePage() {
  const cachedReports = peekApiReadCache<{ scans: ScanStatus[] }>("/api/reports/recent");
  const [scans, setScans] = useState<ScanStatus[]>(cachedReports?.scans || []);
  const [selectedScanId, setSelectedScanId] = useState(() => cachedReports?.scans?.find(scan => scan.status === "completed" && scan.report_ready)?.scan_id || "");
  const [loading, setLoading] = useState(!cachedReports);
  const [error, setError] = useState("");
  const [downloading, setDownloading] = useState("");
  const [refreshCount, setRefreshCount] = useState(0);
  useEffect(() => {
    let mounted = true;
    setLoading(true);
    api.recentReports()
      .then(result => {
        if (!mounted) return;
        const recent = result.scans || [];
        setScans(recent);
        setSelectedScanId(current => current || recent.find(scan => scan.status === "completed" && scan.report_ready)?.scan_id || "");
      })
      .catch(reason => mounted && setError(reason instanceof Error ? reason.message : "Could not load reports."))
      .finally(() => mounted && setLoading(false));
    return () => { mounted = false; };
  }, [refreshCount]);
  useEffect(() => {
    let refreshTimer = 0;
    const socket = connectProgress(event => {
      const phase = scanProgressPhase(event);
      if (phase !== "completed" && phase !== "failed") return;
      window.clearTimeout(refreshTimer);
      refreshTimer = window.setTimeout(() => setRefreshCount(value => value + 1), 500);
    }, () => {});
    return () => {
      window.clearTimeout(refreshTimer);
      socket?.disconnect();
    };
  }, []);
  const selectedScan = scans.find(scan => scan.scan_id === selectedScanId);
  const download = async (scanId: string, format: "pdf" | "json" | "sarif" | "junit", profile: "technical" | "executive" = "technical") => {
    setDownloading(profile === "executive" ? "exec-pdf" : format);
    setError("");
    try {
      await api.download(scanId, format, profile);
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : `Could not download the ${format.toUpperCase()} report.`);
    } finally {
      setDownloading("");
    }
  };
  return <><div className="page-heading"><div><div className="eyebrow">SENTINAL SCANNER REPORTS</div><div className="page-title">Reports</div><div className="page-subtitle">Download reports generated and stored by the selected completed scan.</div></div><Button icon="activity" onClick={() => { clearApiReadCache(); setRefreshCount(value => value + 1); }} disabled={loading}>{loading ? "Refreshing…" : "Refresh reports"}</Button></div>
    {error && <ApiMessage>{error}</ApiMessage>}
    {loading && !scans.length && <ApiMessage tone="neutral">Loading reports from the backend…</ApiMessage>}
    <Panel title="Recent scans with reports">
      {scans.length ?       <div className="table-scroll"><table className="data-table reports-table"><thead><tr><th>Scan</th><th>Target</th><th>Status</th><th>Report state</th><th>Exports</th></tr></thead><tbody>{scans.map(scan => {
        const canDownload = scan.status === "completed" && Boolean(scan.report_ready);
        const statusLabel = scan.status.replace(/_/g, " ").replace(/\b\w/g, letter => letter.toUpperCase());
        const statusTone: "success" | "warning" | "info" = scan.status === "completed" ? "success" : scan.status === "failed" || scan.status === "partially_completed" ? "warning" : "info";
        return <tr key={scan.scan_id} className={selectedScanId === scan.scan_id ? "selected-row" : ""} onClick={() => setSelectedScanId(scan.scan_id)}>
          <td className="mono accent" title={scan.scan_id}>{scan.scan_id.slice(0, 8)}</td>
          <td className="mono">{scan.target}</td>
          <td><Status tone={statusTone}>{statusLabel}</Status></td>
          <td>{canDownload ? "Ready" : "Unavailable"}</td>
          <td onClick={event => event.stopPropagation()}><div className="report-export-actions">
            <Button disabled={!canDownload || downloading !== ""} onClick={() => void download(scan.scan_id, "pdf")}>{downloading === "pdf" && selectedScanId === scan.scan_id ? "Downloading…" : "PDF"}</Button>
            <Button disabled={!canDownload || downloading !== ""} onClick={() => void download(scan.scan_id, "pdf", "executive")}>{downloading === "pdf" && selectedScanId === scan.scan_id ? "Downloading…" : "Exec PDF"}</Button>
            <Button disabled={!canDownload || downloading !== ""} onClick={() => void download(scan.scan_id, "json")}>{downloading === "json" && selectedScanId === scan.scan_id ? "Downloading…" : "JSON"}</Button>
            <Button disabled={!canDownload || downloading !== ""} onClick={() => void download(scan.scan_id, "sarif")}>{downloading === "sarif" && selectedScanId === scan.scan_id ? "Downloading…" : "SARIF"}</Button>
            <Button disabled={!canDownload || downloading !== ""} onClick={() => void download(scan.scan_id, "junit")}>{downloading === "junit" && selectedScanId === scan.scan_id ? "Downloading…" : "JUnit"}</Button>
          </div></td>
        </tr>;
      })}</tbody></table></div> : <p className="empty-data">{loading ? "Loading recent scan records…" : "No backend scan records are available."}</p>}
    </Panel>
    {selectedScan?.status === "failed" && <ApiMessage>This scan failed before generating a report, so downloads are unavailable. Run the scan again to generate a downloadable report.</ApiMessage>}
    {selectedScan && <DetailSection title="SELECTED SCAN"><div className="fact-grid selected-scan-facts">{[
      ["Scan ID", selectedScan.scan_id],
      ["Target", selectedScan.target],
      ["Status", selectedScan.status.replace(/_/g, " ").replace(/\b\w/g, letter => letter.toUpperCase())],
      ["Type", (selectedScan.scan_type || selectedScan.mode || "—").toUpperCase()],
      ["Finding count", String(selectedScan.total_vulnerabilities ?? 0)],
      ["Started", dashboardScanTime({ started_at: selectedScan.started_at })],
    ].map(([label,value])=><div key={label}><span>{label}</span><strong className={label==="Target"||label==="Scan ID"?"mono":""}>{value}</strong></div>)}</div></DetailSection>}
  </>;
}

function ReportsPhasePageLegacy() {
  const [mode,setMode] = useState<"viewer"|"generate">("viewer");
  const [selectedPage,setSelectedPage] = useState(1);
  const [zoom,setZoom] = useState(100);
  const reportTypes = ["Full Security Assessment Report","Vulnerability Assessment Report","Executive Security Report","Technical Scan Report","Asset Security Report"];
  const pages = [
    ["Cover","Report identity, target and classification"],
    ["Executive Summary","Risk posture, scope and immediate attention"],
    ["Scope & Methodology","Assessment boundaries, configuration and workflow"],
    ["Asset Inventory","Assessed assets, exposure and risk"],
    ["Attack Surface","External entry points and exposure chains"],
    ["Scan Execution","Lifecycle, coverage and scanner status"],
    ["Findings Overview","Severity, lifecycle and category distribution"],
    ["Critical Findings","Evidence-backed critical findings"],
    ["High Findings","Evidence-backed high findings"],
    ["Attack Path Analysis","Correlated entry points, assets and targets"],
    ["SAST Results","Source findings and traceable code evidence"],
    ["DAST Results","Runtime findings and HTTP evidence"],
    ["SCA & Threat Intelligence","Dependencies, advisories and confidence"],
    ["Remediation & Operations","Ownership, SLA and response activity"],
    ["Technical Appendix","Evidence index and scanner configuration"],
    ["Risk Trends & Posture","Risk movement, exposure trends and lifecycle change"],
    ["Detailed Findings Register","Complete finding inventory with ownership and SLA"],
    ["Security Operations","Events, cases, monitoring changes and response links"],
    ["Governance & Exceptions","Accepted risk, approvals, expiration and controls"],
    ["Evidence Appendix","Traceable evidence records linked to findings and scans"],
    ["Scanner Configuration","Profiles, plugins, rules, crawler and authentication"],
    ["Raw Technical Results","Selected scanner output connected to verified findings"],
  ];
  const activePage = pages[selectedPage-1];
  const evidenceSections = ["Critical Findings","High Findings","SAST Results","DAST Results","SCA & Threat Intelligence","Technical Appendix"];
  return <><div className="page-heading"><div><div className="eyebrow">SECURITY ASSESSMENT REPORTING</div><div className="page-title">Reports</div><div className="page-subtitle">Build evidence-rich, traceable assessments from completed Sentinal scans.</div></div><div className="heading-actions"><Button variant={mode==="viewer"?"primary":"secondary"} onClick={()=>setMode("viewer")} icon="report">Report Viewer</Button><Button variant={mode==="generate"?"primary":"secondary"} onClick={()=>setMode("generate")} icon="plus">Generate Report</Button></div></div>
    {mode==="viewer"?<div className="report-viewer">
      <aside className="report-toc"><div className="report-toc-head"><span>FULL ASSESSMENT</span><strong>Table of Contents</strong><small>{pages.length} sections · expands with findings</small></div><div className="report-page-list">{pages.map(([title,description],index)=><button className={selectedPage===index+1?"active":""} onClick={()=>setSelectedPage(index+1)} key={title}><b>{String(index+1).padStart(2,"0")}</b><span><strong>{title}</strong><small>{description}</small></span><Icon name="chevron" size={13}/></button>)}</div></aside>
      <section className="report-canvas"><div className="report-viewer-toolbar"><div><Button variant="icon" onClick={()=>setZoom(Math.max(75,zoom-10))}>−</Button><strong>{zoom}%</strong><Button variant="icon" onClick={()=>setZoom(Math.min(125,zoom+10))}>+</Button></div><div className="report-page-navigation"><Button onClick={()=>setSelectedPage(Math.max(1,selectedPage-1))} disabled={selectedPage===1}>Previous</Button><span>Page {selectedPage} of {pages.length}</span><Button onClick={()=>setSelectedPage(Math.min(pages.length,selectedPage+1))} disabled={selectedPage===pages.length}>Next</Button></div><div><Button icon="report">Print</Button><Button variant="primary" icon="external">Export PDF</Button></div></div><div className="report-section-progress"><i><b style={{width:`${selectedPage/pages.length*100}%`}}/></i><span>{activePage[0]}</span><code>{String(selectedPage).padStart(2,"0")} / {String(pages.length).padStart(2,"0")}</code></div>
        <div className="report-paper-wrap"><article className={`report-paper report-page-${selectedPage}`} style={{width:`${zoom}%`}}>
          {selectedPage===1?<><div className="report-cover-brand"><Logo/><span>SECURITY COMMAND CENTER</span></div><div className="report-cover-main"><div className="report-classification">CONFIDENTIAL</div><div className="report-cover-kicker">FULL SECURITY ASSESSMENT</div><div className="report-cover-title">Security<br/>Assessment Report</div><div className="report-cover-rule"/><div className="report-cover-target"><span>TARGET</span><strong>Not selected</strong><small>Generated only from a completed Sentinal assessment</small></div></div><div className="report-cover-meta">{[["Assessment","Full Security Assessment"],["Assessment date","Assigned on generation"],["Report ID","Assigned on generation"],["Prepared by","Sentinal Security Operations"]].map(([a,b])=><div key={a}><span>{a}</span><strong>{b}</strong></div>)}</div></>:
          <><div className="report-page-watermark">SENTINAL · CONFIDENTIAL</div><div className="report-page-edge"><span>{String(selectedPage).padStart(2,"0")}</span><i/><b>A//{activePage[0].slice(0,3).toUpperCase()}</b></div><div className="report-paper-header"><div><Logo/><span>FULL SECURITY ASSESSMENT</span></div><code>REPORT ID · PENDING GENERATION</code></div><div className="report-section-number">{String(selectedPage-1).padStart(2,"0")}</div><div className="report-section-title">{activePage[0]}</div><p className="report-section-intro">{activePage[1]}. This preview defines the report structure; assessment values are populated only from the selected scan and its stored evidence.</p>
          {selectedPage===2?<><div className="report-kpi-grid">{["Overall Risk Score","Critical Findings","High Findings","Assets Assessed","Services Discovered","Endpoints Discovered"].map(label=><div key={label}><span>{label}</span><strong>—</strong><small>Awaiting assessment data</small></div>)}</div><div className="report-two-column"><ReportPlaceholder title="RISK SUMMARY" copy="Generated from correlated finding severity, exposure, exploit intelligence and asset importance."/><ReportPlaceholder title="IMMEDIATE ATTENTION AREAS" copy="Populated only when scan results contain verified priority conditions."/></div><ReportPlaceholder title="KEY SECURITY OBSERVATIONS" copy="No conclusions are generated until a completed assessment and evidence set are selected."/></>:
          selectedPage===3?<><div className="report-scope-grid">{["Included assets","Excluded assets","IP ranges","Domains & URLs","Applications","Repositories","Dependencies"].map(x=><div key={x}><span>{x}</span><strong>Not configured</strong></div>)}</div><div className="methodology-flow">{["Discover","Enumerate","Analyze","Detect","Verify","Correlate","Prioritize","Remediate"].map((x,i)=><div key={x}><b>{String(i+1).padStart(2,"0")}</b><strong>{x}</strong>{i<7&&<span>→</span>}</div>)}</div><ReportPlaceholder title="SCAN CONFIGURATION" copy="Profile, authentication, discovery, SAST, DAST and SCA configuration are read from the selected scan. Secrets are always redacted."/></>:
          selectedPage===4?<><div className="report-mini-summary">{["Total Assets","Internet Exposed","Internal","Cloud","Web Applications","Databases"].map(x=><div key={x}><span>{x}</span><strong>—</strong></div>)}</div><ReportTable columns={["Asset","Type","Hostname / IP","Environment","Exposure","Services","Findings","Risk","Status"]}/><div className="report-continuation">Inventory rows continue automatically across additional pages.</div></>:
          selectedPage===5||selectedPage===10?<><div className="report-topology">{["Internet","Public Asset","Service","Application",selectedPage===10?"Vulnerability":"Endpoint",selectedPage===10?"Production Target":"Finding"].map((x,i)=><div key={x}><span><Icon name={i===0?"globe":i===1?"server":i===2?"radar":i===3?"command":i===4?"exception":"baseline"} size={18}/></span><strong>{x}</strong><small>Scan-derived node</small>{i<5&&<b>→</b>}</div>)}</div><div className="report-integrity-note"><Icon name="shield" size={17}/><div><strong>Relationship evidence required</strong><span>Nodes and connections appear only when supported by stored scan relationships and evidence.</span></div></div><ReportTable columns={selectedPage===10?["Path ID","Risk","Entry Point","Assets","Findings","Target","Impact"]:["Entry Point","Public Asset","Service","Application","Endpoint","Finding"]}/></>:
          selectedPage===6?<><div className="report-scan-meta">{["Scan ID","Scan Type","Target","Started","Completed","Duration","Status"].map(x=><div key={x}><span>{x}</span><strong>—</strong></div>)}</div><div className="report-lifecycle">{["Queued","Running","Discovery","Analysis","Verification","Correlation","Completed"].map((x,i)=><div key={x}><i>{i+1}</i><span>{x}</span></div>)}</div><ReportPlaceholder title="EXECUTION STATISTICS" copy="Hosts, ports, services, URLs, endpoints, files, rules, requests, packages, warnings and errors populate from scanner telemetry."/></>:
          selectedPage===7?<><div className="report-kpi-grid compact">{["Critical","High","Medium","Low","Informational","Total Findings"].map(x=><div key={x}><span>{x}</span><strong>—</strong></div>)}</div><div className="report-chart-placeholder"><span>SEVERITY & LIFECYCLE DISTRIBUTION</span><div><i/><i/><i/><i/><i/></div><p>Charts render from the selected assessment. Empty series are not inferred.</p></div><ReportTable columns={["Category","New","Persistent","Resolved","Reopened","Total"]}/></>:
          selectedPage===14?<><div className="report-kpi-grid compact">{["Open","In Progress","Resolved","Verified","SLA Breaches","Security Cases"].map(x=><div key={x}><span>{x}</span><strong>—</strong></div>)}</div><ReportTable columns={["Finding","Severity","Priority","Assignee","Status","SLA","Due Date"]}/><ReportPlaceholder title="SECURITY OPERATIONS RELATIONSHIPS" copy="Cases, events, monitoring changes, baseline drift and approved exceptions are linked by their authoritative Sentinal identifiers."/></>:
          activePage[0]==="Risk Trends & Posture"?<><div className="report-kpi-grid compact">{["Current Risk","Previous Risk","New Findings","Resolved","Reopened","Exposure Change"].map(x=><div key={x}><span>{x}</span><strong>—</strong><small>Awaiting assessment history</small></div>)}</div><div className="report-trend-panels"><div className="report-chart-placeholder"><span>RISK OVER TIME</span><div><i/><i/><i/><i/><i/></div><p>Historical risk renders only from comparable assessment records.</p></div><div className="report-chart-placeholder"><span>OPEN VS RESOLVED</span><div><i/><i/><i/><i/></div><p>Lifecycle movement is calculated from finding history.</p></div></div><ReportTable columns={["Period","Risk","New","Resolved","Reopened","Exposed Assets","SLA Breaches"]}/></>:
          activePage[0]==="Detailed Findings Register"?<><div className="report-integrity-note"><Icon name="shield" size={17}/><div><strong>Comprehensive backend register</strong><span>Every row remains linked to its authoritative finding, asset, scan, evidence and remediation identifiers.</span></div></div><ReportTable columns={["ID","Finding","Severity","Asset","Location","CVE / CWE","Risk","Confidence","Status","Remediation","SLA"]}/><div className="report-continuation">The findings register continues across as many pages as required by the selected assessment.</div></>:
          activePage[0]==="Security Operations"?<><div className="report-kpi-grid compact">{["Security Events","Open Cases","Monitoring Changes","Baseline Drift","Active Paths","Escalations"].map(x=><div key={x}><span>{x}</span><strong>—</strong></div>)}</div><div className="report-governance-flow">{["Finding","Security Event","Case","Owner","Response","Closure"].map((x,i)=><div key={x}><b>{String(i+1).padStart(2,"0")}</b><strong>{x}</strong>{i<5&&<span>→</span>}</div>)}</div><ReportTable columns={["Timestamp","Event","Severity","Source","Asset","Finding","Case","Status","Owner"]}/></>:
          activePage[0]==="Governance & Exceptions"?<><div className="report-kpi-grid compact">{["Requested","Approved","Expiring","Expired","Compensating Controls","Pending Review"].map(x=><div key={x}><span>{x}</span><strong>—</strong></div>)}</div><ReportTable columns={["Exception","Finding","Reason","Owner","Approver","Expiration","Status","Control"]}/><ReportPlaceholder title="APPROVAL HISTORY" copy="Approval events, reviewers, timestamps, decisions and revocations populate from authorized governance records."/></>:
          activePage[0]==="Evidence Appendix"?<><div className="report-evidence-card"><div><span>EVIDENCE TRACEABILITY</span><Status tone="neutral">No assessment selected</Status></div><div className="report-evidence-meta">{["Evidence ID","Finding ID","Scan ID","Asset ID","Timestamp","Source"].map(x=><div key={x}><span>{x}</span><code>—</code></div>)}</div><div className="report-code-empty"><Icon name="shield" size={22}/><strong>No evidence records selected.</strong><span>Request, response, source, dependency, service and scanner evidence appear only when stored by Sentinal.</span></div></div><ReportTable columns={["Evidence ID","Finding ID","Type","Timestamp","Source","Asset","Verification","Fingerprint"]}/><div className="report-continuation">Evidence records expand dynamically and remain traceable to the original scan.</div></>:
          activePage[0]==="Scanner Configuration"?<><div className="report-config-cards">{["Scan Profile","Plugins Executed","Detection Rules","SAST Rules","DAST Plugins","SCA Sources","Nmap Configuration","HTTP Crawler","Authentication Profile"].map(x=><div key={x}><span>{x}</span><strong>Not selected</strong><small>Loaded from scan configuration</small></div>)}</div><div className="report-integrity-note"><Icon name="shield" size={17}/><div><strong>Sensitive values are redacted</strong><span>Passwords, tokens, API keys, encryption keys, session cookies and secrets are never rendered in the report.</span></div></div><ReportTable columns={["Component","Version","Configuration","Rules / Plugins","Executed","Errors","Status"]}/></>:
          activePage[0]==="Raw Technical Results"?<><div className="report-raw-sections">{["Network & Port Observations","HTTP Headers & TLS","DAST Evidence","SAST Evidence","Dependency Results","Technology Fingerprints"].map((x,i)=><div key={x}><div><span>0{i+1}</span><strong>{x}</strong><Status tone="neutral">No source data</Status></div><p>Relevant technical output connected to findings will appear here. Unlimited raw scanner output is excluded.</p></div>)}</div><div className="report-code-empty report-raw-empty"><Icon name="command" size={22}/><strong>Technical results unavailable.</strong><span>Select a completed scan with retained evidence. Raw output is sanitized and scoped to relevant security observations.</span></div></>:
          evidenceSections.includes(activePage[0])?<><div className="report-evidence-card"><div><span>FINDING / EVIDENCE DETAIL</span><Status tone="neutral">No assessment selected</Status></div><div className="report-evidence-meta">{["Finding ID","Evidence ID","Scan ID","Asset ID","Timestamp","Verification"].map(x=><div key={x}><span>{x}</span><code>—</code></div>)}</div><div className="report-code-empty"><Icon name="command" size={22}/><strong>Evidence unavailable for this finding.</strong><span>Requests, responses, source code, dependency paths and scanner output are never fabricated.</span></div></div><ReportTable columns={activePage[0]==="Technical Appendix"?["Evidence ID","Finding ID","Type","Timestamp","Source","Verification"]:["ID","Finding","Severity","Asset","Location","CVE / CWE","Risk","Status","SLA"]}/></>:
          <ReportPlaceholder title={activePage[0].toUpperCase()} copy="This section is populated from the selected assessment and authoritative Sentinal records."/>}
          <div className="report-paper-footer"><span>CONFIDENTIAL · SENTINAL SECURITY OPERATIONS</span><span>{selectedPage} / {pages.length}</span></div></>}
        </article></div>
      </section>
      <aside className="report-inspector"><ReportIntegritySeal page={selectedPage} total={pages.length}/><div className="report-inspector-section"><span>REPORT TEMPLATE</span><strong>Full Security Assessment</strong><small>Dynamic · {pages.length} core sections + finding continuations</small></div><div className="report-inspector-section"><span>DATA INTEGRITY</span><div className="integrity-status"><Icon name="shield" size={16}/><strong>Evidence enforced</strong></div><small>No technical evidence is rendered without a source record.</small></div><div className="report-inspector-section"><span>CHAIN OF CUSTODY</span>{[["Source binding","Awaiting assessment"],["Evidence fingerprint","Unavailable"],["Redaction policy","Enforced"],["Generation state","Preview only"]].map(([a,b])=><div className="inspector-row" key={a}><span>{a}</span><strong>{b}</strong></div>)}</div><div className="report-inspector-section"><span>REPORT METADATA</span>{[["Assessment","Not selected"],["Scan","Not selected"],["Evidence","0 linked"],["Classification","Confidential"]].map(([a,b])=><div className="inspector-row" key={a}><span>{a}</span><strong>{b}</strong></div>)}</div><div className="report-actions"><Button variant="primary" icon="report">Export PDF</Button><Button icon="external">Export JSON</Button><Button icon="external">Export CSV</Button><Button icon="assets">Share Report</Button><Button icon="package">Evidence Package</Button></div></aside>
    </div>:
    <div className="report-generator"><div className="generator-main"><DetailSection title="GENERATE SECURITY REPORT"><div className="report-type-grid">{reportTypes.map((type,index)=><button className={index===0?"selected":""} key={type}><Icon name={index===0?"shield":index===1?"bug":index===2?"report":index===3?"command":"assets"} size={20}/><strong>{type}</strong><span>{index===0?"Complete assessment, evidence and appendices":"Focused report generated from selected data"}</span></button>)}</div><div className="generator-fields">{["Assessment","Assets","Completed Scan","Date Range","Minimum Severity"].map(label=><label key={label}><span>{label}</span><div>Not selected <Icon name="chevron" size={13}/></div></label>)}</div><div className="generator-options">{["Include Evidence","Include Remediation","Include Attack Paths","Include Threat Intelligence","Include Risk Trends","Include Governance","Include Scanner Configuration","Include Raw Technical Results"].map(x=><label key={x}><input type="checkbox" defaultChecked/><span>{x}</span></label>)}</div><div className="generator-submit"><Button variant="primary" icon="report">Generate Report</Button><span>Select a completed assessment before generation.</span></div></DetailSection></div>
      <div className="generator-side"><DetailSection title="REPORT ESTIMATE"><div className="estimate-grid">{[["Estimated pages","10–20+"],["Generation time","Calculated after selection"],["Evidence records","0"],["Findings included","0"]].map(([a,b])=><div key={a}><span>{a}</span><strong>{b}</strong></div>)}</div></DetailSection><DetailSection title="GENERATION STATUS"><div className="generation-status"><div><span>READY</span><strong>Waiting for assessment</strong></div><div className="generation-track"><i/></div>{["Queued","Collecting Evidence","Building Findings","Building Appendices","Rendering PDF","Completed"].map(x=><span key={x}>{x}</span>)}</div></DetailSection></div>
    </div>}
  </>;
}

function ReportIntegritySeal({ page, total }: { page: number; total: number }) {
  const cells = Array.from({length:49},(_,index)=>(index*7+page*5+total)%11<5);
  return <div className="report-integrity-seal"><div className="integrity-orbit"><div className="integrity-orbit-inner"><Icon name="shield" size={22}/><strong>A</strong></div><i/><i/><i/></div><div className="integrity-seal-copy"><span>DOCUMENT INTEGRITY</span><strong>Sentinal Evidence Seal</strong><small>Verification fingerprint assigned during generation</small><div className="integrity-matrix" aria-label="Decorative document fingerprint preview">{cells.map((active,index)=><i className={active?"active":""} key={index}/>)}</div></div></div>;
}

function ReportPlaceholder({ title, copy }: { title: string; copy: string }) {
  return <div className="report-placeholder"><span>{title}</span><p>{copy}</p><small>Source: selected Sentinal assessment</small></div>;
}

function ReportTable({ columns }: { columns: string[] }) {
  return <div className="report-table"><div>{columns.map(x=><span key={x}>{x}</span>)}</div><div className="report-table-empty"><Icon name="shield" size={18}/><strong>No source records selected</strong><span>Rows are generated only from authoritative assessment data.</span></div></div>;
}

function SettingsPhasePage({ profile, onSave }: { profile: AccountProfile; onSave: (profile: AccountProfile) => void }) {
  const [section,setSection] = useState("Profile");
  const [draftProfile,setDraftProfile] = useState(profile);
  useEffect(() => setDraftProfile(profile), [profile]);
  const sections = ["Profile","Organization","Users","Roles","Security","API","Notifications"];
  return <><div className="page-heading"><div><div className="eyebrow">ACCOUNT & ACCESS</div><div className="page-title">Settings</div><div className="page-subtitle">Manage profile, organization, access and security preferences.</div></div></div>
    <div className="settings-layout"><div className="settings-nav">{sections.map(x=><button className={section===x?"active":""} onClick={()=>setSection(x)} key={x}>{x}<Icon name="chevron" size={13}/></button>)}</div><div className="settings-content">{section==="Profile"?<DetailSection title="PROFILE"><div className="settings-form"><label><span>Name</span><input value={draftProfile.name} onChange={event=>setDraftProfile({...draftProfile,name:event.target.value})}/></label><label><span>Email</span><input value={draftProfile.email} onChange={event=>setDraftProfile({...draftProfile,email:event.target.value})}/></label><label><span>Role</span><input value={draftProfile.role} onChange={event=>setDraftProfile({...draftProfile,role:event.target.value})}/></label><label><span>Last login</span><input value="Today · 13:42 UTC" readOnly/></label><Button variant="primary" onClick={()=>onSave(draftProfile)}>Save Changes</Button></div></DetailSection>:section==="Organization"?<DetailSection title="ORGANIZATION"><div className="settings-form"><label><span>Organization name</span><input value={draftProfile.organization} onChange={event=>setDraftProfile({...draftProfile,organization:event.target.value})}/></label><label><span>Organization ID</span><input value="org_arcfield_01" readOnly/></label><label><span>Environment</span><input value="Production" readOnly/></label><label><span>Security configuration</span><input value="Enterprise policy set" readOnly/></label><Button variant="primary" onClick={()=>onSave(draftProfile)}>Save Changes</Button></div></DetailSection>:section==="Users"?<DetailSection title="USERS"><div className="settings-users"><div><span>User</span><span>Role</span><span>Status</span><span>Last Active</span><span>Actions</span></div>{[[draftProfile.name,"Administrator","Active","Now"],["A. Rivera","Security Analyst","Active","18m ago"],["S. Park","Viewer","Active","2h ago"]].map(r=><div key={r[0]}><strong>{r[0]}</strong><span>{r[1]}</span><Status tone="success">{r[2]}</Status><time>{r[3]}</time><div><Button variant="ghost">View</Button><Button variant="ghost">Edit</Button></div></div>)}</div></DetailSection>:section==="Roles"?<DetailSection title="ROLES & PERMISSIONS"><div className="roles-matrix"><div><span>Role</span>{["Assets","Scans","Findings","Remediation","Cases","Reports","Settings"].map(x=><span key={x}>{x}</span>)}</div>{["Administrator","Security Analyst","Viewer"].map((role,i)=><div key={role}><strong>{role}</strong>{Array.from({length:7}).map((_,j)=><span key={j}>{i===0||i===1&&j<6||i===2&&[0,2,5].includes(j)?"✓":"No"}</span>)}</div>)}</div></DetailSection>:section==="API"?<DetailSection title="API ACCESS"><div className="api-settings"><p>API credentials are masked and cannot be retrieved after creation.</p><div><span>API key</span><code>sx_live_••••••••••••••••</code><Button>Rotate Key</Button></div><div><span>Last used</span><strong>14:32:11 UTC</strong></div></div></DetailSection>:<DetailSection title={section.toUpperCase()}><div className="settings-options">{[["Session timeout","30 minutes"],["Multi-factor authentication","Required"],["Security alerts","Enabled"],["Administrative notifications","Enabled"]].map(([a,b])=><div key={a}><span>{a}</span><strong>{b}</strong></div>)}</div></DetailSection>}</div></div>
  </>;
}

function NotificationCenterPage({ navigate }: { navigate: (page: string) => void }) {
  const [tab,setTab] = useState("All");
  const [read,setRead] = useState<string[]>([]);
  const notifications = [["Critical","SQL Injection detected","api-prod-01","2 minutes ago","Finding Detail"],["SLA","Finding approaching SLA breach","FND-2024-01842","3 hours ago","SLA & Risk"],["Monitoring","New endpoint detected","api-prod-01","14 minutes ago","Continuous Monitoring"],["Case","CASE-1842 assigned to you","Potential customer data exposure","21 minutes ago","Security Cases"],["System","Scan engine update completed","Scanner fabric","1 hour ago","Scans"]];
  const shown = notifications.filter(n=>tab==="All"||n[0]===tab||tab==="Assigned"&&n[0]==="Case"||tab==="System"&&n[0]==="System");
  return <><div className="page-heading"><div><div className="eyebrow">SECURITY NOTIFICATIONS</div><div className="page-title">Activity Center</div><div className="page-subtitle">Review assigned work, critical changes and Sentinal system activity.</div></div><Button onClick={()=>setRead(notifications.map(n=>n[1]))}>Mark All Read</Button></div>
    <TabNavigation tabs={["All","Critical","Assigned","System"]} active={tab} onChange={setTab}/>
    <DetailSection title={`${shown.length} NOTIFICATIONS`}><div className="notification-list">{shown.map(([type,title,object,time,target])=><div className={read.includes(title)?"read":""} key={title}><span className={`notification-type type-${type.toLowerCase()}`}>{type}</span><div><strong>{title}</strong><code>{object}</code><time>{time}</time></div><div><Button variant="ghost" onClick={()=>setRead([...read,title])}>Mark as read</Button><Button onClick={()=>navigate(target)}>Open related object</Button></div></div>)}</div></DetailSection>
  </>;
}

function ModulePage({ name }: { name: string }) {
  return <><div className="page-heading"><div><div className="eyebrow">Sentinal module</div><div className="page-title">{name}</div><div className="page-subtitle">Enterprise security intelligence and operational controls for {name.toLowerCase()}.</div></div><Button variant="primary" icon="plus">Create new</Button></div>
    <div className="module-state"><div className="module-visual"><Icon name={navSections.flatMap(s=>s.items).find(i=>i[0]===name)?.[1] || "shield"} size={30}/></div><div className="module-content"><span>Workspace ready</span><strong>{name} is connected to your security data</strong><p>This module is available from the unified Sentinal operations workspace. Configure data sources and permissions to begin.</p><div><Button variant="primary">Configure module</Button><Button>View documentation</Button></div></div><div className="module-facts"><div><span>Data status</span><Status tone="success">Connected</Status></div><div><span>Last synchronized</span><strong>4 minutes ago</strong></div><div><span>Access level</span><strong>Administrator</strong></div></div></div>
  </>;
}

function FindingDrawer({ finding, close }: { finding: typeof findings[0]; close: () => void }) {
  return <><div className="drawer-backdrop" onClick={close}/><aside className="drawer"><div className="drawer-top"><div><span className="mono muted">FND-2024-01842</span><div className="drawer-title">{finding.name}</div><div className="drawer-badges"><Severity level={finding.severity as any}/><Status tone="warning">{finding.status}</Status><span className="cvss">CVSS {finding.cvss}</span></div></div><Button variant="icon" onClick={close}>×</Button></div>
    <div className="drawer-actions"><Button variant="primary">Assign finding</Button><Button>Change status</Button><Button variant="icon" icon="more"/></div>
    <div className="drawer-tabs"><button className="active">Overview</button><button>Evidence</button><button>Remediation</button><button>History</button></div>
    <div className="drawer-body"><div className="risk-banner"><div><span>Sentinal risk score</span><strong>{finding.risk}<small>/100</small></strong></div><div className="risk-factors"><span>Internet exposed</span><span>Exploit available</span><span>KEV listed</span></div></div>
    <div className="drawer-section"><div className="section-label">Description</div><p>User-controlled input is passed directly into a SQL query without sufficient parameterization. An unauthenticated attacker may modify the query structure and access sensitive application data.</p></div>
    <div className="drawer-section"><div className="section-label">Affected resource</div><div className="tech-grid"><div><span>Asset</span><strong className="mono">{finding.asset}</strong></div><div><span>Endpoint</span><strong className="mono">POST /v2/auth/login</strong></div><div><span>Parameter</span><strong className="mono">email</strong></div><div><span>CWE</span><strong className="accent">CWE-89</strong></div></div></div>
    <div className="drawer-section"><div className="section-label">Evidence</div><div className="code-block"><div><span>Request evidence</span><b>Sanitized</b></div><code>POST /v2/auth/login HTTP/1.1{"\n"}Host: api.arcfield.io{"\n\n"}{"{"}"email": "test' OR 1=1--", "password": "••••••"{"}"}</code></div></div>
    <div className="ai-panel"><div className="ai-title"><Icon name="spark" size={17}/><div><strong>AI Security Analyst</strong><span>Analysis not generated</span></div></div><p>No generated interpretation is available. Verified scanner evidence remains visible above.</p><Button variant="ghost">Open analysis workspace <Icon name="external" size={13}/></Button></div>
    </div></aside></>;
}

function LegalPage({ type }: { type: "Privacy Policy" | "Terms and Conditions" }) {
  const privacy = [
    ["1. Scope","This policy describes how Sentinal handles information when authorized users access the security platform. It applies to account information, security telemetry, audit records, and support communications processed through the service."],
    ["2. Information processed","Sentinal may process administrator-provided account details, authentication records, asset identifiers, scan configuration, vulnerability evidence, audit events, and technical diagnostics. Customers control the systems and data submitted for assessment."],
    ["3. Purpose of processing","Information is used to provide authorized security assessment, vulnerability management, monitoring, investigation, reporting, access control, service reliability, and support functions."],
    ["4. Data sharing","Customer security data is not sold. Information may be disclosed to service providers that support platform operations, when directed by the customer, or when legally required. Production subprocessors must be documented before launch."],
    ["5. Retention and deletion","Retention periods must follow the customer agreement and configured workspace policies. Authorized administrators may request deletion subject to security, legal, and audit requirements."],
    ["6. Security","Sentinal is designed to use role-based access, audit logging, encryption, and operational monitoring. No security control eliminates all risk. Customers remain responsible for account security and authorized scan scope."],
    ["7. Privacy requests","Requests concerning access, correction, deletion, or data portability must be submitted through the organization contact published with the production service."],
    ["8. Policy updates","Material changes will be published with a revised effective date. The production owner must provide the legal entity, contact details, jurisdiction, subprocessors, and final retention terms before launch."],
  ];
  const terms = [
    ["1. Authorized use","Sentinal may be used only by authorized users and only against assets, applications, networks, and repositories the customer is permitted to assess. Unauthorized scanning or testing is prohibited."],
    ["2. Accounts and access","Users must protect credentials, use assigned accounts, and promptly report suspected compromise. Administrators are responsible for role assignments and removal of access when it is no longer required."],
    ["3. Security testing","Some assessments may affect system availability or generate network traffic. Customers are responsible for approving scan scope, timing, credentials, and testing methods before execution."],
    ["4. Customer data","Customers retain responsibility for data submitted to the service and for ensuring that its collection and processing are lawful. Sentinal may process that data only to provide and secure the contracted service."],
    ["5. Platform availability","Maintenance, security response, and dependencies may affect availability. Production service levels, support commitments, and remedies must be defined in the applicable customer agreement."],
    ["6. Intellectual property","The Sentinal platform, interface, documentation, and related software remain the property of their respective owner. Customers retain ownership of their systems, data, and reports as defined by contract."],
    ["7. Prohibited conduct","Users must not bypass access controls, interfere with the service, introduce malicious code, test unapproved targets, or use findings to compromise third-party systems."],
    ["8. Suspension and termination","Access may be suspended to address security threats, unlawful activity, material breach, or risk to the service. Data handling following termination must follow the customer agreement and applicable law."],
    ["9. Final legal terms","The production owner must add the contracting entity, governing law, warranty terms, liability limits, dispute process, and contact details before these terms are approved for launch."],
  ];
  const sections = type === "Privacy Policy" ? privacy : terms;
  return <div className="legal-page"><div className="legal-header"><div className="eyebrow">SENTINAL LEGAL</div><div className="page-title">{type}</div><p>{type === "Privacy Policy" ? "How Sentinal processes and protects information used by the security platform." : "Conditions governing authorized access to and use of the Sentinal security platform."}</p></div><div className="legal-document">{sections.map(([title,copy])=><section key={title}><div>{title}</div><p>{copy}</p></section>)}</div></div>;
}

function PageSpatialDiagram({ active, mode }: { active: string; mode: string }) {
  const seed = Array.from(active).reduce((total,character,index)=>total+character.charCodeAt(0)*(index+3),0);
  const nodes = Array.from({length:6},(_,index)=>({
    x: 125 + ((seed * (index + 5) * 17) % 470),
    y: 35 + ((seed * (index + 7) * 11) % 140),
  }));
  const core = mode==="threat-map" ? <g className="diagram-threat-map-core"><path d="m360 62 62 31-15 48-57 30-59-32-15-48z"/><path d="m360 62 1 109M276 91l85 19 61-17M291 139l70-29 56 31M306 63l55 47 27-55M415 141l39 27M291 139l-35 28"/></g>
    : mode==="attack-paths" ? <g className="diagram-path-core"><path d="m251 120 49-29 48 29-48 29zM324 82l49-29 48 29-48 29zM397 120l49-29 48 29-48 29z"/><path d="m300 91 24-9m97 0 24 9"/></g>
    : mode==="workflows" ? <g className="diagram-workflow-core"><path d="m228 105 37-23 38 23-38 23zM323 105l37-23 38 23-38 23zM418 105l37-23 38 23-38 23z"/><path d="M303 105h20m75 0h20M265 128v25h190v-25"/></g>
    : mode==="api-scan" ? <g className="diagram-api-core"><path d="M281 73h66v69h-66zM373 73h66v69h-66z"/><path d="M290 63h48v10h-48zM382 63h48v10h-48zM347 106h26M347 98l-9 8 9 8"/><path d="M293 91h42m-42 13h34m-34 13h39M385 91h41m-41 13h33m-33 13h39"/></g>
    : mode==="sast-scan" ? <g className="diagram-sast-core"><path d="m283 73 26-19m-26 19 26 19M437 73l-26-19m26 19-26 19"/><path d="M332 62h39v22h-39zM306 115h42v25h-42zM372 115h42v25h-42zM352 84v17m-25 0h62m-62 0v14m62-14v14"/></g>
    : mode==="scan-history" ? <g className="diagram-history-core"><path d="M273 143h33V99h-33zM329 143h33V69h-33zM385 143h33V47h-33zM441 143h33V87h-33z"/><path d="M257 151h201M276 88l69-26 68-13 50 26"/></g>
    : mode==="nuclei-scan" ? <g className="diagram-nuclei-core"><circle cx="360" cy="105" r="66"/><circle cx="360" cy="105" r="45"/><circle cx="360" cy="105" r="23"/><path d="M360 39v132M294 105h132M313 58l94 94M407 58l-94 94M360 105l47-47"/></g>
    : mode==="finding-triage" ? <g className="diagram-finding-core"><path d="m360 43 66 25v46c0 39-28 62-66 81-38-19-66-42-66-81V68z"/><path d="m329 106 20 20 43-47"/><path d="M305 71h25m55 0h29"/></g>
    : mode==="ai-analyst" ? <g className="diagram-ai-core"><circle cx="360" cy="104" r="17"/><circle cx="301" cy="70" r="10"/><circle cx="418" cy="69" r="10"/><circle cx="286" cy="136" r="10"/><circle cx="438" cy="137" r="10"/><circle cx="360" cy="163" r="10"/><path d="m310 75 36 21m28 0 35-21m-58 20-59 32m77-32 59 32m-77-15v30m-64-64 108 67m59-69-107 68"/></g>
    : mode==="secure-terminal" ? <g className="diagram-terminal-core"><path d="m283 63 77-35 77 35v82l-77 36-77-36z"/><path d="m283 63 77 39 77-39m-77 39v79M283 101h154"/><path d="m322 115 13 10-13 10m20 0h35"/></g>
    : mode==="compliance" ? <g className="diagram-compliance-core"><path d="M289 47h121l30 29v96H289z"/><path d="M410 47v30h30M309 94h17m10 0h88M309 117h17m10 0h88M309 140h17m10 0h69"/><path d="m309 93 4 4 7-9m-11 28 4 4 7-9m-11 28 4 4 7-9"/></g>
    : mode==="surface" ? <g className="diagram-surface-core"><path d="m286 118 74-38 76 39-75 39z"/><path d="m301 92 59-30 61 31-60 31z"/><path d="m317 68 43-22 45 23-44 23z"/><path d="M360 46v-18"/></g>
    : mode==="scan" ? <g className="diagram-scan-core"><path d="m306 55 64-25 55 31-65 26z"/><path d="m306 55 54 32v69l-54-32z"/><path d="m360 87 65-26v69l-65 26z"/><path className="diagram-sweep" d="m306 88 54 32 65-26"/></g>
    : mode==="code" ? <g className="diagram-code-core"><rect x="331" y="38" width="59" height="30"/><rect x="271" y="99" width="54" height="29"/><rect x="334" y="99" width="54" height="29"/><rect x="397" y="99" width="54" height="29"/><path d="M360 68v16M298 84h126M298 84v15M361 84v15M424 84v15"/></g>
    : mode==="intel" ? <g className="diagram-intel-core"><circle cx="360" cy="102" r="64"/><circle cx="360" cy="102" r="42"/><circle cx="360" cy="102" r="19"/><path d="M360 38v128M296 102h128M315 57l90 90M405 57l-90 90"/></g>
    : mode==="response" ? <g className="diagram-response-core"><path d="m250 102 42-28 42 28-42 28zM335 102l42-28 42 28-42 28zM420 102l42-28 42 28-42 28z"/><path d="M334 102h1M419 102h1"/></g>
    : mode==="monitor" ? <g className="diagram-monitor-core"><path d="M225 105h48l17-43 28 87 31-105 30 83 19-48 24 52 19-26h54"/><path d="M225 156h270M225 52h270"/></g>
    : mode==="report" ? <g className="diagram-report-core"><path d="M287 56h101l32 31v82H287z"/><path d="M388 56v31h32M306 108h91M306 126h91M306 144h64"/><path d="m310 42 96 1 30 29" opacity=".45"/><path d="m326 29 94 1 27 28" opacity=".25"/></g>
    : mode==="workflow" ? <g className="diagram-response-core"><path d="m250 102 42-28 42 28-42 28zM335 102l42-28 42 28-42 28zM420 102l42-28 42 28-42 28z"/><path d="M334 102h1M419 102h1"/></g>
    : mode==="scan-orbit" ? <g className="diagram-intel-core"><circle cx="360" cy="102" r="61"/><ellipse cx="360" cy="102" rx="61" ry="24"/><ellipse cx="360" cy="102" rx="24" ry="61"/><path d="M299 102h122M360 41v122"/><circle cx="411" cy="82" r="6"/></g>
    : <g className="diagram-system-core"><path d="m360 37 62 36v72l-62 36-62-36V73z"/><circle cx="360" cy="109" r="32"/><path d="M360 37v40M422 73l-34 20M422 145l-34-20M360 181v-40M298 145l34-20M298 73l34 20"/></g>;
  return <svg viewBox="0 0 720 210" role="img" aria-label={`${active} unique three-dimensional diagram`}>
    <g className="page-diagram-grid"><path d="M65 177 360 20l297 157M65 145 360-125 657 145M65 113 360-157 657 113"/><path d="M143 190V73M216 194V33M288 198V-7M360 202V-47M432 198V-7M504 194V33M577 190V73"/></g>
    <g className="page-diagram-links">{nodes.map((node,index)=><path d={`M360 108 L${node.x} ${node.y}`} key={`link-${index}`}/>)}</g>
    {core}
    <g className="page-diagram-nodes">{nodes.map((node,index)=><g key={`node-${index}`}><circle cx={node.x} cy={node.y} r={index%3===0?7:5}/><text x={node.x+10} y={node.y+3}>{String(index+1).padStart(2,"0")}</text></g>)}</g>
    <g className="page-diagram-scan-ring"><ellipse cx="360" cy="108" rx={108+(seed%45)} ry={34+(seed%18)}/><circle cx={360+(seed%70)} cy={74+(seed%48)} r="4"/></g>
  </svg>;
}

function PageSpatialSignature({ active }: { active: string }) {
  const pageConfigs: Record<string, { mode: string; eyebrow: string; title: string; layers: string[] }> = {
    "Attack Surface": { mode: "surface", eyebrow: "3D EXPOSURE TERRAIN", title: "Assets → Services → Exposure", layers: ["Assets", "Services", "Endpoints", "Risk"] },
    "Threat Map": { mode: "threat-map", eyebrow: "3D THREAT TOPOLOGY", title: "Target → Host → Finding", layers: ["Targets", "Hosts", "Endpoints", "Findings"] },
    "Attack Paths": { mode: "attack-paths", eyebrow: "3D ATTACK ROUTES", title: "Entry → Pivot → Impact", layers: ["Entry", "Identity", "Pivot", "Impact"] },
    "New Scan": { mode: "scan", eyebrow: "3D SCAN SETUP", title: "Scope → Profile → Assessment", layers: ["Target", "Scope", "Profile", "Launch"] },
    "Scan Orbit": { mode: "scan-orbit", eyebrow: "LIVE SCAN ORBIT", title: "Target → Probe → Evidence", layers: ["Target", "Probe", "Signals", "Evidence"] },
    Workflows: { mode: "workflows", eyebrow: "3D WORKFLOW CHAIN", title: "Request → Extract → Assert", layers: ["Request", "Response", "Variables", "Assertions"] },
    "API Scan": { mode: "api-scan", eyebrow: "3D API CONTRACT MAP", title: "Specification → Operation → Test", layers: ["Contract", "Routes", "Auth", "Checks"] },
    "SAST Scan": { mode: "sast-scan", eyebrow: "3D SOURCE ANALYSIS", title: "Source → Data Flow → Sink", layers: ["Files", "Rules", "Data flow", "Findings"] },
    Scans: { mode: "scan-history", eyebrow: "3D ASSESSMENT HISTORY", title: "Queued → Running → Completed", layers: ["Queued", "Running", "Completed", "Failed"] },
    "Nuclei Scanner": { mode: "nuclei-scan", eyebrow: "3D TEMPLATE PROBES", title: "Template → Matcher → Evidence", layers: ["Templates", "Requests", "Matchers", "Evidence"] },
    Findings: { mode: "finding-triage", eyebrow: "3D FINDING TRIAGE", title: "Severity → Confidence → Priority", layers: ["Severity", "Confidence", "Impact", "Priority"] },
    "AI Security Analyst": { mode: "ai-analyst", eyebrow: "3D ANALYSIS GRAPH", title: "Evidence → Interpretation → Advice", layers: ["Evidence", "Context", "Analysis", "Advisory"] },
    "Secure Terminal": { mode: "secure-terminal", eyebrow: "3D SECURE EXECUTION", title: "Command → Guardrail → Result", layers: ["Command", "Policy", "Execution", "Output"] },
    Compliance: { mode: "compliance", eyebrow: "3D CONTROL COVERAGE", title: "Framework → Control → Evidence", layers: ["Framework", "Controls", "Evidence", "Status"] },
    Reports: { mode: "report", eyebrow: "3D EVIDENCE REPORT MODEL", title: "Scan → Evidence → Report", layers: ["Scan", "Finding", "Evidence", "Report"] },
    "Attack Path Detail": { mode: "attack-paths", eyebrow: "3D PATH INSPECTION", title: "Entry point → Weakness → Outcome", layers: ["Entry", "Weakness", "Pivot", "Outcome"] },
    "Scan Detail": { mode: "scan", eyebrow: "3D SCAN TELEMETRY", title: "Phase → Engine → Result", layers: ["Phase", "Engine", "Requests", "Result"] },
    "Finding Detail": { mode: "finding-triage", eyebrow: "3D EVIDENCE INSPECTION", title: "Source → Evidence → Risk", layers: ["Source", "Evidence", "Confidence", "Risk"] },
    "Asset Detail": { mode: "surface", eyebrow: "3D ASSET PROFILE", title: "Identity → Services → Exposure", layers: ["Identity", "Services", "Endpoints", "Findings"] },
    "Exposure Detail": { mode: "threat-map", eyebrow: "3D EXPOSURE PROFILE", title: "Asset → Surface → Risk", layers: ["Asset", "Surface", "Signals", "Risk"] },
    "GitHub Repositories": { mode: "code", eyebrow: "3D REPOSITORY GRAPH", title: "Repository → Branch → Code", layers: ["Repository", "Branch", "Files", "Findings"] },
    "Code Findings": { mode: "sast-scan", eyebrow: "3D CODE EVIDENCE", title: "Rule → Source → Data flow", layers: ["Rule", "Source", "Data flow", "Sink"] },
    Secrets: { mode: "code", eyebrow: "3D SECRET TRACE", title: "Repository → Secret signal → Rotation", layers: ["Repository", "Pattern", "Exposure", "Response"] },
    DAST: { mode: "scan", eyebrow: "3D DYNAMIC TESTING", title: "Route → Input → Response", layers: ["Routes", "Inputs", "Responses", "Evidence"] },
    "SCA / Dependencies": { mode: "code", eyebrow: "3D DEPENDENCY GRAPH", title: "Package → Version → Advisory", layers: ["Package", "Version", "CVE", "Remediation"] },
    "CVE Intelligence": { mode: "intel", eyebrow: "3D VULNERABILITY INTELLIGENCE", title: "CVE → Exploit signal → Exposure", layers: ["CVE", "KEV", "EPSS", "Asset"] },
    "Threat Intelligence": { mode: "intel", eyebrow: "3D THREAT SIGNALS", title: "Indicator → Actor → Exposure", layers: ["Indicator", "Source", "Asset", "Signal"] },
    Remediation: { mode: "response", eyebrow: "3D REMEDIATION FLOW", title: "Finding → Fix → Verification", layers: ["Finding", "Owner", "Fix", "Verify"] },
    "SLA & Risk": { mode: "response", eyebrow: "3D RISK PRIORITIZATION", title: "Risk → SLA → Due action", layers: ["Risk", "Severity", "SLA", "Action"] },
    Exceptions: { mode: "response", eyebrow: "3D EXCEPTION CONTROL", title: "Request → Approval → Expiry", layers: ["Request", "Owner", "Approval", "Expiry"] },
    "Security Cases": { mode: "response", eyebrow: "3D CASE INVESTIGATION", title: "Signal → Evidence → Resolution", layers: ["Signal", "Evidence", "Owner", "Resolution"] },
    "Security Operations": { mode: "response", eyebrow: "3D OPERATIONS FLOW", title: "Detect → Decide → Respond", layers: ["Detect", "Triage", "Respond", "Verify"] },
    "Continuous Monitoring": { mode: "monitor", eyebrow: "3D CONTINUOUS MONITORING", title: "Baseline → Change → Drift", layers: ["Baseline", "Observed", "Change", "Drift"] },
    "Security Baselines": { mode: "monitor", eyebrow: "3D BASELINE MODEL", title: "Expected → Observed → Gap", layers: ["Expected", "Observed", "Gap", "Review"] },
    Notifications: { mode: "report", eyebrow: "3D SIGNAL DELIVERY", title: "Event → Channel → Recipient", layers: ["Event", "Policy", "Channel", "Recipient"] },
    Settings: { mode: "system", eyebrow: "3D PLATFORM CONFIGURATION", title: "Policy → Integration → Service", layers: ["Policy", "Access", "Integration", "Service"] },
  };
  const exactConfig = pageConfigs[active];
  const discovery = ["Dashboard","Assets","Attack Surface","Attack Paths","Asset Detail","Attack Path Detail","Exposure Detail"];
  const scanning = ["New Scan","Scans","Nuclei Scanner","Scan Detail"];
  const code = ["GitHub Repositories","Repository Scans","Code Findings","Secrets","SAST","SAST Scan","DAST","SCA / Dependencies"];
  const intelligence = ["CVE Intelligence","Threat Intelligence","AI Security Analyst","Finding Detail","Findings"];
  const response = ["Remediation","SLA & Risk","Exceptions","Security Cases","Security Operations"];
  const monitoring = ["Continuous Monitoring","Security Baselines"];
  const reporting = ["Reports","Notifications","Settings"];
  const config = exactConfig || (discovery.includes(active)
    ? {mode:"surface",eyebrow:"SPATIAL EXPOSURE MODEL",title:"Discover → Map → Correlate",layers:["Edge","Service","Application","Data"]}
    : scanning.includes(active)
    ? {mode:"scan",eyebrow:"3D PROBE VOLUME",title:"Target → Analyze → Verify",layers:["Target","Templates","Matchers","Evidence"]}
    : code.includes(active)
    ? {mode:"code",eyebrow:"CODE SECURITY GRAPH",title:"Source → Dependency → Runtime",layers:["Repository","Source","Package","Finding"]}
    : intelligence.includes(active)
    ? {mode:"intel",eyebrow:"INTELLIGENCE CONSTELLATION",title:"CVE → Signal → Finding",layers:["CVE","KEV","EPSS","Evidence"]}
    : response.includes(active)
    ? {mode:"response",eyebrow:"RESPONSE ORCHESTRATION",title:"Risk → Owner → Resolution",layers:["Finding","SLA","Case","Action"]}
    : monitoring.includes(active)
    ? {mode:"monitor",eyebrow:"CONTINUOUS STATE MODEL",title:"Baseline → Change → Drift",layers:["Baseline","Observed","Change","Drift"]}
    : reporting.includes(active)
    ? {mode:"report",eyebrow:"EVIDENCE REPORT MODEL",title:"Evidence → Section → Report",layers:["Scan","Finding","Evidence","Report"]}
    : {mode:"system",eyebrow:`${active.toUpperCase()} SPATIAL MODEL`,title:`${active} → Context → Action`,layers:["Signal","Context","Risk","Action"]});
  return <section className={`page-spatial-signature spatial-${config.mode}`}>
    <div className="page-spatial-copy"><span>{config.eyebrow}</span><strong>{config.title}</strong><small>Context model for {active}</small></div>
    <PageSpatialDiagram active={active} mode={config.mode}/>
    <div className="page-spatial-legend">{config.layers.map((layer,index)=><div key={layer}><i className={`spatial-dot-${index+1}`}/><span>{layer}</span><b>0{index+1}</b></div>)}</div>
  </section>;
}

export default function App() {
  const location = useLocation();
  const routerNavigate = useNavigate();
  const currentPage = pageForLocation(location.pathname, location.hash, location.search);
  const [active, setActive] = useState<AppPageName>(() => currentPage ?? "Dashboard");
  const [menuOpen, setMenuOpen] = useState(false);
  const [motionOverride, setMotionOverride] = useState<boolean>(() => {
    const saved = localStorage.getItem("sentinal.motionEnabled");
    return saved === null ? true : saved === "true";
  });
  const [selectedScanId, setSelectedScanId] = useState<string | null>(() => sessionStorage.getItem("secprobe.scanId"));
  const [selectedFinding, setSelectedFinding] = useState<FindingRecord | null>(null);
  const [selectedAttackPath, setSelectedAttackPath] = useState<AttackPath | null>(null);
  const [accountProfile, setAccountProfile] = useState<AccountProfile>(loadAccountProfile);
  const saveAccountProfile = (profile: AccountProfile) => {
    const normalized = {
      name: profile.name.trim() || defaultAccountProfile.name,
      email: profile.email.trim() || defaultAccountProfile.email,
      role: profile.role.trim() || defaultAccountProfile.role,
      organization: profile.organization.trim() || defaultAccountProfile.organization,
    };
    localStorage.setItem(accountProfileStorageKey, JSON.stringify(normalized));
    setAccountProfile(normalized);
  };
  useEffect(() => {
    if (selectedScanId) sessionStorage.setItem("secprobe.scanId", selectedScanId);
    else sessionStorage.removeItem("secprobe.scanId");
  }, [selectedScanId]);
  useEffect(() => {
    setActive(currentPage ?? "Dashboard");
  }, [currentPage]);
  useEffect(() => {
    window.scrollTo(0, 0);
  }, [location.pathname, location.search, location.hash]);
  const navigate = (name: string) => {
    const path = pathForPage(name);
    const page = path ? pageForLocation(path, "", "") : null;
    if (!path || !page) {
      throw new Error(`No application route is registered for "${name}".`);
    }
    routerNavigate(path);
    setActive(page);
    setMenuOpen(false);
  };
  const motionEnabled = motionOverride;
  const toggleMotion = () => {
    const next = !motionEnabled;
    localStorage.setItem("sentinal.motionEnabled", String(next));
    setMotionOverride(next);
  };
  const pageContent: Record<AppPageName, ReactNode> = {
    Dashboard: <Dashboard navigate={navigate} onSelectFinding={setSelectedFinding} onSelectScan={setSelectedScanId}/>,
    "Attack Surface": <AttackSurfacePage navigate={navigate} motionEnabled={motionEnabled}/>,
    "Threat Map": <ThreatMapPage/>,
    "Attack Paths": <AttackPathsPage scanId={selectedScanId} navigate={navigate} onSelectPath={setSelectedAttackPath}/>,
    "New Scan": <NewScanPage navigate={navigate} onScanStarted={setSelectedScanId}/>,
    "Scan Orbit": <ScanOrbitPage navigate={navigate} onSelectScan={setSelectedScanId} onSelectFinding={setSelectedFinding} selectedScanId={selectedScanId}/>,
    Workflows: <WorkflowCenterPage/>,
    "API Scan": <ApiScanPage navigate={navigate} onScanStarted={setSelectedScanId}/>,
    "SAST Scan": <SASTPage navigate={navigate} onScanStarted={setSelectedScanId}/>,
    Scans: <ScansPage navigate={navigate} onSelectScan={setSelectedScanId}/>,
    "Nuclei Scanner": <NucleiScannerPage/>,
    Findings: <FindingsPage onSelectFinding={finding => { setSelectedFinding(finding); navigate("Finding Detail"); }}/>,
    "AI Security Analyst": <AISecurityAnalystPhase2Page initialScanId={selectedScanId} initialFinding={selectedFinding} onSelectScan={setSelectedScanId}/>,
    "Secure Terminal": <Suspense fallback={<div className="terminal-loading">Loading secure terminal interface…</div>}><TerminalPage/></Suspense>,
    Compliance: <CompliancePage initialScanId={selectedScanId} onSelectFinding={setSelectedFinding} navigate={navigate}/>,
    Reports: <ReportsPhasePage/>,
    Settings: <SettingsPhasePage profile={accountProfile} onSave={saveAccountProfile}/>,
    "Privacy Policy": <LegalPage type="Privacy Policy"/>,
    "Terms and Conditions": <LegalPage type="Terms and Conditions"/>,
    "Asset Detail": <AssetDetailPage navigate={navigate}/>,
    "Finding Detail": <FindingDetailPage navigate={navigate} finding={selectedFinding}/>,
    "Scan Detail": <ScanDetailPage navigate={navigate} scanId={selectedScanId} onSelectFinding={finding => { setSelectedFinding(finding); navigate("Finding Detail"); }}/>,
    "Attack Path Detail": <AttackPathDetailPage navigate={navigate} path={selectedAttackPath}/>,
    "Exposure Detail": <ExposureAssetDetailPage navigate={navigate}/>,
    SAST: <SASTPage navigate={navigate} onScanStarted={setSelectedScanId}/>,
    DAST: <DASTPage/>,
    "SCA / Dependencies": <SCAPage/>,
    "GitHub Repositories": <GitHubRepositoriesPage navigate={navigate}/>,
    "Repository Scans": <RepositoryScansPage navigate={navigate}/>,
    "Code Findings": <CodeFindingsPage navigate={navigate}/>,
    Secrets: <SecretsPage/>,
    "CVE Intelligence": <CVEIntelligencePage/>,
    "Threat Intelligence": <ThreatIntelligencePhase2Page/>,
    Remediation: <RemediationPhasePage navigate={navigate}/>,
    "SLA & Risk": <SLARiskPhasePage/>,
    Exceptions: <ExceptionsPhasePage/>,
    "Security Cases": <CasesPhasePage/>,
    "Security Operations": <SecurityOperationsPhasePage navigate={navigate}/>,
    "Continuous Monitoring": <MonitoringPhasePage/>,
    "Security Baselines": <BaselinesPhasePage/>,
    Notifications: <NotificationCenterPage navigate={navigate}/>,
  };
  const content = useRoutes([
    ...appRoutes.map(route => ({ path: route.path, element: pageContent[route.name] })),
    { path: "/", element: currentPage ? pageContent[currentPage] : <NotFoundPage/> },
    { path: "*", element: <NotFoundPage/> },
  ]);
  const isCoreWorkspace = ["Dashboard","Threat Map","Workflows","New Scan","Scan Orbit","API Scan","Nuclei Scanner","Attack Surface","Attack Paths","Scans","Findings","Asset Detail","Finding Detail","Scan Detail","Attack Path Detail","Exposure Detail"].includes(active);
  const isAnalysisWorkspace = ["SAST","SAST Scan","DAST","SCA / Dependencies","CVE Intelligence","Threat Intelligence","AI Security Analyst"].includes(active);
  const isCodeWorkspace = ["GitHub Repositories","Repository Scans","Code Findings","Secrets"].includes(active);
  const isOperationsWorkspace = ["Compliance","Secure Terminal","Remediation","SLA & Risk","Exceptions","Security Cases","Security Operations","Continuous Monitoring","Security Baselines","Reports","Settings","Notifications"].includes(active);
  const hasSpatialSignature = ["Attack Surface", "Threat Map", "Attack Paths"].includes(active);
  return <div className={`app-shell ${isCoreWorkspace ? "core-workspace-mode" : ""} ${isAnalysisWorkspace ? "analysis-workspace-mode" : ""} ${isCodeWorkspace ? "code-workspace-mode" : ""} ${isOperationsWorkspace ? "operations-workspace-mode" : ""} ${active === "Attack Paths" ? "attack-path-mode" : ""} ${motionEnabled ? "spatial-motion-enabled" : ""}`}><Sidebar active={active} setActive={navigate} open={menuOpen} profile={accountProfile}/><div className="app-main"><Topbar active={active} toggleMenu={() => setMenuOpen(!menuOpen)} openNotifications={()=>navigate("Notifications")} openSettings={()=>navigate("Settings")} motionEnabled={motionEnabled} toggleMotion={toggleMotion} profile={accountProfile} onNavigate={navigate} onSelectScan={setSelectedScanId} onSelectFinding={setSelectedFinding}/><main className="content">{content}{hasSpatialSignature && <PageSpatialSignature active={active}/>}</main></div></div>;
}

function NotFoundPage() {
  return <section className="not-found-page" role="status">
    <span>404 · ROUTE NOT FOUND</span>
    <h1>This page is not available.</h1>
    <p>Choose a page from the navigation or return to the dashboard.</p>
    <Link to="/dashboard">Return to dashboard</Link>
  </section>;
}
