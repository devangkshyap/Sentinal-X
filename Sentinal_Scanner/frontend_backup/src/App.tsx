import { useEffect, useMemo, useState, type ReactNode } from "react";

type IconName =
  | "grid" | "assets" | "radar" | "route" | "scan" | "bug" | "code" | "globe"
  | "package" | "intel" | "spark" | "wrench" | "clock" | "exception" | "case"
  | "activity" | "monitor" | "baseline" | "drift" | "report" | "settings"
  | "search" | "bell" | "chevron" | "arrowUp" | "arrowDown" | "plus" | "filter"
  | "more" | "check" | "shield" | "server" | "external" | "command";

const iconPaths: Record<IconName, ReactNode> = {
  grid: <><rect x="3" y="3" width="7" height="7" rx="1"/><rect x="14" y="3" width="7" height="7" rx="1"/><rect x="3" y="14" width="7" height="7" rx="1"/><rect x="14" y="14" width="7" height="7" rx="1"/></>,
  assets: <><path d="M4 7h16v12H4z"/><path d="M8 7V4h8v3M8 12h.01M12 12h4"/></>,
  radar: <><circle cx="12" cy="12" r="9"/><circle cx="12" cy="12" r="5"/><path d="m12 12 6-6"/><circle cx="12" cy="12" r="1"/></>,
  route: <><circle cx="5" cy="18" r="2"/><circle cx="19" cy="6" r="2"/><path d="M7 18h3a2 2 0 0 0 2-2V8a2 2 0 0 1 2-2h3"/></>,
  scan: <><path d="M4 7V4h3M17 4h3v3M20 17v3h-3M7 20H4v-3"/><path d="M7 12h10M12 7v10"/></>,
  bug: <><path d="M8 9h8v7a4 4 0 0 1-8 0zM9 9V7a3 3 0 0 1 6 0v2M4 13h4M16 13h4M6 8l2 2M18 8l-2 2M6 18l2-2M18 18l-2-2"/></>,
  code: <><path d="m9 18-6-6 6-6M15 6l6 6-6 6M14 4l-4 16"/></>,
  globe: <><circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3c3 3 3 15 0 18M12 3c-3 3-3 15 0 18"/></>,
  package: <><path d="m12 3 8 4.5v9L12 21l-8-4.5v-9zM4 7.5l8 4.5 8-4.5M12 12v9M8 5.2l8 4.5"/></>,
  intel: <><path d="M12 3a7 7 0 0 0-4 12.7V19h8v-3.3A7 7 0 0 0 12 3zM9 22h6M9 12h6M12 9v6"/></>,
  spark: <><path d="m12 3 1.5 5.5L19 10l-5.5 1.5L12 17l-1.5-5.5L5 10l5.5-1.5zM19 16l.7 2.3L22 19l-2.3.7L19 22l-.7-2.3L16 19l2.3-.7z"/></>,
  wrench: <><path d="M14 6a4 4 0 0 0-5.4 5.4L3 17l4 4 5.6-5.6A4 4 0 0 0 18 10l-3 3-3-3z"/></>,
  clock: <><circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/></>,
  exception: <><path d="M12 3 3 20h18zM12 9v4M12 17h.01"/></>,
  case: <><rect x="3" y="7" width="18" height="13" rx="2"/><path d="M9 7V4h6v3M3 12h18M10 12v2h4v-2"/></>,
  activity: <><path d="M3 12h4l2-6 4 12 2-6h6"/></>,
  monitor: <><rect x="3" y="4" width="18" height="14" rx="2"/><path d="M8 22h8M12 18v4M7 11l3 3 7-7"/></>,
  baseline: <><path d="M4 19h16M6 16V8M10 16V4M14 16v-6M18 16V7"/></>,
  drift: <><path d="M4 7h11l-3-3M15 7l-3 3M20 17H9l3-3M9 17l3 3"/></>,
  report: <><path d="M6 3h9l4 4v14H6zM14 3v5h5M9 12h6M9 16h6"/></>,
  settings: <><circle cx="12" cy="12" r="3"/><path d="M19 13.5v-3l-2-.7-.8-1.9.9-2-2.1-2.1-2 .9-1.9-.8L10.5 2h-3l-.7 2-1.9.8-2-.9L.8 6l.9 2-.8 1.9-2 .6v3l2 .7.8 1.9-.9 2L3 20.2l2-.9 1.9.8.6 2h3l.7-2 1.9-.8 2 .9 2.1-2.1-.9-2 .8-1.9z" transform="translate(2 0) scale(.83)"/></>,
  search: <><circle cx="10.5" cy="10.5" r="6.5"/><path d="m16 16 5 5"/></>,
  bell: <><path d="M18 8a6 6 0 0 0-12 0c0 7-3 7-3 9h18c0-2-3-2-3-9M10 21h4"/></>,
  chevron: <path d="m9 18 6-6-6-6"/>,
  arrowUp: <><path d="m6 15 6-6 6 6"/><path d="M12 9v11"/></>,
  arrowDown: <><path d="m6 9 6 6 6-6"/><path d="M12 4v11"/></>,
  plus: <><path d="M12 5v14M5 12h14"/></>,
  filter: <path d="M3 5h18l-7 8v6l-4 2v-8z"/>,
  more: <><circle cx="5" cy="12" r="1"/><circle cx="12" cy="12" r="1"/><circle cx="19" cy="12" r="1"/></>,
  check: <path d="m5 12 4 4L19 6"/>,
  shield: <path d="M12 3 4.5 6v5c0 5.1 3.2 8.5 7.5 10 4.3-1.5 7.5-4.9 7.5-10V6z"/>,
  server: <><rect x="3" y="4" width="18" height="6" rx="1"/><rect x="3" y="14" width="18" height="6" rx="1"/><path d="M7 7h.01M7 17h.01M11 7h6M11 17h6"/></>,
  external: <><path d="M14 4h6v6M20 4l-9 9"/><path d="M18 13v7H4V6h7"/></>,
  command: <><rect x="3" y="5" width="18" height="14" rx="2"/><path d="m7 9 3 3-3 3M12 15h5"/></>,
};

function Icon({ name, size = 18 }: { name: IconName; size?: number }) {
  return <svg className="icon" width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.7" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">{iconPaths[name]}</svg>;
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
  { title: "Discover", items: [["Attack Surface", "radar"], ["Attack Paths", "route"]] },
  { title: "Assess", items: [["New Scan", "plus"], ["Scans", "scan"], ["Nuclei Scanner", "radar"], ["Findings", "bug"], ["SAST", "code"], ["DAST", "globe"], ["SCA / Dependencies", "package"]] },
  { title: "Code Security", items: [["GitHub Repositories", "code"], ["Repository Scans", "scan"], ["Code Findings", "bug"], ["Secrets", "shield"]] },
  { title: "Intelligence", items: [["CVE Intelligence", "bug"], ["Threat Intelligence", "intel"], ["AI Security Analyst", "spark"]] },
  { title: "Respond", items: [["Remediation", "wrench"], ["SLA & Risk", "clock"], ["Exceptions", "exception"], ["Security Cases", "case"], ["Security Operations", "activity"]] },
  { title: "Monitor", items: [["Continuous Monitoring", "monitor"], ["Security Baselines", "baseline"]] },
  { title: "Report", items: [["Reports", "report"], ["Settings", "settings"]] },
];

const findings = [
  { severity: "Critical", name: "SQL Injection in authentication endpoint", asset: "api-prod-01", source: "DAST", cvss: "9.8", status: "Open", sla: "4h overdue", assignee: "M. Chen", seen: "2 min ago", risk: 97 },
  { severity: "Critical", name: "Log4j remote code execution", asset: "internal-git", source: "SCA", cvss: "10.0", status: "Reopened", sla: "8h left", assignee: "A. Rivera", seen: "14 min ago", risk: 96 },
  { severity: "High", name: "Path Traversal in file export", asset: "web-prod-01", source: "DAST", cvss: "8.6", status: "In progress", sla: "1d left", assignee: "J. Okafor", seen: "31 min ago", risk: 84 },
  { severity: "High", name: "Insecure CORS Configuration", asset: "staging-api", source: "DAST", cvss: "7.5", status: "Open", sla: "2d left", assignee: "Unassigned", seen: "1h ago", risk: 78 },
  { severity: "Medium", name: "Outdated OpenSSL dependency", asset: "database-prod", source: "SCA", cvss: "6.5", status: "Triaged", sla: "6d left", assignee: "S. Park", seen: "2h ago", risk: 62 },
];

function Logo({ compact = false }: { compact?: boolean }) {
  return <div className="logo-wrap"><div className="logo-mark"><span /><span /></div>{!compact && <div className="brand-copy"><div className="wordmark">SECPROBE <b>A</b></div><small>SECURITY COMMAND CENTER</small></div>}</div>;
}

function Sidebar({ active, setActive, open }: { active: string; setActive: (s: string) => void; open: boolean }) {
  return <aside className={`sidebar ${open ? "sidebar-open" : ""}`}>
    <div className="sidebar-logo"><Logo /></div>
    <nav className="nav-scroll">
      {navSections.map(section => <div className="nav-section" key={section.title}>
        <div className="nav-label">{section.title}</div>
        {section.items.map(([label, icon]) => <button key={label} onClick={() => setActive(label)} className={`nav-item ${active === label ? "active" : ""}`}>
          <Icon name={icon} size={17}/><span>{label}</span>{active === label && <i />}
        </button>)}
      </div>)}
    </nav>
    <div className="sidebar-footer">
      <div className="org-row"><div className="org-icon">AX</div><div><strong>Arcfield Systems</strong><span>Enterprise workspace</span></div><Icon name="chevron" size={14}/></div>
      <div className="legal-links"><button onClick={() => setActive("Privacy Policy")}>Privacy</button><span>/</span><button onClick={() => setActive("Terms and Conditions")}>Terms</button></div>
      <div className="profile-row"><div className="avatar">MC</div><div><strong>Maya Chen</strong><span>Security Administrator</span></div><Icon name="more" size={16}/></div>
    </div>
  </aside>;
}

function Topbar({ active, toggleMenu, openNotifications }: { active: string; toggleMenu: () => void; openNotifications: () => void }) {
  return <header className="topbar">
    <div className="mobile-logo"><Button variant="icon" icon="grid" onClick={toggleMenu}/><Logo /></div>
    <div className="breadcrumbs"><span>SecProbe A</span><Icon name="chevron" size={13}/><strong>{active}</strong></div>
    <div className="global-search"><Icon name="search" size={16}/><input placeholder="Search assets, CVEs, endpoints, findings..." /><kbd>CTRL + K</kbd></div>
    <div className="top-actions"><div className="probe-mesh"><div className="probe-wave">{[2,5,3,8,5,11,7,4,9,5,3].map((height,index)=><i style={{height}} key={index}/>)}</div><div><span>PROBE MESH</span><strong>ACTIVE</strong></div></div><div className="health"><i />SECPROBE A OPERATIONAL</div><Button variant="icon" icon="bell" onClick={openNotifications}/><div className="top-avatar">MC</div><div className="top-org">ARCFIELD <Icon name="chevron" size={11}/></div></div>
  </header>;
}

function MetricCard({ label, value, delta, icon, tone }: { label: string; value: string; delta: string; icon: IconName; tone?: string }) {
  const up = !delta.startsWith("−");
  return <div className={`metric-card ${tone ? `tone-${tone}` : ""}`}>
    <div className="metric-top"><span>{label}</span><div className="metric-icon"><Icon name={icon} size={17}/></div></div>
    <div className="metric-value">{value}</div>
    <div className={`metric-delta ${up ? "bad" : "good"}`}><Icon name={up ? "arrowUp" : "arrowDown"} size={13}/>{delta.replace("−", "")}<span>vs last 30 days</span></div>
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

function FindingsTable({ onSelect, compact = false }: { onSelect: (f: typeof findings[0]) => void; compact?: boolean }) {
  return <div className="table-scroll"><table className="data-table"><thead><tr><th>Severity</th><th>Finding</th><th>Asset</th><th>Source</th><th>CVSS</th><th>Status</th><th>SLA</th>{!compact && <th>Assignee</th>}<th>Last seen</th><th /></tr></thead>
    <tbody>{findings.map((f,index) => <tr key={f.name} onClick={() => onSelect(f)}><td><Severity level={f.severity as any}/></td><td><strong className="finding-name">{f.name}</strong><small className={`lifecycle lifecycle-${["persistent","reopened","new","persistent","resolved"][index]}`}>{["Persistent","Reopened","New","Persistent","Resolved"][index]}</small></td><td><span className="mono">{f.asset}</span></td><td><span className="source-badge">{f.source}</span></td><td><strong>{f.cvss}</strong></td><td><Status tone={f.status === "Open" ? "warning" : f.status === "In progress" ? "info" : "neutral"}>{f.status}</Status></td><td><span className={f.sla.includes("overdue") ? "overdue" : ""}>{f.sla}</span></td>{!compact && <td>{f.assignee}</td>}<td className="muted">{f.seen}</td><td><Icon name="chevron" size={14}/></td></tr>)}</tbody>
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

function Dashboard({ navigate }: { navigate: (s: string) => void }) {
  return <>
    <div className="command-hero">
      <div className="hero-motif"><span/><span/><i/></div>
      <div><div className="eyebrow">SECURITY COMMAND CENTER</div><div className="page-title">Enterprise Security Posture</div><div className="telemetry-sync"><i/>LIVE TELEMETRY <span>Last synchronized: <b>14 seconds ago</b></span></div></div>
      <div className="heading-actions"><Button icon="report">Export intelligence</Button><Button variant="primary" icon="scan" onClick={() => navigate("Scans")}>Start scan</Button></div>
    </div>
    <div className="command-grid">
      <section className="core-panel"><div className="panel-kicker">SENTINEL CORE / POSTURE ENGINE</div><SentinelCore/></section>
      <SecuritySignal onInvestigate={() => navigate("Finding Detail")}/>
      <div className="command-metrics">
        <div className="command-metric critical-metric"><span>CRITICAL FINDINGS</span><strong>18</strong><small><Icon name="clock" size={11}/> 4 OVERDUE</small><i/></div>
        <div className="command-metric exposure-metric"><span>INTERNET EXPOSURE</span><strong>86<em>/ 1,284</em></strong><small>14 UNMONITORED</small><div className="asset-dots">{Array.from({length:14}).map((_,i)=><i className={i > 9 ? "alert":""} key={i}/>)}</div></div>
        <div className="command-metric scan-metric"><span>ACTIVE SCANS</span><strong>12</strong><small><i/> 3 RUNNING</small><div className="scan-track"><i/></div></div>
        <div className="command-metric path-metric"><span>ATTACK PATHS</span><strong>7</strong><small>2 CRITICAL</small><div className="metric-path-line"><i/><i/><i/></div></div>
      </div>
      <AttackSurfaceMiniMap/>
      <ThreatDistribution/>
      <SecurityTelemetry/>
      <AttackPathPreview onOpen={() => navigate("Attack Paths")}/>
    </div>
    <SpatialSecurityDiagrams/>
    <Panel title="PRIORITY INVESTIGATIONS" className="priority-panel" action={<Button variant="ghost" onClick={() => navigate("Findings")}>OPEN FINDINGS WORKSPACE <Icon name="chevron" size={12}/></Button>}><DashboardFindingRows onSelect={() => navigate("Finding Detail")}/></Panel>
    <div className="operations-strip"><div><i className="ok"/><span>SCANNER FABRIC</span><strong>OPERATIONAL</strong></div><div><i className="ok"/><span>MONITORING</span><strong>1,270 / 1,284</strong></div><div><i className="warn"/><span>SLA COMPLIANCE</span><strong>91.2%</strong></div><div><i className="ok"/><span>LAST BASELINE</span><strong>06:00 UTC</strong></div><div><i className="ok"/><span>THREAT FEEDS</span><strong>12 CONNECTED</strong></div></div>
  </>;
}

function Toolbar({ placeholder = "Search findings, CVEs, assets...", filters = ["Severity","Status","Source"] }: { placeholder?: string; filters?: string[] }) {
  return <div className="toolbar"><div className="search-field"><Icon name="search" size={16}/><input placeholder={placeholder}/></div><div className="filter-options">{filters.map(filter=><Button key={filter} icon="filter">{filter}</Button>)}</div></div>;
}

function FindingsPage({ navigate }: { navigate: (page: string) => void }) {
  const [selectedFinding, setSelectedFinding] = useState<typeof findings[0] | null>(null);
  return <><div className="page-heading"><div><div className="eyebrow">Vulnerability management</div><div className="page-title">Findings</div><div className="page-subtitle">Prioritize and remediate verified security weaknesses across every source.</div></div><div className="heading-actions"><Button icon="report">Export</Button><Button variant="primary" icon="plus">Create case</Button></div></div>
    <div className="findings-summary">{[["Critical","18","4 overdue"],["High","74","9 overdue"],["Medium","126","68 within SLA"],["Low","84","78 within SLA"]].map(([s,n,d]) => <div className="findings-stat" key={s}><Severity level={s as any}/><strong>{n}</strong><span>{d}</span></div>)}<div className="findings-stat total"><span>Open findings</span><strong>302</strong><small>Across 168 assets</small></div></div>
    <Toolbar filters={["Severity","Status","Source","SLA","Assignee","Asset","Lifecycle"]}/><Panel title="302 open findings" action={<div className="table-actions"><span>Updated 1 min ago</span><Button variant="icon" icon="settings"/></div>}><FindingsTable onSelect={setSelectedFinding}/>{selectedFinding && <div className="row-action-state"><div><span>SELECTED FINDING</span><strong>{selectedFinding.name}</strong><small className="mono">{selectedFinding.asset} · CVSS {selectedFinding.cvss}</small></div><Button onClick={()=>navigate("Finding Detail")}>Open Finding Detail <Icon name="chevron" size={13}/></Button></div>}<div className="pagination"><span>Showing 1–5 of 302</span><div><Button variant="icon">‹</Button><Button variant="icon">1</Button><Button variant="icon">2</Button><Button variant="icon">3</Button><Button variant="icon">›</Button></div></div></Panel>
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

function ScansPage({ navigate }: { navigate: (page: string) => void }) {
  const [selectedScan, setSelectedScan] = useState<string | null>(null);
  const scans = [["SCN-84291","web-prod-01","Full assessment","Active Testing","72%","12m"],["SCN-84290","api-prod-01","API authenticated","Processing","86%","24m"],["SCN-84289","staging-api","Quick scan","Completed","100%","1h"],["SCN-84288","internal-git","SCA","Completed","100%","2h"],["SCN-84287","database-prod","Discovery","Failed","34%","3h"]];
  return <><div className="page-heading"><div><div className="eyebrow">Assessment orchestration</div><div className="page-title">Scans</div><div className="page-subtitle">Configure, monitor, and validate security assessments across all sources.</div></div><Button variant="primary" icon="scan" onClick={()=>navigate("New Scan")}>New scan</Button></div>
    <div className="metrics-grid four"><MetricCard label="Active scans" value="12" delta="2.4%" icon="activity"/><MetricCard label="Queued" value="6" delta="1.2%" icon="clock"/><MetricCard label="Completed today" value="48" delta="15.6%" icon="check"/><MetricCard label="Failed" value="2" delta="−33.3%" icon="exception" tone="critical"/></div>
    <Toolbar placeholder="Search scan ID, asset, or profile..." filters={["Severity","Status","Profile","Source"]}/><Panel title="Recent scans"><div className="table-scroll"><table className="data-table"><thead><tr><th>Scan ID</th><th>Asset</th><th>Profile</th><th>Status</th><th>Progress</th><th>Started</th><th>Findings</th><th>Duration</th><th/></tr></thead><tbody>{scans.map((s,i) => <tr className={selectedScan === s[0] ? "selected-row" : ""} key={s[0]} onClick={() => setSelectedScan(s[0])}><td className="mono accent">{s[0]}</td><td><strong>{s[1]}</strong></td><td>{s[2]}</td><td><Status tone={s[3] === "Completed" ? "success" : s[3] === "Failed" ? "warning" : "info"}>{s[3]}</Status></td><td><div className="progress"><i style={{width:s[4]}}/></div><small>{s[4]}</small></td><td className="muted">{s[5]} ago</td><td><strong>{[8,12,3,6,0][i]}</strong></td><td>{["18m 42s","26m 08s","6m 14s","4m 31s","2m 10s"][i]}</td><td><Icon name="chevron" size={14}/></td></tr>)}</tbody></table></div>{selectedScan && <div className="row-action-state"><div><span>SELECTED SCAN</span><strong className="mono">{selectedScan}</strong><small>Scan record selected</small></div><Button onClick={()=>navigate("Scan Detail")}>Open Scan Detail <Icon name="chevron" size={13}/></Button></div>}</Panel>
  </>;
}

function isValidIPv4(value: string) {
  const parts = value.split(".");
  return parts.length === 4 && parts.every(part => /^\d{1,3}$/.test(part) && Number(part) >= 0 && Number(part) <= 255);
}

function normalizeScanTarget(value: string, type: "url" | "ip") {
  const trimmed = value.trim();
  if (type === "ip") return trimmed;
  return /^https?:\/\//i.test(trimmed) ? trimmed : `https://${trimmed}`;
}

function isValidScanTarget(value: string, type: "url" | "ip") {
  const normalized = normalizeScanTarget(value, type);
  if (type === "ip") return isValidIPv4(normalized) || (/^[0-9a-f:]+$/i.test(normalized) && normalized.includes(":"));
  try {
    const url = new URL(normalized);
    return ["http:","https:"].includes(url.protocol) && (url.hostname.includes(".") || url.hostname === "localhost" || isValidIPv4(url.hostname));
  } catch {
    return false;
  }
}

function ScanOrbitalPreview({ target, modules }: { target: string; modules: string[] }) {
  return <div className="scan-orbital-preview">
    <div className="scan-orbital-head"><div><span>3D TARGET MAPPING</span><strong>Pre-scan topology preview</strong></div><div className="live-label"><i/>READY</div></div>
    <div className="scan-orbital-scene">
      <div className="scan-plane plane-one"/>
      <div className="scan-plane plane-two"/>
      <div className="scan-orbit orbit-alpha"><i/><i/><i/></div>
      <div className="scan-orbit orbit-beta"><i/><i/></div>
      <div className="scan-target-core"><Icon name="shield" size={26}/><span>{target || "TARGET"}</span></div>
      <div className="scan-beam"/>
      <div className="scan-axis axis-x">EXPOSURE</div>
      <div className="scan-axis axis-y">SERVICES</div>
      <div className="scan-axis axis-z">APPLICATION</div>
    </div>
    <div className="scan-orbital-legend">{[["Surface","3D Surface Mapping"],["Services","Port & Service Discovery"],["Application","Web Application Analysis"],["Evidence","Evidence Collection"]].map(([label,module],index)=><div key={label}><i className={`layer-${index+1}`}/><span>{label}</span><strong>{modules.includes(module)?"ENABLED":"OFF"}</strong></div>)}</div>
  </div>;
}

function NewScanPage({ navigate }: { navigate: (page: string) => void }) {
  const [targetType,setTargetType] = useState<"url"|"ip">("url");
  const [target,setTarget] = useState("");
  const [profile,setProfile] = useState("Standard");
  const [reviewing,setReviewing] = useState(false);
  const [submitAttempted,setSubmitAttempted] = useState(false);
  const [authorized,setAuthorized] = useState(false);
  const [startUnavailable,setStartUnavailable] = useState(false);
  const [modules,setModules] = useState(["3D Surface Mapping","Port & Service Discovery","Web Application Analysis","Evidence Collection"]);
  const valid = isValidScanTarget(target,targetType);
  const normalized = valid ? normalizeScanTarget(target,targetType) : "";
  const moduleOptions: [string,IconName,string][] = [
    ["3D Surface Mapping","radar","Map reachable layers and relationships"],
    ["Port & Service Discovery","server","Enumerate exposed network services"],
    ["Web Application Analysis","globe","Inspect routes, TLS and web behavior"],
    ["Nuclei Template Scan","radar","Run selected Nuclei template categories"],
    ["Evidence Collection","shield","Preserve traceable scanner observations"],
  ];
  const toggleModule = (name: string) => setModules(current=>current.includes(name)?current.filter(item=>item!==name):[...current,name]);
  const continueToReview = () => {
    setSubmitAttempted(true);
    if (valid) setReviewing(true);
  };
  return <><div className="page-heading"><div><div className="eyebrow">ASSESSMENT ORCHESTRATION</div><div className="page-title">New Scan</div><div className="page-subtitle">Scan a public website URL or IP address without creating an asset first.</div></div><Button onClick={()=>navigate("Scans")}>Cancel</Button></div>
    <div className="normal-scan-layout"><div className="normal-scan-steps">{["Target","Configuration","Review"].map((step,index)=><div className={reviewing ? index<3?"complete":"" : index===0?"active":""} key={step}><i>{reviewing||index===0?"✓":index+1}</i><span>0{index+1}</span><strong>{step}</strong></div>)}</div>
    <DetailSection title={reviewing?"REVIEW SCAN":"SCAN TARGET"} className="normal-scan-panel">
      {!reviewing?<><div className="target-type-selector"><button className={targetType==="url"?"active":""} onClick={()=>{setTargetType("url");setTarget("");setSubmitAttempted(false)}}><Icon name="globe" size={21}/><div><strong>Website URL</strong><span>Scan an HTTP or HTTPS website</span></div></button><button className={targetType==="ip"?"active":""} onClick={()=>{setTargetType("ip");setTarget("");setSubmitAttempted(false)}}><Icon name="server" size={21}/><div><strong>IP Address</strong><span>Scan an IPv4 or IPv6 host</span></div></button></div>
        <div className="normal-target-field"><label>{targetType==="url"?"Website URL":"IP Address"}</label><div className={submitAttempted&&!valid?"invalid":""}><Icon name={targetType==="url"?"globe":"server"} size={18}/><input value={target} onChange={event=>{setTarget(event.target.value);setSubmitAttempted(false)}} placeholder={targetType==="url"?"https://website.com or website.com":"192.0.2.10"} autoFocus/></div>{submitAttempted&&!valid&&<small>Enter a valid {targetType==="url"?"website URL or domain":"IPv4 or IPv6 address"}.</small>}</div>
        <div className="scan-configuration-grid"><ScanOrbitalPreview target={valid?(targetType==="url"?new URL(normalized).hostname:normalized):""} modules={modules}/>
        <div className="normal-scan-config"><div><span>SCAN PROFILE</span><div className="profile-options">{["Quick","Standard","Deep"].map(option=><button className={profile===option?"active":""} onClick={()=>setProfile(option)} key={option}><strong>{option}</strong><small>{option==="Quick"?"Fast surface checks":option==="Standard"?"Balanced discovery and testing":"Expanded security assessment"}</small></button>)}</div></div>
          <div className="scan-capability-list"><span>SCANNING CAPABILITIES</span>{moduleOptions.map(([name,icon,copy])=><button className={modules.includes(name)?"active":""} onClick={()=>toggleModule(name)} key={name}><Icon name={icon} size={17}/><div><strong>{name}</strong><small>{copy}</small></div><i>{modules.includes(name)?"ON":"OFF"}</i></button>)}</div>
          <div className="scan-safety-note"><Icon name="shield" size={17}/><div><strong>Authorized scanning only</strong><span>Only scan systems you own or have explicit permission to assess.</span></div></div></div></div>
        <div className="normal-scan-actions"><Button onClick={()=>navigate("Scans")}>Back</Button><Button variant="primary" icon="chevron" onClick={continueToReview}>Review Scan</Button></div></>:
      <><div className="scan-review-target"><div className="review-target-icon"><Icon name={targetType==="url"?"globe":"server"} size={25}/></div><div><span>{targetType==="url"?"WEBSITE TARGET":"NETWORK TARGET"}</span><strong className="mono">{normalized}</strong><small>{profile} security scan</small></div><Status tone="info">Ready</Status></div>
        <div className="scan-review-grid">{[["Target type",targetType==="url"?"Website URL":"IP address"],["Scan profile",profile],["Target",normalized],["Capabilities",`${modules.length} enabled`],["Authorization","Confirmation required"],["Status","Ready to submit"]].map(([label,value])=><div key={label}><span>{label}</span><strong className={label==="Target"?"mono":""}>{value}</strong></div>)}</div>
        <div className="scan-review-modules">{moduleOptions.map(([name,icon])=><div className={modules.includes(name)?"enabled":""} key={name}><Icon name={icon} size={16}/><span>{name}</span><strong>{modules.includes(name)?"Enabled":"Disabled"}</strong></div>)}</div>
        <div className="scan-authorization"><input type="checkbox" id="scan-authorization" checked={authorized} onChange={event=>setAuthorized(event.target.checked)}/><label htmlFor="scan-authorization"><strong>I confirm that I am authorized to scan this target.</strong><span>Unauthorized security testing may be illegal and disruptive.</span></label></div>
        <div className="scan-submit-note"><Icon name="activity" size={17}/><span>The scan request will use the configured SecProbe A scan service. No target is saved as an asset.</span></div>
        {startUnavailable&&<div className="scan-start-unavailable"><Icon name="exception" size={16}/><div><strong>Scan service is not connected</strong><span>The target was not submitted. Connect the existing scan API before enabling execution.</span></div></div>}
        <div className="normal-scan-actions"><Button onClick={()=>{setReviewing(false);setStartUnavailable(false)}}>Edit Target</Button><Button variant="primary" icon="scan" disabled={!authorized} onClick={()=>setStartUnavailable(true)}>Start Scan</Button></div></>}
    </DetailSection></div>
  </>;
}

function NucleiMark({ size = 34 }: { size?: number }) {
  return <svg className="nuclei-mark" width={size} height={size} viewBox="0 0 48 48" fill="none" aria-hidden="true"><circle cx="24" cy="24" r="4" fill="currentColor"/><ellipse cx="24" cy="24" rx="20" ry="8" stroke="currentColor" strokeWidth="1.7"/><ellipse cx="24" cy="24" rx="20" ry="8" stroke="currentColor" strokeWidth="1.7" transform="rotate(60 24 24)"/><ellipse cx="24" cy="24" rx="20" ry="8" stroke="currentColor" strokeWidth="1.7" transform="rotate(120 24 24)"/><circle cx="43" cy="24" r="2.5" fill="currentColor"/><circle cx="14" cy="7" r="2.5" fill="currentColor"/><circle cx="14" cy="41" r="2.5" fill="currentColor"/></svg>;
}

function NucleiScannerPage() {
  const [target,setTarget] = useState("");
  const [categories,setCategories] = useState(["CVEs","Exposures","Misconfigurations"]);
  const [severities,setSeverities] = useState(["Critical","High","Medium"]);
  const [runAttempted,setRunAttempted] = useState(false);
  const validTarget = isValidScanTarget(target,"url") || isValidScanTarget(target,"ip");
  const templateCategories: [string,string,IconName][] = [
    ["CVEs","Known vulnerability templates","bug"],
    ["Exposures","Exposed panels, files and services","globe"],
    ["Misconfigurations","Security configuration checks","settings"],
    ["Technologies","Technology detection templates","code"],
    ["Default Logins","Authorized default credential checks","shield"],
    ["DNS","DNS configuration and takeover checks","radar"],
  ];
  const toggle = (value:string,list:string[],setList:(next:string[])=>void)=>setList(list.includes(value)?list.filter(item=>item!==value):[...list,value]);
  return <><div className="page-heading nuclei-page-heading"><div><div className="eyebrow">TEMPLATE-BASED VULNERABILITY SCANNING</div><div className="page-title">Nuclei Scanner</div><div className="page-subtitle">Configure targeted Nuclei template execution inside the SecProbe A assessment workflow.</div></div><div className="heading-actions"><Button icon="settings">Template Sources</Button><Button variant="primary" icon="scan" disabled={!validTarget} onClick={()=>setRunAttempted(true)}>Run Nuclei Scan</Button></div></div>
    <div className="nuclei-hero"><div className="nuclei-identity"><div><NucleiMark size={48}/></div><div><span>SECPROBE A / NUCLEI ENGINE</span><strong>High-speed template intelligence</strong><p>Templates are selected explicitly and findings remain traceable to their template, matcher, target and scan evidence.</p></div></div><div className="nuclei-engine-status"><span>ENGINE STATUS</span><Status tone="warning">Runner not connected</Status><small>Backend execution adapter required</small></div></div>
    <div className="nuclei-metrics">{["Templates Available","Templates Selected","Targets","Findings","Evidence","Execution Errors"].map((label,index)=><div key={label}><span>{label}</span><strong>{index===1?String(categories.length):"N/A"}</strong><small>{index===1?"Current configuration":"Runner data unavailable"}</small></div>)}</div>
    <div className="nuclei-layout"><div><DetailSection title="SCAN CONFIGURATION" className="nuclei-config"><div className="nuclei-target"><label>Target URL or IP address</label><div className={target&&!validTarget?"invalid":""}><Icon name="radar" size={18}/><input value={target} onChange={event=>{setTarget(event.target.value);setRunAttempted(false)}} placeholder="https://example.com or 192.0.2.10"/></div>{target&&!validTarget&&<small>Enter a valid website URL, hostname, IPv4 or IPv6 address.</small>}</div>
      <div className="nuclei-config-section"><span>TEMPLATE CATEGORIES</span><div className="nuclei-category-grid">{templateCategories.map(([name,copy,icon])=><button className={categories.includes(name)?"active":""} onClick={()=>toggle(name,categories,setCategories)} key={name}><Icon name={icon} size={17}/><div><strong>{name}</strong><small>{copy}</small></div><i>{categories.includes(name)?"ON":"OFF"}</i></button>)}</div></div>
      <div className="nuclei-config-section"><span>SEVERITY SCOPE</span><div className="nuclei-severity-row">{["Critical","High","Medium","Low","Info"].map(level=><button className={severities.includes(level)?"active":""} onClick={()=>toggle(level,severities,setSeverities)} key={level}>{level}</button>)}</div></div>
      <div className="nuclei-execution-grid"><div><span>Rate limit</span><strong>Backend default</strong></div><div><span>Concurrency</span><strong>Backend default</strong></div><div><span>Timeout</span><strong>Backend default</strong></div><div><span>Template updates</span><strong>Managed</strong></div></div>
      {runAttempted&&<div className="nuclei-unavailable"><Icon name="exception" size={17}/><div><strong>Nuclei runner is not connected</strong><span>No request was submitted. Connect the existing backend execution adapter before enabling scans.</span></div></div>}</DetailSection>
    <DetailSection title="NUCLEI EXECUTION PIPELINE"><div className="nuclei-pipeline">{["Validate Target","Resolve Templates","Execute Matchers","Collect Evidence","Normalize Findings","Correlate Risk"].map((stage,index)=><div key={stage}><i>{String(index+1).padStart(2,"0")}</i><strong>{stage}</strong>{index<5&&<b>→</b>}</div>)}</div></DetailSection></div>
    <div><DetailSection title="SELECTED TEMPLATE SCOPE"><div className="nuclei-scope-visual"><div className="nuclei-scope-core"><NucleiMark size={45}/><strong>{categories.length}</strong><span>Categories</span></div>{templateCategories.map(([name],index)=><div className={`nuclei-scope-node node-${index+1} ${categories.includes(name)?"enabled":""}`} key={name}><i/><span>{name}</span></div>)}</div><div className="nuclei-scope-list">{categories.length?categories.map(name=><div key={name}><Icon name="check" size={14}/><span>{name}</span><Status tone="info">Included</Status></div>):<div><Icon name="exception" size={14}/><span>No template categories selected</span></div>}</div></DetailSection>
    <DetailSection title="FINDING TRACEABILITY"><div className="nuclei-trace">{["Template ID","Template Version","Matcher","Target","Evidence ID","Scan ID"].map(label=><div key={label}><span>{label}</span><strong>Available after execution</strong></div>)}</div></DetailSection></div></div>
    <DetailSection title="NUCLEI FINDINGS"><div className="cve-empty"><NucleiMark size={30}/><strong>No Nuclei findings available</strong><span>Results will appear only after an authorized backend scan completes.</span></div></DetailSection>
  </>;
}

type SurfaceNodeData = {
  id: string;
  category: string;
  name: string;
  technical: string;
  icon: IconName;
  state: "observed" | "monitored" | "vulnerable" | "critical";
  ip: string;
  services: string;
  endpoints: string;
  findings: string;
  risk: string;
};

const surfaceNodes: SurfaceNodeData[] = [
  { id:"internet",category:"Internet",name:"Public Internet",technical:"external",icon:"globe",state:"observed",ip:"External",services:"Observed traffic",endpoints:"Not applicable",findings:"Not applicable",risk:"Informational" },
  { id:"api",category:"Public Assets",name:"api-prod-01",technical:"api.arcfield.io",icon:"command",state:"critical",ip:"10.20.4.18",services:"443 HTTPS",endpoints:"42",findings:"37",risk:"97" },
  { id:"web",category:"Public Assets",name:"web-prod-01",technical:"app.arcfield.io",icon:"globe",state:"monitored",ip:"10.20.4.22",services:"80, 443 HTTP/S",endpoints:"128",findings:"24",risk:"82" },
  { id:"https",category:"Services",name:"HTTPS",technical:":443 · TLS 1.3",icon:"radar",state:"monitored",ip:"10.20.4.18",services:"HTTPS",endpoints:"42",findings:"3",risk:"71" },
  { id:"admin",category:"Services",name:"Admin Service",technical:":8443 · HTTPS",icon:"monitor",state:"vulnerable",ip:"10.20.4.22",services:"8443 HTTPS",endpoints:"8",findings:"6",risk:"88" },
  { id:"users",category:"Applications",name:"Users API",technical:"users-service",icon:"server",state:"critical",ip:"10.24.22.16",services:"443, 8443 HTTPS",endpoints:"42",findings:"12",risk:"94" },
  { id:"portal",category:"Applications",name:"Admin Portal",technical:"admin-web",icon:"command",state:"vulnerable",ip:"10.24.18.31",services:"443 HTTPS",endpoints:"18",findings:"7",risk:"79" },
  { id:"endpoint",category:"Endpoints",name:"User Search",technical:"POST /api/v1/users",icon:"route",state:"critical",ip:"api.arcfield.io",services:"users-api :443",endpoints:"1",findings:"1 critical",risk:"97" },
];

function SurfaceNode({ node, selected, onClick }: { node: SurfaceNodeData; selected: boolean; onClick: () => void }) {
  return <button className={`surface-analysis-node surface-${node.state} ${selected ? "selected" : ""}`} onClick={onClick}><span><Icon name={node.icon} size={17}/></span><div><strong>{node.name}</strong><code>{node.technical}</code></div></button>;
}

function AttackSurfacePage({ navigate }: { navigate: (page: string) => void }) {
  const [selectedId, setSelectedId] = useState("api");
  const selected = surfaceNodes.find(node => node.id === selectedId) || surfaceNodes[1];
  const columns = ["Internet","Public Assets","Services","Applications","Endpoints"];
  return <><div className="page-heading"><div><div className="eyebrow">ATTACK SURFACE ANALYSIS</div><div className="page-title">External Exposure</div><div className="page-subtitle">Map and analyze externally reachable assets, services and endpoints.</div></div><div className="heading-actions"><Button icon="filter">Critical exposure</Button><Button variant="primary" icon="radar">Refresh surface</Button></div></div>
    <div className="surface-metrics">{[["Internet exposed","86","globe"],["Public services","142","radar"],["Exposed endpoints","312","route"],["New exposures","8","exception"]].map(([label,value,icon],index)=><div key={label}><span><Icon name={icon as IconName} size={16}/>{label}</span><strong className={index===3?"critical-text":""}>{value}</strong><small>{index===3?"SINCE LAST ASSESSMENT":"OBSERVED"}</small></div>)}</div>
    <div className="surface-filter-bar">{["Internet exposed","Production","New","Changed","Unmonitored","Critical"].map((filter,index)=><button className={index===0?"active":""} key={filter}>{filter}</button>)}</div>
    <div className="surface-analysis-layout"><Panel title="ATTACK SURFACE MAP" className="surface-map-panel" action={<div className="surface-map-legend"><span><i/>Observed</span><span><i className="monitored"/>Monitored</span><span><i className="vulnerable"/>Vulnerable</span><span><i className="critical"/>Critical</span></div>}>
      <div className="surface-analysis-scroll"><div className="surface-columns">{columns.map((column,columnIndex)=><div className="surface-column" key={column}><div className="surface-column-title"><span>0{columnIndex+1}</span>{column}{columnIndex<columns.length-1&&<b>→</b>}</div><div className="surface-column-nodes">{surfaceNodes.filter(node=>node.category===column).map(node=><SurfaceNode key={node.id} node={node} selected={selectedId===node.id} onClick={()=>setSelectedId(node.id)}/>)}</div></div>)}</div></div>
      <div className="surface-map-footer"><span>EXPOSURE CHAIN</span><strong>Internet → Public Asset → Service → Application → Endpoint</strong><small>Showing production internet exposure</small></div>
    </Panel>
    <Panel title="EXPOSURE DETAILS" className="exposure-detail"><div className="exposure-detail-head"><span>SELECTED {selected.category.toUpperCase()}</span><strong className="mono">{selected.name}</strong><Status tone={selected.state==="critical"?"warning":selected.state==="monitored"?"success":"info"}>{selected.state}</Status></div>
      {[["IP",selected.ip],["Services",selected.services],["Endpoints",selected.endpoints],["Findings",selected.findings],["Risk",selected.risk]].map(([label,value])=><div className="exposure-detail-row" key={label}><span>{label}</span><strong className={label==="IP"||label==="Services"?"mono":label==="Risk"&&Number(value)>90?"critical-text":""}>{value}</strong></div>)}<Button variant="primary" onClick={()=>navigate("Exposure Detail")}>View Asset <Icon name="chevron" size={13}/></Button></Panel></div>
  </>;
}

type AttackNodeData = {
  id: string;
  type: string;
  name: string;
  identifier: string;
  icon: IconName;
  state: "entry" | "asset" | "vulnerable" | "critical";
  ip: string;
  services: string;
  findings: string;
  risk: string;
};

const primaryAttackPath: AttackNodeData[] = [
  { id:"actor", type:"Attacker", name:"External Actor", identifier:"public internet", icon:"globe", state:"entry", ip:"External source", services:"Internet", findings:"0", risk:"Informational" },
  { id:"gateway", type:"Entry Point", name:"Public Gateway", identifier:"internet.example.com", icon:"radar", state:"entry", ip:"185.42.18.73", services:":443 HTTPS", findings:"1", risk:"High" },
  { id:"api", type:"Web Server", name:"api-prod-01", identifier:"10.24.18.41", icon:"server", state:"asset", ip:"10.24.18.41", services:":443 HTTPS", findings:"3", risk:"High" },
  { id:"sqli", type:"Vulnerability", name:"SQL Injection", identifier:"CWE-89 · CVSS 9.8", icon:"exception", state:"vulnerable", ip:"POST /api/v1/users", services:"users-api :443", findings:"1 critical", risk:"Critical" },
  { id:"app", type:"Application", name:"users-service", identifier:"app-prod-02", icon:"command", state:"asset", ip:"10.24.22.16", services:":8443 HTTPS", findings:"2", risk:"High" },
  { id:"database", type:"Target", name:"Production Database", identifier:"db-prod-01", icon:"baseline", state:"critical", ip:"10.24.30.12", services:":5432 PostgreSQL", findings:"3", risk:"Critical" },
];

function AttackPathNode({ node, selected, onSelect }: { node: AttackNodeData; selected: boolean; onSelect: () => void }) {
  return <button className={`attack-path-node node-${node.state} ${selected ? "selected" : ""}`} onClick={onSelect} title={`${node.name}: ${node.identifier}`}>
    <span className="attack-node-icon"><Icon name={node.icon} size={22}/></span>
    <span className="attack-node-content"><small>{node.type}</small><strong>{node.name}</strong><code>{node.identifier}</code></span>
  </button>;
}

function AttackPathState({ state }: { state: "empty" | "loading" | "error" }) {
  if (state === "loading") return <div className="path-state loading"><div className="skeleton-path"><i/><span/><i/><span/><i/></div><strong>Analyzing attack surface...</strong><p>Scanning observed relationships<br/>Building attack graph<br/>Calculating path risk</p></div>;
  if (state === "error") return <div className="path-state error"><Icon name="exception" size={24}/><strong>Attack path analysis failed</strong><p>Unable to calculate attack paths.</p><Button icon="scan">Retry analysis</Button></div>;
  return <div className="path-state empty"><Icon name="route" size={24}/><strong>No attack paths detected</strong><p>No exploitable relationship has been identified from the currently observed attack surface.</p><Button variant="primary" icon="scan">Run analysis</Button></div>;
}

function AttackPathsPage({ navigate }: { navigate: (page: string) => void }) {
  const [selectedNodeId, setSelectedNodeId] = useState("api");
  const [zoom, setZoom] = useState(1);
  const [showAlternatives, setShowAlternatives] = useState(false);
  const selectedNode = primaryAttackPath.find(node => node.id === selectedNodeId) || primaryAttackPath[2];
  return <><div className="page-heading attack-page-heading"><div><div className="eyebrow">ATTACK PATH ANALYSIS</div><div className="page-title">External Entry <span>→</span> Production Data</div><div className="page-subtitle">Modelled exploitable relationships from exposed entry points to critical assets.</div></div><div className="heading-actions"><Button icon="filter">Critical paths</Button><Button icon="scan">Recalculate</Button></div></div>
    <div className="path-summary">
      {[["PATH RISK","96"],["ASSETS","5"],["FINDINGS","3"],["ENTRY POINT","1"],["IMPACT","Critical"]].map(([label,value])=><div key={label}><span>{label}</span><strong className={label === "PATH RISK" || label === "IMPACT" ? "critical-text" : ""}>{value}</strong></div>)}
    </div>
    <div className="path-layout">
      <Panel title="PRIMARY PATH" className="path-graph-panel" action={<div className="path-controls"><button onClick={() => setZoom(Math.min(1.15, zoom + .05))} aria-label="Zoom in">+</button><button onClick={() => setZoom(Math.max(.9, zoom - .05))} aria-label="Zoom out">−</button><button onClick={() => setZoom(.9)}>Fit view</button><button onClick={() => setZoom(1)}>Reset</button></div>}>
        <div className="path-legend"><span><i className="entry"/>Entry point</span><span><i className="asset"/>Asset</span><span><i className="vulnerable"/>Vulnerability</span><span><i className="target"/>Target</span><span><b>→</b>Attack direction</span></div>
        <div className="path-overview" aria-label="Attack path overview">{primaryAttackPath.map((node,index)=><div key={node.id}><span>{node.type}</span><strong>{node.name}</strong>{index < primaryAttackPath.length - 1 && <b>→</b>}</div>)}</div>
        <div className="attack-flow-viewport">
          <div className="attack-flow" style={{transform:`scale(${zoom})`}}>
            {primaryAttackPath.map((node,index)=><div className="attack-flow-step" key={node.id}><AttackPathNode node={node} selected={selectedNodeId === node.id} onSelect={() => setSelectedNodeId(node.id)}/>{index < primaryAttackPath.length - 1 && <div className="attack-connector"><i/><span>→</span></div>}</div>)}
          </div>
        </div>
        <div className="node-inspector"><div><span>SELECTED NODE</span><strong>{selectedNode.name}</strong></div><div><span>IP / RESOURCE</span><strong className="mono">{selectedNode.ip}</strong></div><div><span>SERVICES</span><strong className="mono">{selectedNode.services}</strong></div><div><span>FINDINGS</span><strong>{selectedNode.findings}</strong></div><div><span>RISK</span><strong className={selectedNode.risk === "Critical" ? "critical-text" : ""}>{selectedNode.risk}</strong></div></div>
        <div className="alternative-paths"><div><span>ALTERNATIVE PATHS</span><small>2 additional routes share the public gateway</small></div><Button variant="ghost" onClick={() => setShowAlternatives(!showAlternatives)}>{showAlternatives ? "Hide alternative paths" : "Show alternative paths"}</Button></div>
        {showAlternatives && <div className="alternative-path-list"><div><span>01</span><strong>Public Gateway → Admin Portal → Identity Service</strong><RiskBadge score={82}/></div><div><span>02</span><strong>Public Gateway → Web Server → Object Storage</strong><RiskBadge score={76}/></div></div>}
      </Panel>
      <Panel title="SELECTED ATTACK PATH" className="path-detail">
        <div className="path-risk-explained"><div><span>PATH RISK</span><strong>96<small>/ 100</small></strong><Severity level="Critical"/></div><p><span>Internet exposed</span><b>+</b><span>Critical vulnerability</span><b>+</b><span>Production database target</span></p></div>
        <div className="selected-path-section"><span>ENTRY POINT</span><strong>Public Internet</strong><code>internet.example.com</code></div>
        <div className="selected-path-section"><span>TARGET</span><strong>Production Database</strong><code>db-prod-01 · 10.24.30.12</code></div>
        <div className="selected-path-section path-chain-stats"><span>ATTACK CHAIN</span><div><b>5</b><small>Assets</small></div><div><b>3</b><small>Findings</small></div><div><b>1</b><small>Critical vulnerability</small></div></div>
        <div className="selected-path-section"><span>FINDINGS INVOLVED</span><div className="path-finding"><Severity level="Critical"/><div><strong>SQL Injection</strong><code>CVSS 9.8 · CWE-89</code></div></div><div className="path-finding"><Severity level="High"/><div><strong>Excessive IAM Permissions</strong><code>CWE-250</code></div></div></div>
        <div className="selected-path-section"><span>POTENTIAL IMPACT</span><strong>Customer data exposure</strong><small>Unauthorized access to production customer records</small></div>
        <div className="selected-path-section path-status"><span>PATH STATUS</span><Status tone="warning">Active</Status></div>
        <Button variant="primary" onClick={()=>navigate("Attack Path Detail")}>Open path analysis</Button>
      </Panel>
    </div>
  </>;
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

function FindingDetailPage({ navigate }: { navigate: (page: string) => void }) {
  return <><DetailHeader parent="Findings" eyebrow="FINDING DETAIL" title="SQL Injection in authentication endpoint" identifier="FND-2024-01842 · DAST" badges={<><Severity level="Critical"/><Status tone="warning">Open</Status></>} actions={<><Button variant="primary" icon="wrench">Start Remediation</Button><Button icon="case">Create Case</Button><Button>Change Status</Button><Button variant="icon" icon="more"/></>} onBack={()=>navigate("Findings")}/>
    <MetricStrip items={[{label:"CVSS",value:"9.8",tone:"critical"},{label:"EPSS",value:"94%"},{label:"KEV",value:"Yes",note:"Confirmed"},{label:"ATTACK PATH",value:"Active"},{label:"INTERNET EXPOSED",value:"Yes"},{label:"SLA",value:"4h",note:"overdue",tone:"critical"}]}/>
    <div className="finding-detail-layout"><div><DetailSection title="DESCRIPTION"><p className="detail-copy">The authentication endpoint builds a database query using untrusted request data. The scanner reproduced database error behavior with a sanitized input, confirming that query structure can be influenced by an unauthenticated request.</p><div className="impact-note"><strong>Potential impact</strong><span>Unauthorized access to application data and authentication records.</span></div></DetailSection>
    <DetailSection title="EVIDENCE"><EvidenceViewer/></DetailSection>
    <DetailSection title="LIFECYCLE"><div className="lifecycle-timeline">{[["New","14:32 UTC"],["Persistent","14:38 UTC"],["Reopened","Today 09:12"]].map(([a,b],i)=><div className={i===2?"current":""} key={a}><i>{i<2?"✓":"●"}</i><strong>{a}</strong><time>{b}</time></div>)}</div><div className="current-state"><span>CURRENT STATUS</span><Status tone="warning">Open</Status></div></DetailSection></div>
    <div><DetailSection title="AFFECTED ASSET"><div className="related-object-card"><Icon name="command"/><div><strong className="mono">api-prod-01</strong><code>10.20.4.18</code><code>POST /api/v1/users</code><span>Production</span></div><Button onClick={()=>navigate("Asset Detail")}>View Asset</Button></div></DetailSection>
    <DetailSection title="VALIDATION"><div className="fact-list">{[["Status","Confirmed"],["First detected","14:32 UTC"],["Last observed","14:32 UTC"],["Validation source","DAST"]].map(([a,b])=><div key={a}><span>{a}</span><strong className={a.includes("detected")||a.includes("observed")?"mono":""}>{b}</strong></div>)}</div></DetailSection>
    <DetailSection title="REMEDIATION" action={<Button>Open Remediation</Button>}><div className="fact-list">{[["Status","In progress"],["Assignee","Maya Chen"],["Priority","Critical"],["Due","Today 18:00"],["SLA","4h overdue"]].map(([a,b])=><div key={a}><span>{a}</span><strong className={a==="SLA"?"critical-text":""}>{b}</strong></div>)}</div></DetailSection>
    <DetailSection title="RELATED"><div className="related-links">{["Attack Paths","Cases","Threat Intelligence","Similar Findings"].map((x,i)=><button onClick={()=>i===0&&navigate("Attack Path Detail")} key={x}>{x}<Icon name="chevron" size={13}/></button>)}</div></DetailSection></div></div>
  </>;
}

function ScanDetailPage({ navigate }: { navigate: (page: string) => void }) {
  const stages = [["Queued","complete"],["Discovering","complete"],["Active Testing","active"],["Finding Processing","pending"],["Verifying","pending"],["Completed","pending"]];
  return <><DetailHeader parent="Scans" eyebrow="SCAN DETAIL" title="SCN-84291" identifier="api-prod-01 · Full Assessment" badges={<Status tone="info">Active Testing</Status>} actions={<><Button onClick={()=>navigate("Findings")}>View Full Results</Button><Button>Cancel Scan</Button></>} onBack={()=>navigate("Scans")}/>
    <div className="scan-progress-panel"><div className="scan-progress-value"><span>SCAN PROGRESS</span><strong>72%</strong><Status tone="info">Active Testing</Status></div><div className="scan-progress-track"><i style={{width:"72%"}}/></div><MetricStrip items={[{label:"CURRENT STAGE",value:"Active Testing"},{label:"REQUESTS",value:"1,842"},{label:"ENDPOINTS",value:"312"},{label:"FINDINGS",value:"8"},{label:"ERRORS",value:"2"},{label:"ELAPSED",value:"18m 42s"}]}/></div>
    <DetailSection title="SCAN PIPELINE"><div className="scan-pipeline">{stages.map(([name,state])=><div className={state} key={name}><i>{state==="complete"?"✓":state==="active"?"●":"○"}</i><strong>{name}</strong></div>)}</div></DetailSection>
    <div className="detail-two-column scan-detail-grid"><div><DetailSection title="SCAN RESULTS"><MetricStrip items={[{label:"NEW FINDINGS",value:"3"},{label:"PERSISTENT",value:"4"},{label:"RESOLVED",value:"1"},{label:"ERRORS",value:"2"}]}/></DetailSection>
    <DetailSection title="FINDINGS" action={<Button variant="ghost" onClick={()=>navigate("Finding Detail")}>Open finding</Button>}><div className="scan-findings"><div className="compact-head"><span>Severity</span><span>Finding</span><span>Asset</span><span>Plugin</span><span>Status</span></div>{[["Critical","SQL Injection","api-prod-01","DAST SQLi","Open"],["High","Insecure CORS","api-prod-01","CORS Policy","Open"],["Medium","Verbose error response","api-prod-01","Error Check","New"]].map(r=><div key={r[1]}><Severity level={r[0] as any}/><strong>{r[1]}</strong><code>{r[2]}</code><span>{r[3]}</span><Status tone="warning">{r[4]}</Status></div>)}</div></DetailSection></div>
    <div><DetailSection title="DISCOVERY"><div className="discovery-grid">{[["Assets discovered","24"],["Services","87"],["Endpoints","312"],["Technologies","18"]].map(([a,b])=><div key={a}><strong>{b}</strong><span>{a}</span></div>)}</div></DetailSection>
    <DetailSection title="REQUEST ACTIVITY"><ActivityTimeline items={[["14:32:18","GET /api/users","200 · 142ms"],["14:32:11","POST /api/login","500 · 842ms"],["14:31:47","GET /api/export","200 · 218ms"]]}/></DetailSection></div></div>
  </>;
}

function AttackPathDetailPage({ navigate }: { navigate: (page: string) => void }) {
  return <><DetailHeader parent="Attack Paths" eyebrow="ATTACK PATH ANALYSIS" title="External Entry → Production Data" identifier="PATH-2024-0096" badges={<Severity level="Critical"/>} actions={<><Button icon="scan">Recalculate</Button><Button icon="case">Create Case</Button><Button icon="report">Export</Button></>} onBack={()=>navigate("Attack Paths")}/>
    <MetricStrip items={[{label:"RISK",value:"96 / 100",tone:"critical"},{label:"ENTRY POINT",value:"Public Internet"},{label:"ASSETS",value:"5"},{label:"FINDINGS",value:"3"},{label:"TARGET",value:"Production Database"},{label:"IMPACT",value:"Customer Data Exposure"}]}/>
    <DetailSection title="MAIN ATTACK GRAPH" className="detail-attack-graph"><div className="detail-attack-flow">{primaryAttackPath.map((node,index)=><div className="detail-flow-step" key={node.id}><AttackPathNode node={node} selected={node.id==="sqli"} onSelect={()=>{}}/>{index<primaryAttackPath.length-1&&<div className="attack-connector"><i/><span>→</span></div>}</div>)}</div></DetailSection>
    <div className="detail-two-column"><div><DetailSection title="WHY THIS PATH EXISTS"><div className="relationship-chain">{["Internet exposure","Exposed API","Vulnerable endpoint","Application access","Database access"].map((x,i)=><div key={x}><span>{i+1}</span><strong>{x}</strong>{i<4&&<b>↓</b>}</div>)}</div></DetailSection>
    <DetailSection title="FINDINGS INVOLVED"><div className="finding-cards"><div><Severity level="Critical"/><div><strong>SQL Injection</strong><code>CVSS 9.8 · CWE-89</code></div></div><div><Severity level="High"/><div><strong>Excessive IAM Permissions</strong><code>CWE-250</code></div></div></div></DetailSection></div>
    <div><DetailSection title="AFFECTED ASSETS"><div className="related-links">{["api-prod-01","users-service","database-prod"].map(x=><button onClick={()=>navigate("Asset Detail")} key={x}><code>{x}</code><Icon name="chevron" size={13}/></button>)}</div></DetailSection>
    <DetailSection title="RISK FACTORS"><div className="risk-factor-list">{["Internet exposed","Critical vulnerability","Production target","Sensitive data"].map(x=><span key={x}><Icon name="exception" size={13}/>{x}</span>)}</div></DetailSection>
    <DetailSection title="RELATED CASE"><div className="case-reference"><span className="mono">CASE-1842</span><strong>Potential Customer Data Exposure</strong><Button>Open Case</Button></div></DetailSection></div></div>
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
    <div className="cve-source-banner"><Icon name="shield" size={17}/><div><strong>Public vulnerability reference catalog</strong><span>CVE metadata is kept separate from SecProbe A findings. A CVE is not marked as affecting your environment without scanner correlation.</span></div><Status tone="info">Reference data</Status></div>
    <div className="cve-metrics">{[["CATALOG ENTRIES",String(cveRecords.length),"intel"],["CRITICAL",String(counts.Critical),"exception"],["HIGH",String(counts.High),"bug"],["MEDIUM",String(counts.Medium),"clock"],["CISA KEV",String(counts.KEV),"shield"]].map(([label,value,icon],index)=><div key={label}><span><Icon name={icon as IconName} size={16}/>{label}</span><strong className={index===1?"critical-text":""}>{value}</strong><small>{label==="CATALOG ENTRIES"?"CURRENT REFERENCE SET":"REFERENCE RECORDS"}</small></div>)}</div>
    <div className="cve-toolbar"><div className="cve-search"><Icon name="search" size={17}/><input value={query} onChange={event=>setQuery(event.target.value)} placeholder="Search CVE, product, category or vulnerability..."/></div><div className="cve-severity-filter">{["All","Critical","High","Medium","Low"].map(option=><button className={severity===option?"active":""} onClick={()=>setSeverity(option)} key={option}>{option}</button>)}</div><button className={`kev-toggle ${kevOnly?"active":""}`} onClick={()=>setKevOnly(!kevOnly)}><Icon name="shield" size={15}/>KEV only</button></div>
    <div className="cve-workspace"><DetailSection title={`${visible.length} VULNERABILITY RECORDS`} className="cve-catalog"><div className="cve-table-scroll"><div className="cve-table"><div className="cve-table-head"><span>CVE</span><span>Vulnerability</span><span>Severity</span><span>CVSS</span><span>Product</span><span>KEV</span><span>Environment</span></div>{visible.map(record=><button className={selected.id===record.id?"selected":""} onClick={()=>setSelectedId(record.id)} key={record.id}><code>{record.id}</code><div><strong>{record.title}</strong><small>{record.category}</small></div><Severity level={record.severity}/><b>{record.cvss}</b><span>{record.product}</span><Status tone={record.kev==="Confirmed"?"warning":"neutral"}>{record.kev}</Status><span className="environment-unknown">Not correlated</span></button>)}</div></div>{visible.length===0&&<div className="cve-empty"><Icon name="search" size={23}/><strong>No matching vulnerabilities</strong><span>Adjust the search or severity filters.</span></div>}</DetailSection>
    <DetailSection title="CVE DETAIL" className="cve-detail"><div className="cve-detail-title"><code>{selected.id}</code><Severity level={selected.severity}/><strong>{selected.title}</strong><span>{selected.product} · {selected.category}</span></div>
      <div className="cve-score-grid"><div><span>CVSS</span><strong>{selected.cvss}</strong></div><div><span>CISA KEV</span><strong>{selected.kev}</strong></div><div><span>EPSS</span><strong>{selected.epss}</strong></div><div><span>Exploit availability</span><strong>Unknown</strong></div></div>
      <div className="cve-detail-section"><span>ENVIRONMENT CORRELATION</span><div className="cve-correlation-empty"><Icon name="route" size={18}/><div><strong>No affected findings correlated</strong><p>SecProbe A will only show assets and findings when scanner evidence links this CVE to the environment.</p></div></div></div>
      <div className="cve-detail-section"><span>REMEDIATION REFERENCE</span><strong>{selected.fixed}</strong><p>Validate the affected product and version before applying vendor remediation guidance.</p></div>
      <div className="cve-detail-section"><span>INTELLIGENCE STATUS</span><div className="cve-status-list"><div><span>NVD information</span><b>Reference available</b></div><div><span>EPSS probability</span><b>Live feed required</b></div><div><span>Exploit evidence</span><b>Unknown</b></div><div><span>Affected assets</span><b>Not correlated</b></div></div></div>
      <Button variant="primary">Open Vulnerability Investigation</Button>
    </DetailSection></div>
  </>;
}

function SASTPage() {
  const [selectedNode,setSelectedNode] = useState("sink");
  const [selectedFinding,setSelectedFinding] = useState("SQL Injection");
  const nodes = [
    {id:"source",type:"Source",name:"HTTP Request",tech:'request.args["user"]',tone:"source"},
    {id:"input",type:"Variable",name:"user_input",tech:"login.py:42",tone:"source"},
    {id:"transform",type:"Transform",name:"validate()",tech:"login.py:43",tone:"transform"},
    {id:"query",type:"Construction",name:"SQL Query",tech:"login.py:44",tone:"vulnerable"},
    {id:"sink",type:"Vulnerable Sink",name:"database.execute()",tech:"login.py:46",tone:"critical"},
  ];
  const selected = nodes.find(n=>n.id===selectedNode) || nodes[4];
  const rows = [["Critical","SQL Injection","Python","src/auth/login.py:42","CWE-89","Open","High"],["High","Hardcoded cloud credential","TypeScript","src/config/aws.ts:18","CWE-798","Open","High"],["High","Path traversal","Java","ExportController.java:118","CWE-22","Persistent","Medium"],["Medium","Weak cryptographic algorithm","Python","crypto/legacy.py:71","CWE-327","Triaged","High"]];
  return <><div className="page-heading"><div><div className="eyebrow">STATIC APPLICATION SECURITY</div><div className="page-title">Source Risk Analysis</div><div className="page-subtitle">Trace exploitable code paths from source to production.</div></div><div className="heading-actions"><Button icon="settings">Policies</Button><Button variant="primary" icon="scan">Run Analysis</Button></div></div>
    <SecurityMetrics items={[["PROJECTS","42"],["FILES ANALYZED","184K"],["SAST FINDINGS","386"],["CRITICAL","12","Requires action"]]}/>
    <div className="sast-primary"><DetailSection title="EXPLOITABLE DATA FLOWS" className="data-flow-section"><div className="data-flow-scroll"><div className="data-flow-graph">{nodes.map((node,index)=><div className="flow-node-wrap" key={node.id}><button className={`data-flow-node flow-${node.tone} ${selectedNode===node.id?"selected":""}`} onClick={()=>setSelectedNode(node.id)}><span>{node.type}</span><strong>{node.name}</strong><code>{node.tech}</code></button>{index<nodes.length-1&&<div className="flow-arrow">→</div>}</div>)}</div></div><div className="flow-legend"><span><i className="source"/>Source</span><span><i className="transform"/>Transformation</span><span><i className="critical"/>Vulnerable sink</span><span><i className="safe"/>Validated flow</span></div></DetailSection>
    <DetailSection title="SELECTED FLOW NODE" className="flow-node-detail"><div className="fact-list">{[["Type",selected.type],["File","src/auth/login.py"],["Line",selected.tech.split(":")[1]||"46"],["Function","authenticate()"],["Variable",selected.id==="source"?"user":selected.name],["Rule","SQL Injection"]].map(([a,b])=><div key={a}><span>{a}</span><strong className={["File","Line","Function","Variable"].includes(a)?"mono":""}>{b}</strong></div>)}</div></DetailSection></div>
    <div className="sast-evidence-layout"><DetailSection title="CODE EVIDENCE" action={<div className="detail-actions"><Button variant="ghost">Copy</Button><Button>Open Source</Button></div>}><div className="code-viewer"><div className="code-file"><Icon name="code" size={15}/><code>src/auth/login.py:42</code></div><pre>{[[42,'username = request.args["user"]',"source"],[43,"username = validate(username)",""],[44,'query = "SELECT * FROM users WHERE name = \'" + username + "\'"',"warning"],[45,"",""],[46,"db.execute(query)","critical"]].map(([line,code,tone])=><span className={String(tone)} key={line}><b>{line}</b><code>{code}</code></span>)}</pre></div></DetailSection>
    <DetailSection title="FINDING DETAILS"><div className="fact-list">{[["Rule",selectedFinding],["CWE","CWE-89"],["OWASP","A03: Injection"],["Severity","Critical"],["Confidence","High"],["File","src/auth/login.py"],["Line","42–46"],["Status","Open"]].map(([a,b])=><div key={a}><span>{a}</span><strong className={["CWE","File","Line"].includes(a)?"mono":a==="Severity"?"critical-text":""}>{b}</strong></div>)}</div></DetailSection></div>
    <DetailSection title="SAST FINDINGS"><div className="analysis-table-scroll"><div className="analysis-table sast-table"><div className="analysis-table-head"><span>Severity</span><span>Rule</span><span>Language</span><span>Location</span><span>CWE</span><span>Status</span><span>Confidence</span></div>{rows.map(row=><button className={selectedFinding===row[1]?"selected":""} onClick={()=>setSelectedFinding(row[1])} key={row[1]}><Severity level={row[0] as any}/><strong>{row[1]}</strong><span>{row[2]}</span><code>{row[3]}</code><code>{row[4]}</code><Status tone="warning">{row[5]}</Status><span>{row[6]}</span></button>)}</div></div></DetailSection>
  </>;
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
  return <><div className="page-heading"><div><div className="eyebrow">EXTERNAL RISK INTELLIGENCE</div><div className="page-title">Threat Intelligence</div><div className="page-subtitle">Correlate active threats, exploited vulnerabilities and affected SecProbe A assets.</div></div><Button icon="settings">Manage Feeds</Button></div>
    <div className="intel-search phase2-search"><Icon name="search"/><div><span>INTELLIGENCE SEARCH</span><strong>Search CVE, package, vendor, campaign or indicator...</strong></div><kbd>CTRL + /</kbd></div>
    <div className="threat-phase2-layout"><DetailSection title="ACTIVE INTELLIGENCE SIGNAL" className="threat-signal"><div className="threat-signal-main"><div><code>{selectedCve}</code><Severity level="Critical"/></div><div className="threat-signal-title">XZ Utils supply-chain compromise</div><p>Malicious code was introduced into specific upstream release archives. SecProbe A has identified affected dependencies in the observed software inventory.</p><div className="threat-facts">{[["EPSS","94.2%"],["KEV","Confirmed"],["Affected Assets","14"],["Affected Dependencies","8"],["Exploit Availability","Unknown"]].map(([a,b])=><div key={a}><span>{a}</span><strong className={b==="Unknown"?"unknown":""}>{b}</strong></div>)}</div></div></DetailSection>
    <DetailSection title="ORGANIZATION EXPOSURE"><div className="org-exposure"><div className="exposure-total"><strong>14</strong><span>Affected Assets</span></div><div className="exposure-breakdown"><div><Severity level="Critical"/><b>3</b></div><div><Severity level="High"/><b>8</b></div><div><span>KEV</span><b>Yes</b></div></div></div></DetailSection></div>
    <div className="threat-detail-layout"><DetailSection title="WATCHED VULNERABILITIES"><div className="intelligence-table"><div className="intelligence-head"><span>CVE</span><span>Title</span><span>EPSS</span><span>Affected Assets</span><span>Severity</span></div>{watched.map(r=><button className={selectedCve===r[0]?"selected":""} onClick={()=>setSelectedCve(r[0])} key={r[0]}><code>{r[0]}</code><strong>{r[1]}</strong><span>{r[2]}</span><span>{r[3]}</span><Severity level={r[4] as any}/></button>)}</div></DetailSection>
    <DetailSection title="INTELLIGENCE DETAIL"><div className="intelligence-detail"><p>Backdoored release archives may alter authentication behavior on affected Linux systems. Package presence alone does not confirm exploitation.</p><div className="fact-list">{[["Affected products","XZ Utils 5.6.0–5.6.1"],["Affected SecProbe A assets","14 observed"],["Affected dependencies","8 packages"],["EPSS","94.2%"],["KEV","Confirmed"],["Vendor remediation","Upgrade to 5.6.2 or vendor-fixed package"],["Source","CISA KEV · Vendor advisory"],["Last updated","14:28:43 UTC"],["Confidence","High"]].map(([a,b])=><div key={a}><span>{a}</span><strong className={a==="Last updated"||a==="Source"?"mono":""}>{b}</strong></div>)}</div></div></DetailSection></div>
  </>;
}

function AISecurityAnalystPhase2Page() {
  const [analysisState] = useState<"available"|"empty"|"generating"|"unavailable"|"failed"|"insufficient">("available");
  return <><div className="page-heading"><div><div className="eyebrow">AI-ASSISTED SECURITY ANALYSIS</div><div className="page-title">AI Security Analyst</div><div className="page-subtitle">Interpret verified security evidence while keeping facts separate from generated analysis.</div></div><Status tone={analysisState==="available"?"success":"warning"}>{analysisState==="available"?"Analysis Service Available":"Analysis Service Unavailable"}</Status></div>
    <div className="ai-phase2-workspace"><DetailSection title="INVESTIGATION CONTEXT" className="ai-context-panel"><div className="selected-investigation"><span>SELECTED FINDING</span><strong>SQL Injection in user search</strong><code>api-prod-01</code><code>FND-2024-01842</code></div><div className="evidence-source-list">{[["Scanner evidence","Included","check"],["Asset context","Included","assets"],["Threat intelligence","Included","intel"],["Attack path","Included","route"]].map(([name,status,icon])=><div key={name}><Icon name={icon as IconName} size={15}/><span>{name}</span><Status tone="success">{status}</Status></div>)}</div></DetailSection>
    <DetailSection title="AI-GENERATED INTERPRETATION" className="ai-generated-panel">{analysisState==="available"?<><div className="ai-generated-banner"><Icon name="spark" size={16}/><div><strong>AI-GENERATED ANALYSIS</strong><span>Generated from verified SecProbe A evidence.</span></div></div>{[["SECURITY SUMMARY","The selected evidence shows a reproduced SQL injection condition on an unauthenticated production API endpoint."],["WHY THIS MATTERS","The affected endpoint is internet reachable and participates in an active path to the production database."],["EVIDENCE INTERPRETATION","DAST received a database-related server error after sending a sanitized single-quote payload. This supports the confirmed scanner finding but does not prove data access."],["RECOMMENDED ACTIONS","Use parameterized queries, restrict the database role, add a regression test, and review access logs for the affected route."],["LIMITATIONS","The analysis is based on the evidence currently attached to FND-2024-01842. It does not replace manual validation or incident review."]].map(([title,copy])=><div className="generated-section" key={title}><span>{title}</span><p>{copy}</p></div>)}</>:<AIAnalysisState state={analysisState}/>}</DetailSection>
    <DetailSection title="VERIFIED BACKEND FACTS" className="verified-facts-panel"><div className="verified-banner"><Icon name="shield" size={15}/>Authoritative SecProbe A data</div>{[["CVSS","9.8"],["Status","Confirmed"],["Request","POST /api/v1/users"],["Asset","api-prod-01"],["Last observed","14:32:11 UTC"],["Fingerprint","sha256:8f31ac…91de"]].map(([a,b])=><div className="verified-fact" key={a}><span>{a}</span><strong className={["Request","Asset","Last observed","Fingerprint"].includes(a)?"mono":""}>{b}</strong></div>)}</DetailSection></div>
    <div className="ai-trust-footer"><Icon name="shield" size={16}/><div><strong>AI analysis does not modify severity, CVSS, evidence, fingerprint, lifecycle, or attack paths.</strong><span>Generated analysis is advisory and based on available verified SecProbe A evidence.</span></div></div>
  </>;
}

function AIAnalysisState({ state }: { state: "empty"|"generating"|"unavailable"|"failed"|"insufficient" }) {
  const config = {
    empty:["No analysis generated","No generated interpretation exists for the selected finding.","Generate analysis"],
    generating:["Generating analysis","SecProbe A is preparing an interpretation from the selected verified evidence.","Generating"],
    unavailable:["No analysis available","No external analysis provider is currently available.","Retry"],
    failed:["Analysis failed","The provider returned an error before analysis was completed.","Retry"],
    insufficient:["Insufficient evidence","More verified scanner evidence is required before analysis can be generated.","Review evidence"],
  }[state];
  return <div className={`ai-analysis-state state-${state}`}><Icon name={state==="failed"?"exception":state==="generating"?"activity":"intel"} size={24}/><strong>{config[0]}</strong><p>{config[1]}</p><Button>{config[2]}</Button></div>;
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
  return <><div className="page-heading"><div><div className="eyebrow">EXTERNAL RISK INTELLIGENCE</div><div className="page-title">Threat Intelligence</div><div className="page-subtitle">Correlate active threats, exploited vulnerabilities, and affected SecProbe A assets.</div></div><Button icon="settings">Manage feeds</Button></div>
    <div className="intel-search"><Icon name="search"/><div><span>INTELLIGENCE SEARCH</span><strong>Search CVE, package, vendor, campaign, or indicator</strong></div><kbd>CTRL + /</kbd></div>
    <div className="intel-layout"><Panel title="ACTIVE INTELLIGENCE SIGNAL"><div className="intel-hero"><div className="intel-id mono">CVE-2024-3094</div><Severity level="Critical"/><div className="intel-title">XZ Utils supply-chain compromise</div><p>Malicious code introduced into upstream release tarballs may enable unauthorized access to affected Linux systems.</p><div className="intel-tags"><span>KEV CONFIRMED</span><span>EPSS 94.2%</span><span>EXPLOIT AVAILABLE</span></div><Button variant="primary">View affected assets</Button></div></Panel>
    <Panel title="ORGANIZATION EXPOSURE"><div className="exposure-ring"><strong>14</strong><span>AFFECTED ASSETS</span></div><div className="intel-facts"><div><span>Internet facing</span><b>3</b></div><div><span>Production</span><b>8</b></div><div><span>Fix available</span><b>YES</b></div></div></Panel></div>
    <Panel title="WATCHED VULNERABILITIES"><div className="intel-watch">{[["CVE-2024-3094","XZ Utils backdoor","94.2%","14 assets"],["CVE-2023-4863","WebP heap buffer overflow","88.1%","7 assets"],["CVE-2024-3400","PAN-OS command injection","97.0%","2 assets"]].map((i,n)=><div key={i[0]}><span className="mono">{i[0]}</span><strong>{i[1]}</strong><small>EPSS {i[2]}</small><b>{i[3]}</b><Severity level={n===0 ? "Critical":"High"}/></div>)}</div></Panel>
  </>;
}

function AIAnalystPage() {
  return <><div className="page-heading"><div><div className="eyebrow">AI-ASSISTED SECURITY ANALYSIS</div><div className="page-title">AI Security Analyst</div><div className="page-subtitle">Interpret security evidence while preserving clear separation between facts and generated analysis.</div></div><Status tone="success">Analysis service available</Status></div>
    <div className="ai-workspace"><Panel title="INVESTIGATION CONTEXT" className="ai-context"><div className="ai-selector"><span>ACTIVE FINDING</span><strong>SQL Injection in user search</strong><small className="mono">api-prod-01 · FND-2024-01842</small></div>{["Scanner evidence","Asset context","Threat intelligence","Attack path"].map((x,i)=><div className="context-source" key={x}><Icon name={i===0?"scan":i===1?"assets":i===2?"intel":"route"} size={14}/><span>{x}</span><Status tone="success">Included</Status></div>)}</Panel>
    <Panel title="AI-GENERATED INTERPRETATION" className="ai-analysis"><div className="ai-disclaimer"><Icon name="spark" size={15}/>Generated output is separate from verified scanner evidence</div><div className="analysis-empty"><Icon name="intel" size={22}/><strong>No analysis has been generated</strong><p>Select verified evidence and request an analysis when the SecProbe A analysis service is connected.</p><Button variant="secondary">Analysis unavailable</Button></div></Panel>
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
    <Panel title="RISK-ORDERED WORK QUEUE"><FindingsTable onSelect={()=>{}} compact/></Panel>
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
  return <><div className="page-heading"><div><div className="eyebrow">SOC EVENT OPERATIONS</div><div className="page-title">Security Operations</div><div className="page-subtitle">Prioritize and investigate security events across SecProbe A.</div></div><div className="soc-live"><i/>LIVE EVENT STREAM</div></div>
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

function BaselinesPhasePage({ navigate }: { navigate: (page: string) => void }) {
  return <><div className="page-heading"><div><div className="eyebrow">SECURITY BASELINES</div><div className="page-title">Security Baselines</div><div className="page-subtitle">Detect configuration drift against approved security baselines.</div></div><Button variant="primary" icon="plus">Create Baseline</Button></div>
    <MetricStrip items={[{label:"COMPLIANCE",value:"82%"},{label:"DRIFT DETECTED",value:"14"},{label:"CRITICAL DRIFT",value:"3",tone:"critical"},{label:"LAST EVALUATION",value:"4m",note:"ago"}]}/>
    <div className="baseline-top-layout"><DetailSection title="BASELINES"><div className="phase-table-scroll"><div className="phase-table baseline-table"><div className="phase-table-head"><span>Baseline</span><span>Scope</span><span>Compliance</span><span>Drift</span><span>Status</span><span>Last Evaluated</span></div>{[["Production Web Baseline","web-prod-01","82%","6","Drift Detected","4m ago"],["API Security Baseline","api-prod-01","76%","5","Drift Detected","4m ago"],["Database Baseline","database-prod","96%","1","Healthy","9m ago"]].map(r=><button key={r[0]}><strong>{r[0]}</strong><code>{r[1]}</code><span>{r[2]}</span><span>{r[3]}</span><Status tone={r[4]==="Healthy"?"success":"warning"}>{r[4]}</Status><time>{r[5]}</time></button>)}</div></div></DetailSection>
    <DetailSection title="DRIFT TYPES"><div className="drift-types">{["Port State","Service / TLS","Technology Version","Endpoint Exposure","HTTP Security Headers"].map((x,i)=><div key={x}><Icon name={i===0?"radar":i===1?"shield":i===2?"code":i===3?"route":"monitor"} size={16}/><span>{x}</span><b>{[4,3,2,3,2][i]}</b></div>)}</div></DetailSection></div>
    <div className="baseline-detail-layout"><DetailSection title="PORT STATE DRIFT" className="drift-detail"><div className="selected-work-title"><Severity level="High"/><strong>Unexpected management port exposed</strong><code>api-prod-01 · DRIFT-0042</code></div><div className="fact-list">{[["Asset","api-prod-01"],["Expected","443 HTTPS"],["Observed","443 HTTPS · 8443 HTTP"],["Severity","High"],["Detected","4m ago"]].map(([a,b])=><div key={a}><span>{a}</span><strong className={a==="Asset"||a==="Expected"||a==="Observed"?"mono":""}>{b}</strong></div>)}</div><div className="detail-actions drift-actions"><Button onClick={()=>navigate("Asset Detail")}>View Asset</Button><Button variant="primary" onClick={()=>navigate("Remediation")}>Create Remediation</Button></div></DetailSection>
    <DetailSection title="BASELINE COMPARISON"><div className="baseline-comparison"><div><span>EXPECTED</span>{["443 HTTPS","Approved technology","Security headers enabled"].map(x=><p key={x}><Icon name="check" size={13}/>{x}</p>)}</div><div><span>OBSERVED</span>{["443 HTTPS","8443 HTTP","Technology version changed","Missing security header"].map((x,i)=><p className={i>0?"difference":""} key={x}><Icon name={i>0?"exception":"check"} size={13}/>{x}</p>)}</div></div></DetailSection></div>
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
    const tabContent = detailTab==="Overview"?overview:detailTab==="Findings"||detailTab==="SAST"?<DetailSection title={detailTab==="SAST"?"SAST FINDINGS":"REPOSITORY FINDINGS"}><ReportTable columns={["Finding","Severity","File","Line","Rule","CWE","Confidence","Status"]}/><div className="repo-context-action"><span>Source evidence is available only from stored scan records.</span><Button onClick={()=>navigate("Code Findings")}>Open Code Findings</Button></div></DetailSection>:detailTab==="SCA"||detailTab==="Dependencies"?<><div className="detail-metric-strip code-metrics">{["Total Dependencies","Vulnerable","Critical","High","Outdated"].map(x=><div key={x}><span>{x.toUpperCase()}</span><strong>—</strong><small>No scan selected</small></div>)}</div><DetailSection title="DEPENDENCY SECURITY"><ReportTable columns={["Package","Version","Severity","CVE","Fixed Version","Dependency Path","Status"]}/></DetailSection></>:detailTab==="Secrets"?<DetailSection title="SECRET DETECTION"><div className="secret-safety"><Icon name="shield" size={17}/><div><strong>Secret values are always redacted</strong><span>Complete credentials are never exposed in repository views.</span></div><code>••••••••••••</code></div><ReportTable columns={["Secret Type","File","Line","Commit","Redacted Evidence","Confidence","Status"]}/><div className="repo-context-action"><span>No secret records are available.</span><Button onClick={()=>navigate("Secrets")}>Open Secrets Workspace</Button></div></DetailSection>:detailTab==="IaC"?<DetailSection title="INFRASTRUCTURE-AS-CODE SECURITY"><div className="iac-types">{["Terraform","Dockerfile","Docker Compose","Kubernetes YAML"].map(x=><span key={x}>{x}</span>)}</div><ReportTable columns={["File","Rule","Severity","Resource","Finding","Status"]}/></DetailSection>:detailTab==="Scan History"?<div className="repo-history-layout"><DetailSection title="REPOSITORY SCAN HISTORY"><ReportTable columns={["Scan ID","Commit","Branch","Started","Duration","Findings","Risk","Status","Actions"]}/></DetailSection><DetailSection title="SCAN COMPARISON"><div className="comparison-head"><div><span>CURRENT SCAN</span><strong>Not selected</strong></div><b>VS</b><div><span>PREVIOUS SCAN</span><strong>Not selected</strong></div></div><div className="comparison-grid">{["New findings","Resolved findings","Reopened findings","New dependencies","Removed dependencies","New secrets","Resolved secrets","Risk change"].map(x=><div key={x}><span>{x}</span><strong>—</strong></div>)}</div></DetailSection></div>:detailTab==="Commits"?<DetailSection title="COMMIT SECURITY"><ReportTable columns={["Commit","Author","Date","Files Changed","Lines Changed","SAST Impact","Dependency Impact","Secrets","Actions"]}/></DetailSection>:<DetailSection title="REPOSITORY SECURITY REPORT"><div className="repository-report"><Icon name="report" size={27}/><div><strong>Generate Repository Security Report</strong><p>Includes repository metadata, commit and branch context, scan configuration, SAST, SCA, secret and IaC findings, evidence, remediation and risk trends.</p><span>Report content is sourced from completed scans and connects to the main SecProbe A Reports system.</span></div><Button variant="primary" onClick={()=>navigate("Reports")}>Open Reports</Button></div></DetailSection>;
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
  return <><div className="page-heading"><div><div className="eyebrow">SECURITY ASSESSMENT REPORTING</div><div className="page-title">Reports</div><div className="page-subtitle">Build evidence-rich, traceable assessments from completed SecProbe A scans.</div></div><div className="heading-actions"><Button variant={mode==="viewer"?"primary":"secondary"} onClick={()=>setMode("viewer")} icon="report">Report Viewer</Button><Button variant={mode==="generate"?"primary":"secondary"} onClick={()=>setMode("generate")} icon="plus">Generate Report</Button></div></div>
    {mode==="viewer"?<div className="report-viewer">
      <aside className="report-toc"><div className="report-toc-head"><span>FULL ASSESSMENT</span><strong>Table of Contents</strong><small>{pages.length} sections · expands with findings</small></div><div className="report-page-list">{pages.map(([title,description],index)=><button className={selectedPage===index+1?"active":""} onClick={()=>setSelectedPage(index+1)} key={title}><b>{String(index+1).padStart(2,"0")}</b><span><strong>{title}</strong><small>{description}</small></span><Icon name="chevron" size={13}/></button>)}</div></aside>
      <section className="report-canvas"><div className="report-viewer-toolbar"><div><Button variant="icon" onClick={()=>setZoom(Math.max(75,zoom-10))}>−</Button><strong>{zoom}%</strong><Button variant="icon" onClick={()=>setZoom(Math.min(125,zoom+10))}>+</Button></div><div className="report-page-navigation"><Button onClick={()=>setSelectedPage(Math.max(1,selectedPage-1))} disabled={selectedPage===1}>Previous</Button><span>Page {selectedPage} of {pages.length}</span><Button onClick={()=>setSelectedPage(Math.min(pages.length,selectedPage+1))} disabled={selectedPage===pages.length}>Next</Button></div><div><Button icon="report">Print</Button><Button variant="primary" icon="external">Export PDF</Button></div></div><div className="report-section-progress"><i><b style={{width:`${selectedPage/pages.length*100}%`}}/></i><span>{activePage[0]}</span><code>{String(selectedPage).padStart(2,"0")} / {String(pages.length).padStart(2,"0")}</code></div>
        <div className="report-paper-wrap"><article className={`report-paper report-page-${selectedPage}`} style={{width:`${zoom}%`}}>
          {selectedPage===1?<><div className="report-cover-brand"><Logo/><span>SECURITY COMMAND CENTER</span></div><div className="report-cover-main"><div className="report-classification">CONFIDENTIAL</div><div className="report-cover-kicker">FULL SECURITY ASSESSMENT</div><div className="report-cover-title">Security<br/>Assessment Report</div><div className="report-cover-rule"/><div className="report-cover-target"><span>TARGET</span><strong>Not selected</strong><small>Generated only from a completed SecProbe A assessment</small></div></div><div className="report-cover-meta">{[["Assessment","Full Security Assessment"],["Assessment date","Assigned on generation"],["Report ID","Assigned on generation"],["Prepared by","SecProbe A Security Operations"]].map(([a,b])=><div key={a}><span>{a}</span><strong>{b}</strong></div>)}</div></>:
          <><div className="report-page-watermark">SECPROBE A · CONFIDENTIAL</div><div className="report-page-edge"><span>{String(selectedPage).padStart(2,"0")}</span><i/><b>A//{activePage[0].slice(0,3).toUpperCase()}</b></div><div className="report-paper-header"><div><Logo/><span>FULL SECURITY ASSESSMENT</span></div><code>REPORT ID · PENDING GENERATION</code></div><div className="report-section-number">{String(selectedPage-1).padStart(2,"0")}</div><div className="report-section-title">{activePage[0]}</div><p className="report-section-intro">{activePage[1]}. This preview defines the report structure; assessment values are populated only from the selected scan and its stored evidence.</p>
          {selectedPage===2?<><div className="report-kpi-grid">{["Overall Risk Score","Critical Findings","High Findings","Assets Assessed","Services Discovered","Endpoints Discovered"].map(label=><div key={label}><span>{label}</span><strong>—</strong><small>Awaiting assessment data</small></div>)}</div><div className="report-two-column"><ReportPlaceholder title="RISK SUMMARY" copy="Generated from correlated finding severity, exposure, exploit intelligence and asset importance."/><ReportPlaceholder title="IMMEDIATE ATTENTION AREAS" copy="Populated only when scan results contain verified priority conditions."/></div><ReportPlaceholder title="KEY SECURITY OBSERVATIONS" copy="No conclusions are generated until a completed assessment and evidence set are selected."/></>:
          selectedPage===3?<><div className="report-scope-grid">{["Included assets","Excluded assets","IP ranges","Domains & URLs","Applications","Repositories","Dependencies"].map(x=><div key={x}><span>{x}</span><strong>Not configured</strong></div>)}</div><div className="methodology-flow">{["Discover","Enumerate","Analyze","Detect","Verify","Correlate","Prioritize","Remediate"].map((x,i)=><div key={x}><b>{String(i+1).padStart(2,"0")}</b><strong>{x}</strong>{i<7&&<span>→</span>}</div>)}</div><ReportPlaceholder title="SCAN CONFIGURATION" copy="Profile, authentication, discovery, SAST, DAST and SCA configuration are read from the selected scan. Secrets are always redacted."/></>:
          selectedPage===4?<><div className="report-mini-summary">{["Total Assets","Internet Exposed","Internal","Cloud","Web Applications","Databases"].map(x=><div key={x}><span>{x}</span><strong>—</strong></div>)}</div><ReportTable columns={["Asset","Type","Hostname / IP","Environment","Exposure","Services","Findings","Risk","Status"]}/><div className="report-continuation">Inventory rows continue automatically across additional pages.</div></>:
          selectedPage===5||selectedPage===10?<><div className="report-topology">{["Internet","Public Asset","Service","Application",selectedPage===10?"Vulnerability":"Endpoint",selectedPage===10?"Production Target":"Finding"].map((x,i)=><div key={x}><span><Icon name={i===0?"globe":i===1?"server":i===2?"radar":i===3?"command":i===4?"exception":"baseline"} size={18}/></span><strong>{x}</strong><small>Scan-derived node</small>{i<5&&<b>→</b>}</div>)}</div><div className="report-integrity-note"><Icon name="shield" size={17}/><div><strong>Relationship evidence required</strong><span>Nodes and connections appear only when supported by stored scan relationships and evidence.</span></div></div><ReportTable columns={selectedPage===10?["Path ID","Risk","Entry Point","Assets","Findings","Target","Impact"]:["Entry Point","Public Asset","Service","Application","Endpoint","Finding"]}/></>:
          selectedPage===6?<><div className="report-scan-meta">{["Scan ID","Scan Type","Target","Started","Completed","Duration","Status"].map(x=><div key={x}><span>{x}</span><strong>—</strong></div>)}</div><div className="report-lifecycle">{["Queued","Running","Discovery","Analysis","Verification","Correlation","Completed"].map((x,i)=><div key={x}><i>{i+1}</i><span>{x}</span></div>)}</div><ReportPlaceholder title="EXECUTION STATISTICS" copy="Hosts, ports, services, URLs, endpoints, files, rules, requests, packages, warnings and errors populate from scanner telemetry."/></>:
          selectedPage===7?<><div className="report-kpi-grid compact">{["Critical","High","Medium","Low","Informational","Total Findings"].map(x=><div key={x}><span>{x}</span><strong>—</strong></div>)}</div><div className="report-chart-placeholder"><span>SEVERITY & LIFECYCLE DISTRIBUTION</span><div><i/><i/><i/><i/><i/></div><p>Charts render from the selected assessment. Empty series are not inferred.</p></div><ReportTable columns={["Category","New","Persistent","Resolved","Reopened","Total"]}/></>:
          selectedPage===14?<><div className="report-kpi-grid compact">{["Open","In Progress","Resolved","Verified","SLA Breaches","Security Cases"].map(x=><div key={x}><span>{x}</span><strong>—</strong></div>)}</div><ReportTable columns={["Finding","Severity","Priority","Assignee","Status","SLA","Due Date"]}/><ReportPlaceholder title="SECURITY OPERATIONS RELATIONSHIPS" copy="Cases, events, monitoring changes, baseline drift and approved exceptions are linked by their authoritative SecProbe A identifiers."/></>:
          activePage[0]==="Risk Trends & Posture"?<><div className="report-kpi-grid compact">{["Current Risk","Previous Risk","New Findings","Resolved","Reopened","Exposure Change"].map(x=><div key={x}><span>{x}</span><strong>—</strong><small>Awaiting assessment history</small></div>)}</div><div className="report-trend-panels"><div className="report-chart-placeholder"><span>RISK OVER TIME</span><div><i/><i/><i/><i/><i/></div><p>Historical risk renders only from comparable assessment records.</p></div><div className="report-chart-placeholder"><span>OPEN VS RESOLVED</span><div><i/><i/><i/><i/></div><p>Lifecycle movement is calculated from finding history.</p></div></div><ReportTable columns={["Period","Risk","New","Resolved","Reopened","Exposed Assets","SLA Breaches"]}/></>:
          activePage[0]==="Detailed Findings Register"?<><div className="report-integrity-note"><Icon name="shield" size={17}/><div><strong>Comprehensive backend register</strong><span>Every row remains linked to its authoritative finding, asset, scan, evidence and remediation identifiers.</span></div></div><ReportTable columns={["ID","Finding","Severity","Asset","Location","CVE / CWE","Risk","Confidence","Status","Remediation","SLA"]}/><div className="report-continuation">The findings register continues across as many pages as required by the selected assessment.</div></>:
          activePage[0]==="Security Operations"?<><div className="report-kpi-grid compact">{["Security Events","Open Cases","Monitoring Changes","Baseline Drift","Active Paths","Escalations"].map(x=><div key={x}><span>{x}</span><strong>—</strong></div>)}</div><div className="report-governance-flow">{["Finding","Security Event","Case","Owner","Response","Closure"].map((x,i)=><div key={x}><b>{String(i+1).padStart(2,"0")}</b><strong>{x}</strong>{i<5&&<span>→</span>}</div>)}</div><ReportTable columns={["Timestamp","Event","Severity","Source","Asset","Finding","Case","Status","Owner"]}/></>:
          activePage[0]==="Governance & Exceptions"?<><div className="report-kpi-grid compact">{["Requested","Approved","Expiring","Expired","Compensating Controls","Pending Review"].map(x=><div key={x}><span>{x}</span><strong>—</strong></div>)}</div><ReportTable columns={["Exception","Finding","Reason","Owner","Approver","Expiration","Status","Control"]}/><ReportPlaceholder title="APPROVAL HISTORY" copy="Approval events, reviewers, timestamps, decisions and revocations populate from authorized governance records."/></>:
          activePage[0]==="Evidence Appendix"?<><div className="report-evidence-card"><div><span>EVIDENCE TRACEABILITY</span><Status tone="neutral">No assessment selected</Status></div><div className="report-evidence-meta">{["Evidence ID","Finding ID","Scan ID","Asset ID","Timestamp","Source"].map(x=><div key={x}><span>{x}</span><code>—</code></div>)}</div><div className="report-code-empty"><Icon name="shield" size={22}/><strong>No evidence records selected.</strong><span>Request, response, source, dependency, service and scanner evidence appear only when stored by SecProbe A.</span></div></div><ReportTable columns={["Evidence ID","Finding ID","Type","Timestamp","Source","Asset","Verification","Fingerprint"]}/><div className="report-continuation">Evidence records expand dynamically and remain traceable to the original scan.</div></>:
          activePage[0]==="Scanner Configuration"?<><div className="report-config-cards">{["Scan Profile","Plugins Executed","Detection Rules","SAST Rules","DAST Plugins","SCA Sources","Nmap Configuration","HTTP Crawler","Authentication Profile"].map(x=><div key={x}><span>{x}</span><strong>Not selected</strong><small>Loaded from scan configuration</small></div>)}</div><div className="report-integrity-note"><Icon name="shield" size={17}/><div><strong>Sensitive values are redacted</strong><span>Passwords, tokens, API keys, encryption keys, session cookies and secrets are never rendered in the report.</span></div></div><ReportTable columns={["Component","Version","Configuration","Rules / Plugins","Executed","Errors","Status"]}/></>:
          activePage[0]==="Raw Technical Results"?<><div className="report-raw-sections">{["Network & Port Observations","HTTP Headers & TLS","DAST Evidence","SAST Evidence","Dependency Results","Technology Fingerprints"].map((x,i)=><div key={x}><div><span>0{i+1}</span><strong>{x}</strong><Status tone="neutral">No source data</Status></div><p>Relevant technical output connected to findings will appear here. Unlimited raw scanner output is excluded.</p></div>)}</div><div className="report-code-empty report-raw-empty"><Icon name="command" size={22}/><strong>Technical results unavailable.</strong><span>Select a completed scan with retained evidence. Raw output is sanitized and scoped to relevant security observations.</span></div></>:
          evidenceSections.includes(activePage[0])?<><div className="report-evidence-card"><div><span>FINDING / EVIDENCE DETAIL</span><Status tone="neutral">No assessment selected</Status></div><div className="report-evidence-meta">{["Finding ID","Evidence ID","Scan ID","Asset ID","Timestamp","Verification"].map(x=><div key={x}><span>{x}</span><code>—</code></div>)}</div><div className="report-code-empty"><Icon name="command" size={22}/><strong>Evidence unavailable for this finding.</strong><span>Requests, responses, source code, dependency paths and scanner output are never fabricated.</span></div></div><ReportTable columns={activePage[0]==="Technical Appendix"?["Evidence ID","Finding ID","Type","Timestamp","Source","Verification"]:["ID","Finding","Severity","Asset","Location","CVE / CWE","Risk","Status","SLA"]}/></>:
          <ReportPlaceholder title={activePage[0].toUpperCase()} copy="This section is populated from the selected assessment and authoritative SecProbe A records."/>}
          <div className="report-paper-footer"><span>CONFIDENTIAL · SECPROBE A SECURITY OPERATIONS</span><span>{selectedPage} / {pages.length}</span></div></>}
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
  return <div className="report-integrity-seal"><div className="integrity-orbit"><div className="integrity-orbit-inner"><Icon name="shield" size={22}/><strong>A</strong></div><i/><i/><i/></div><div className="integrity-seal-copy"><span>DOCUMENT INTEGRITY</span><strong>SecProbe A Evidence Seal</strong><small>Verification fingerprint assigned during generation</small><div className="integrity-matrix" aria-label="Decorative document fingerprint preview">{cells.map((active,index)=><i className={active?"active":""} key={index}/>)}</div></div></div>;
}

function ReportPlaceholder({ title, copy }: { title: string; copy: string }) {
  return <div className="report-placeholder"><span>{title}</span><p>{copy}</p><small>Source: selected SecProbe A assessment</small></div>;
}

function ReportTable({ columns }: { columns: string[] }) {
  return <div className="report-table"><div>{columns.map(x=><span key={x}>{x}</span>)}</div><div className="report-table-empty"><Icon name="shield" size={18}/><strong>No source records selected</strong><span>Rows are generated only from authoritative assessment data.</span></div></div>;
}

function SettingsPhasePage() {
  const [section,setSection] = useState("Profile");
  const sections = ["Profile","Organization","Users","Roles","Security","API","Notifications"];
  return <><div className="page-heading"><div><div className="eyebrow">ACCOUNT & ACCESS</div><div className="page-title">Settings</div><div className="page-subtitle">Manage profile, organization, access and security preferences.</div></div></div>
    <div className="settings-layout"><div className="settings-nav">{sections.map(x=><button className={section===x?"active":""} onClick={()=>setSection(x)} key={x}>{x}<Icon name="chevron" size={13}/></button>)}</div><div className="settings-content">{section==="Profile"?<DetailSection title="PROFILE"><div className="settings-form"><label><span>Name</span><input value="Maya Chen" readOnly/></label><label><span>Email</span><input value="maya.chen@arcfield.example" readOnly/></label><label><span>Role</span><input value="Security Administrator" readOnly/></label><label><span>Last login</span><input value="Today · 13:42 UTC" readOnly/></label><Button variant="primary">Save Changes</Button></div></DetailSection>:section==="Organization"?<DetailSection title="ORGANIZATION"><div className="settings-form"><label><span>Organization name</span><input value="Arcfield Systems" readOnly/></label><label><span>Organization ID</span><input value="org_arcfield_01" readOnly/></label><label><span>Environment</span><input value="Production" readOnly/></label><label><span>Security configuration</span><input value="Enterprise policy set" readOnly/></label></div></DetailSection>:section==="Users"?<DetailSection title="USERS"><div className="settings-users"><div><span>User</span><span>Role</span><span>Status</span><span>Last Active</span><span>Actions</span></div>{[["Maya Chen","Administrator","Active","Now"],["A. Rivera","Security Analyst","Active","18m ago"],["S. Park","Viewer","Active","2h ago"]].map(r=><div key={r[0]}><strong>{r[0]}</strong><span>{r[1]}</span><Status tone="success">{r[2]}</Status><time>{r[3]}</time><div><Button variant="ghost">View</Button><Button variant="ghost">Edit</Button></div></div>)}</div></DetailSection>:section==="Roles"?<DetailSection title="ROLES & PERMISSIONS"><div className="roles-matrix"><div><span>Role</span>{["Assets","Scans","Findings","Remediation","Cases","Reports","Settings"].map(x=><span key={x}>{x}</span>)}</div>{["Administrator","Security Analyst","Viewer"].map((role,i)=><div key={role}><strong>{role}</strong>{Array.from({length:7}).map((_,j)=><span key={j}>{i===0||i===1&&j<6||i===2&&[0,2,5].includes(j)?"✓":"No"}</span>)}</div>)}</div></DetailSection>:section==="API"?<DetailSection title="API ACCESS"><div className="api-settings"><p>API credentials are masked and cannot be retrieved after creation.</p><div><span>API key</span><code>sx_live_••••••••••••••••</code><Button>Rotate Key</Button></div><div><span>Last used</span><strong>14:32:11 UTC</strong></div></div></DetailSection>:<DetailSection title={section.toUpperCase()}><div className="settings-options">{[["Session timeout","30 minutes"],["Multi-factor authentication","Required"],["Security alerts","Enabled"],["Administrative notifications","Enabled"]].map(([a,b])=><div key={a}><span>{a}</span><strong>{b}</strong></div>)}</div></DetailSection>}</div></div>
  </>;
}

function NotificationCenterPage({ navigate }: { navigate: (page: string) => void }) {
  const [tab,setTab] = useState("All");
  const [read,setRead] = useState<string[]>([]);
  const notifications = [["Critical","SQL Injection detected","api-prod-01","2 minutes ago","Finding Detail"],["SLA","Finding approaching SLA breach","FND-2024-01842","3 hours ago","SLA & Risk"],["Monitoring","New endpoint detected","api-prod-01","14 minutes ago","Continuous Monitoring"],["Case","CASE-1842 assigned to you","Potential customer data exposure","21 minutes ago","Security Cases"],["System","Scan engine update completed","Scanner fabric","1 hour ago","Scans"]];
  const shown = notifications.filter(n=>tab==="All"||n[0]===tab||tab==="Assigned"&&n[0]==="Case"||tab==="System"&&n[0]==="System");
  return <><div className="page-heading"><div><div className="eyebrow">SECURITY NOTIFICATIONS</div><div className="page-title">Activity Center</div><div className="page-subtitle">Review assigned work, critical changes and SecProbe A system activity.</div></div><Button onClick={()=>setRead(notifications.map(n=>n[1]))}>Mark All Read</Button></div>
    <TabNavigation tabs={["All","Critical","Assigned","System"]} active={tab} onChange={setTab}/>
    <DetailSection title={`${shown.length} NOTIFICATIONS`}><div className="notification-list">{shown.map(([type,title,object,time,target])=><div className={read.includes(title)?"read":""} key={title}><span className={`notification-type type-${type.toLowerCase()}`}>{type}</span><div><strong>{title}</strong><code>{object}</code><time>{time}</time></div><div><Button variant="ghost" onClick={()=>setRead([...read,title])}>Mark as read</Button><Button onClick={()=>navigate(target)}>Open related object</Button></div></div>)}</div></DetailSection>
  </>;
}

function ModulePage({ name }: { name: string }) {
  return <><div className="page-heading"><div><div className="eyebrow">SecProbe A module</div><div className="page-title">{name}</div><div className="page-subtitle">Enterprise security intelligence and operational controls for {name.toLowerCase()}.</div></div><Button variant="primary" icon="plus">Create new</Button></div>
    <div className="module-state"><div className="module-visual"><Icon name={navSections.flatMap(s=>s.items).find(i=>i[0]===name)?.[1] || "shield"} size={30}/></div><div className="module-content"><span>Workspace ready</span><strong>{name} is connected to your security data</strong><p>This module is available from the unified SecProbe A operations workspace. Configure data sources and permissions to begin.</p><div><Button variant="primary">Configure module</Button><Button>View documentation</Button></div></div><div className="module-facts"><div><span>Data status</span><Status tone="success">Connected</Status></div><div><span>Last synchronized</span><strong>4 minutes ago</strong></div><div><span>Access level</span><strong>Administrator</strong></div></div></div>
  </>;
}

function FindingDrawer({ finding, close }: { finding: typeof findings[0]; close: () => void }) {
  return <><div className="drawer-backdrop" onClick={close}/><aside className="drawer"><div className="drawer-top"><div><span className="mono muted">FND-2024-01842</span><div className="drawer-title">{finding.name}</div><div className="drawer-badges"><Severity level={finding.severity as any}/><Status tone="warning">{finding.status}</Status><span className="cvss">CVSS {finding.cvss}</span></div></div><Button variant="icon" onClick={close}>×</Button></div>
    <div className="drawer-actions"><Button variant="primary">Assign finding</Button><Button>Change status</Button><Button variant="icon" icon="more"/></div>
    <div className="drawer-tabs"><button className="active">Overview</button><button>Evidence</button><button>Remediation</button><button>History</button></div>
    <div className="drawer-body"><div className="risk-banner"><div><span>SecProbe A risk score</span><strong>{finding.risk}<small>/100</small></strong></div><div className="risk-factors"><span>Internet exposed</span><span>Exploit available</span><span>KEV listed</span></div></div>
    <div className="drawer-section"><div className="section-label">Description</div><p>User-controlled input is passed directly into a SQL query without sufficient parameterization. An unauthenticated attacker may modify the query structure and access sensitive application data.</p></div>
    <div className="drawer-section"><div className="section-label">Affected resource</div><div className="tech-grid"><div><span>Asset</span><strong className="mono">{finding.asset}</strong></div><div><span>Endpoint</span><strong className="mono">POST /v2/auth/login</strong></div><div><span>Parameter</span><strong className="mono">email</strong></div><div><span>CWE</span><strong className="accent">CWE-89</strong></div></div></div>
    <div className="drawer-section"><div className="section-label">Evidence</div><div className="code-block"><div><span>Request evidence</span><b>Sanitized</b></div><code>POST /v2/auth/login HTTP/1.1{"\n"}Host: api.arcfield.io{"\n\n"}{"{"}"email": "test' OR 1=1--", "password": "••••••"{"}"}</code></div></div>
    <div className="ai-panel"><div className="ai-title"><Icon name="spark" size={17}/><div><strong>AI Security Analyst</strong><span>Analysis not generated</span></div></div><p>No generated interpretation is available. Verified scanner evidence remains visible above.</p><Button variant="ghost">Open analysis workspace <Icon name="external" size={13}/></Button></div>
    </div></aside></>;
}

function LegalPage({ type }: { type: "Privacy Policy" | "Terms and Conditions" }) {
  const privacy = [
    ["1. Scope","This policy describes how SecProbe A handles information when authorized users access the security platform. It applies to account information, security telemetry, audit records, and support communications processed through the service."],
    ["2. Information processed","SecProbe A may process administrator-provided account details, authentication records, asset identifiers, scan configuration, vulnerability evidence, audit events, and technical diagnostics. Customers control the systems and data submitted for assessment."],
    ["3. Purpose of processing","Information is used to provide authorized security assessment, vulnerability management, monitoring, investigation, reporting, access control, service reliability, and support functions."],
    ["4. Data sharing","Customer security data is not sold. Information may be disclosed to service providers that support platform operations, when directed by the customer, or when legally required. Production subprocessors must be documented before launch."],
    ["5. Retention and deletion","Retention periods must follow the customer agreement and configured workspace policies. Authorized administrators may request deletion subject to security, legal, and audit requirements."],
    ["6. Security","SecProbe A is designed to use role-based access, audit logging, encryption, and operational monitoring. No security control eliminates all risk. Customers remain responsible for account security and authorized scan scope."],
    ["7. Privacy requests","Requests concerning access, correction, deletion, or data portability must be submitted through the organization contact published with the production service."],
    ["8. Policy updates","Material changes will be published with a revised effective date. The production owner must provide the legal entity, contact details, jurisdiction, subprocessors, and final retention terms before launch."],
  ];
  const terms = [
    ["1. Authorized use","SecProbe A may be used only by authorized users and only against assets, applications, networks, and repositories the customer is permitted to assess. Unauthorized scanning or testing is prohibited."],
    ["2. Accounts and access","Users must protect credentials, use assigned accounts, and promptly report suspected compromise. Administrators are responsible for role assignments and removal of access when it is no longer required."],
    ["3. Security testing","Some assessments may affect system availability or generate network traffic. Customers are responsible for approving scan scope, timing, credentials, and testing methods before execution."],
    ["4. Customer data","Customers retain responsibility for data submitted to the service and for ensuring that its collection and processing are lawful. SecProbe A may process that data only to provide and secure the contracted service."],
    ["5. Platform availability","Maintenance, security response, and dependencies may affect availability. Production service levels, support commitments, and remedies must be defined in the applicable customer agreement."],
    ["6. Intellectual property","The SecProbe A platform, interface, documentation, and related software remain the property of their respective owner. Customers retain ownership of their systems, data, and reports as defined by contract."],
    ["7. Prohibited conduct","Users must not bypass access controls, interfere with the service, introduce malicious code, test unapproved targets, or use findings to compromise third-party systems."],
    ["8. Suspension and termination","Access may be suspended to address security threats, unlawful activity, material breach, or risk to the service. Data handling following termination must follow the customer agreement and applicable law."],
    ["9. Final legal terms","The production owner must add the contracting entity, governing law, warranty terms, liability limits, dispute process, and contact details before these terms are approved for launch."],
  ];
  const sections = type === "Privacy Policy" ? privacy : terms;
  return <div className="legal-page"><div className="legal-header"><Logo/><div className="eyebrow">SECPROBE A LEGAL</div><div className="page-title">{type}</div><p>{type === "Privacy Policy" ? "How SecProbe A processes and protects information used by the security platform." : "Conditions governing authorized access to and use of the SecProbe A security platform."}</p><span>STATUS: PRE-LAUNCH REVIEW REQUIRED</span></div><div className="legal-document"><div className="legal-notice"><strong>Not approved for production use</strong><p>Legal entity details, an official contact, governing jurisdiction, subprocessors, and the production effective date must be supplied and reviewed before launch.</p></div>{sections.map(([title,copy])=><section key={title}><div>{title}</div><p>{copy}</p></section>)}</div></div>;
}

function PageSpatialDiagram({ active, mode }: { active: string; mode: string }) {
  const seed = Array.from(active).reduce((total,character,index)=>total+character.charCodeAt(0)*(index+3),0);
  const nodes = Array.from({length:6},(_,index)=>({
    x: 125 + ((seed * (index + 5) * 17) % 470),
    y: 35 + ((seed * (index + 7) * 11) % 140),
  }));
  const core = mode==="surface" ? <g className="diagram-surface-core"><path d="m286 118 74-38 76 39-75 39z"/><path d="m301 92 59-30 61 31-60 31z"/><path d="m317 68 43-22 45 23-44 23z"/><path d="M360 46v-18"/></g>
    : mode==="scan" ? <g className="diagram-scan-core"><path d="m306 55 64-25 55 31-65 26z"/><path d="m306 55 54 32v69l-54-32z"/><path d="m360 87 65-26v69l-65 26z"/><path className="diagram-sweep" d="m306 88 54 32 65-26"/></g>
    : mode==="code" ? <g className="diagram-code-core"><rect x="331" y="38" width="59" height="30"/><rect x="271" y="99" width="54" height="29"/><rect x="334" y="99" width="54" height="29"/><rect x="397" y="99" width="54" height="29"/><path d="M360 68v16M298 84h126M298 84v15M361 84v15M424 84v15"/></g>
    : mode==="intel" ? <g className="diagram-intel-core"><circle cx="360" cy="102" r="64"/><circle cx="360" cy="102" r="42"/><circle cx="360" cy="102" r="19"/><path d="M360 38v128M296 102h128M315 57l90 90M405 57l-90 90"/></g>
    : mode==="response" ? <g className="diagram-response-core"><path d="m250 102 42-28 42 28-42 28zM335 102l42-28 42 28-42 28zM420 102l42-28 42 28-42 28z"/><path d="M334 102h1M419 102h1"/></g>
    : mode==="monitor" ? <g className="diagram-monitor-core"><path d="M225 105h48l17-43 28 87 31-105 30 83 19-48 24 52 19-26h54"/><path d="M225 156h270M225 52h270"/></g>
    : mode==="report" ? <g className="diagram-report-core"><path d="M287 56h101l32 31v82H287z"/><path d="M388 56v31h32M306 108h91M306 126h91M306 144h64"/><path d="m310 42 96 1 30 29" opacity=".45"/><path d="m326 29 94 1 27 28" opacity=".25"/></g>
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
  const discovery = ["Dashboard","Assets","Attack Surface","Attack Paths","Asset Detail","Attack Path Detail","Exposure Detail"];
  const scanning = ["New Scan","Scans","Nuclei Scanner","Scan Detail"];
  const code = ["GitHub Repositories","Repository Scans","Code Findings","Secrets","SAST","DAST","SCA / Dependencies"];
  const intelligence = ["CVE Intelligence","Threat Intelligence","AI Security Analyst","Finding Detail","Findings"];
  const response = ["Remediation","SLA & Risk","Exceptions","Security Cases","Security Operations"];
  const monitoring = ["Continuous Monitoring","Security Baselines"];
  const reporting = ["Reports","Notifications","Settings"];
  const config = discovery.includes(active)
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
    : {mode:"system",eyebrow:"SECPROBE A SPATIAL CORE",title:"Security intelligence model",layers:["Signal","Context","Risk","Action"]};
  return <section className={`page-spatial-signature spatial-${config.mode}`}>
    <div className="page-spatial-copy"><span>{config.eyebrow}</span><strong>{config.title}</strong><small>Context model for {active}</small></div>
    <PageSpatialDiagram active={active} mode={config.mode}/>
    <div className="page-spatial-legend">{config.layers.map((layer,index)=><div key={layer}><i className={`spatial-dot-${index+1}`}/><span>{layer}</span><b>0{index+1}</b></div>)}</div>
  </section>;
}

export default function App() {
  const currentRoute = () => {
    if (window.location.hash === "#/privacy") return "Privacy Policy";
    if (window.location.hash === "#/terms") return "Terms and Conditions";
    return new URLSearchParams(window.location.search).get("page") || "Dashboard";
  };
  const [active, setActive] = useState(currentRoute);
  const [menuOpen, setMenuOpen] = useState(false);
  useEffect(() => {
    const handleRoute = () => setActive(currentRoute());
    window.addEventListener("hashchange", handleRoute);
    return () => window.removeEventListener("hashchange", handleRoute);
  }, []);
  const content = useMemo(() => {
    if (active === "Dashboard") return <Dashboard navigate={setActive}/>;
    if (active === "Findings") return <FindingsPage navigate={setActive}/>;
    if (active === "New Scan") return <NewScanPage navigate={setActive}/>;
    if (active === "Scans") return <ScansPage navigate={setActive}/>;
    if (active === "Nuclei Scanner") return <NucleiScannerPage/>;
    if (active === "Attack Surface") return <AttackSurfacePage navigate={setActive}/>;
    if (active === "Attack Paths") return <AttackPathsPage navigate={setActive}/>;
    if (active === "Asset Detail") return <AssetDetailPage navigate={setActive}/>;
    if (active === "Finding Detail") return <FindingDetailPage navigate={setActive}/>;
    if (active === "Scan Detail") return <ScanDetailPage navigate={setActive}/>;
    if (active === "Attack Path Detail") return <AttackPathDetailPage navigate={setActive}/>;
    if (active === "Exposure Detail") return <ExposureAssetDetailPage navigate={setActive}/>;
    if (active === "SAST") return <SASTPage/>;
    if (active === "DAST") return <DASTPage/>;
    if (active === "SCA / Dependencies") return <SCAPage/>;
    if (active === "GitHub Repositories") return <GitHubRepositoriesPage navigate={setActive}/>;
    if (active === "Repository Scans") return <RepositoryScansPage navigate={setActive}/>;
    if (active === "Code Findings") return <CodeFindingsPage navigate={setActive}/>;
    if (active === "Secrets") return <SecretsPage/>;
    if (active === "CVE Intelligence") return <CVEIntelligencePage/>;
    if (active === "Threat Intelligence") return <ThreatIntelligencePhase2Page/>;
    if (active === "AI Security Analyst") return <AISecurityAnalystPhase2Page/>;
    if (active === "Remediation") return <RemediationPhasePage navigate={setActive}/>;
    if (active === "SLA & Risk") return <SLARiskPhasePage/>;
    if (active === "Exceptions") return <ExceptionsPhasePage/>;
    if (active === "Security Cases") return <CasesPhasePage/>;
    if (active === "Security Operations") return <SecurityOperationsPhasePage navigate={setActive}/>;
    if (active === "Continuous Monitoring") return <MonitoringPhasePage/>;
    if (active === "Security Baselines") return <BaselinesPhasePage navigate={setActive}/>;
    if (active === "Reports") return <ReportsPhasePage/>;
    if (active === "Settings") return <SettingsPhasePage/>;
    if (active === "Notifications") return <NotificationCenterPage navigate={setActive}/>;
    if (active === "Privacy Policy" || active === "Terms and Conditions") return <LegalPage type={active}/>;
    return <ModulePage name={active}/>;
  }, [active]);
  const navigate = (name: string) => {
    if (name === "Privacy Policy") window.location.hash = "/privacy";
    else if (name === "Terms and Conditions") window.location.hash = "/terms";
    else if (window.location.hash) history.replaceState(null, "", window.location.pathname + window.location.search);
    setActive(name);
    setMenuOpen(false);
  };
  const isCoreWorkspace = ["Dashboard","New Scan","Nuclei Scanner","Attack Surface","Attack Paths","Scans","Findings","Asset Detail","Finding Detail","Scan Detail","Attack Path Detail","Exposure Detail"].includes(active);
  const isAnalysisWorkspace = ["SAST","DAST","SCA / Dependencies","CVE Intelligence","Threat Intelligence","AI Security Analyst"].includes(active);
  const isCodeWorkspace = ["GitHub Repositories","Repository Scans","Code Findings","Secrets"].includes(active);
  const isOperationsWorkspace = ["Remediation","SLA & Risk","Exceptions","Security Cases","Security Operations","Continuous Monitoring","Security Baselines","Reports","Settings","Notifications"].includes(active);
  return <div className={`app-shell ${isCoreWorkspace ? "core-workspace-mode" : ""} ${isAnalysisWorkspace ? "analysis-workspace-mode" : ""} ${isCodeWorkspace ? "code-workspace-mode" : ""} ${isOperationsWorkspace ? "operations-workspace-mode" : ""} ${active === "Attack Paths" ? "attack-path-mode" : ""}`}><Sidebar active={active} setActive={navigate} open={menuOpen}/><div className="app-main"><Topbar active={active} toggleMenu={() => setMenuOpen(!menuOpen)} openNotifications={()=>navigate("Notifications")}/><main className="content">{content}<PageSpatialSignature active={active}/></main></div></div>;
}
