export const appRoutes = [
  { path: "/dashboard", name: "Dashboard" },
  { path: "/attack-surface", name: "Attack Surface" },
  { path: "/threat-map", name: "Threat Map" },
  { path: "/attack-paths", name: "Attack Paths" },
  { path: "/new-scan", name: "New Scan" },
  { path: "/scan-orbit", name: "Scan Orbit" },
  { path: "/workflows", name: "Workflows" },
  { path: "/api-scan", name: "API Scan" },
  { path: "/sast-scan", name: "SAST Scan" },
  { path: "/scans", name: "Scans" },
  { path: "/nuclei-scanner", name: "Nuclei Scanner" },
  { path: "/findings", name: "Findings" },
  { path: "/ai-security-analyst", name: "AI Security Analyst" },
  { path: "/secure-terminal", name: "Secure Terminal" },
  { path: "/compliance", name: "Compliance" },
  { path: "/reports", name: "Reports" },
  { path: "/settings", name: "Settings" },
  { path: "/privacy", name: "Privacy Policy" },
  { path: "/terms", name: "Terms and Conditions" },
  { path: "/asset-detail", name: "Asset Detail" },
  { path: "/finding-detail", name: "Finding Detail" },
  { path: "/scan-detail", name: "Scan Detail" },
  { path: "/attack-path-detail", name: "Attack Path Detail" },
  { path: "/exposure-detail", name: "Exposure Detail" },
  { path: "/sast", name: "SAST" },
  { path: "/dast", name: "DAST" },
  { path: "/sca-dependencies", name: "SCA / Dependencies" },
  { path: "/github-repositories", name: "GitHub Repositories" },
  { path: "/repository-scans", name: "Repository Scans" },
  { path: "/code-findings", name: "Code Findings" },
  { path: "/secrets", name: "Secrets" },
  { path: "/cve-intelligence", name: "CVE Intelligence" },
  { path: "/threat-intelligence", name: "Threat Intelligence" },
  { path: "/remediation", name: "Remediation" },
  { path: "/sla-risk", name: "SLA & Risk" },
  { path: "/exceptions", name: "Exceptions" },
  { path: "/security-cases", name: "Security Cases" },
  { path: "/security-operations", name: "Security Operations" },
  { path: "/continuous-monitoring", name: "Continuous Monitoring" },
  { path: "/security-baselines", name: "Security Baselines" },
  { path: "/notifications", name: "Notifications" },
] as const;

export type AppPageName = (typeof appRoutes)[number]["name"];

const routeByName = new Map<string, string>(
  appRoutes.map(({ name, path }) => [name, path]),
);
const legacyPageAliases = new Map<string, AppPageName>([
  ["Assets", "Attack Surface"],
]);

export function pathForPage(name: string): string | undefined {
  return routeByName.get(legacyPageAliases.get(name) ?? name);
}

export function pageForLocation(
  pathname: string,
  hash: string,
  search: string,
): AppPageName | null {
  if (hash === "#/privacy") return "Privacy Policy";
  if (hash === "#/terms") return "Terms and Conditions";

  const normalizedPath = pathname.replace(/\/+$/, "") || "/";
  if (normalizedPath === "/") {
    const legacyPage = new URLSearchParams(search).get("page");
    if (!legacyPage) return "Dashboard";
    return appRoutes.find(route => route.name === legacyPage)?.name
      ?? legacyPageAliases.get(legacyPage)
      ?? null;
  }

  return appRoutes.find(route => route.path === normalizedPath)?.name ?? null;
}
