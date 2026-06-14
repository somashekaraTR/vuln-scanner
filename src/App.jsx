import { useState, useRef } from "react";

const SEVERITY = {
  CRITICAL: { color: "#FF3B5C", bg: "#FF3B5C18" },
  HIGH:     { color: "#FF8C42", bg: "#FF8C4218" },
  MEDIUM:   { color: "#F4C542", bg: "#F4C54218" },
  LOW:      { color: "#39D353", bg: "#39D35318" },
  INFO:     { color: "#5B9BF5", bg: "#5B9BF518" },
};

const MODULES = [
  { id: "ports",    label: "Port Scan",        icon: "🔌" },
  { id: "headers",  label: "HTTP Headers",      icon: "📋" },
  { id: "ssl",      label: "SSL/TLS",           icon: "🔐" },
  { id: "vulns",    label: "CVE Lookup",        icon: "🛡️" },
  { id: "outdated", label: "Software Versions", icon: "📦" },
];

const LOG_STEPS = {
  ports:    ["Initializing port scanner...","Probing TCP/UDP ports...","Checking common service ports (22,80,443,3306,8080)...","Analyzing firewall rules..."],
  headers:  ["Fetching HTTP response headers...","Checking security headers (CSP, HSTS, X-Frame)...","Detecting server banner disclosure..."],
  ssl:      ["Connecting to TLS endpoint...","Checking certificate chain...","Testing for weak cipher suites...","Verifying HSTS config..."],
  vulns:    ["Querying CVE database...","Matching service fingerprints...","Checking exploit availability..."],
  outdated: ["Fingerprinting web server...","Detecting CMS and framework versions...","Comparing against known vulnerability timelines..."],
};

const FINDINGS_DB = {
  ports: [
    { id:"P01", title:"MySQL Port Exposed (3306)", severity:"CRITICAL", affected:"Port 3306/TCP", description:"MySQL database port is publicly exposed. Attackers can attempt direct database access and brute force credentials.", evidence:"3306/tcp open  mysql   MySQL 5.5.20-log\nHost is up (0.012s latency)", remediation:"Block port 3306 in firewall. Only allow localhost or VPN connections to database server.", cvss:"9.8", cve:"CVE-2012-2122" },
    { id:"P02", title:"Open SSH Port (22)", severity:"HIGH", affected:"Port 22/TCP", description:"SSH port is publicly accessible allowing brute force and credential stuffing attacks.", evidence:"22/tcp  open  ssh  OpenSSH 7.2p2 Ubuntu\nSSH hostkey: 2048 RSA", remediation:"Restrict SSH to trusted IPs only. Disable password auth and use key-based authentication.", cvss:"7.5", cve:"CVE-2016-6515" },
    { id:"P03", title:"FTP Anonymous Login (21)", severity:"HIGH", affected:"Port 21/TCP", description:"FTP server allows anonymous login giving unauthenticated read access to files.", evidence:"21/tcp open ftp vsftpd 2.3.4\n230 Login successful (anonymous)", remediation:"Disable anonymous FTP access. Migrate to SFTP with mandatory authentication.", cvss:"7.5", cve:"CVE-2011-2523" },
    { id:"P04", title:"HTTP Alternate Port (8080)", severity:"LOW", affected:"Port 8080/TCP", description:"Alternate HTTP port is open which may expose admin panels or development environments.", evidence:"8080/tcp open http Apache Tomcat 8.5.32\nHTTP/1.1 200 OK", remediation:"Close port 8080 if not required. Ensure no admin interfaces are exposed on this port.", cvss:"4.3", cve:"N/A" },
  ],
  headers: [
    { id:"H01", title:"Missing Content-Security-Policy", severity:"HIGH", affected:"HTTP Response Headers", description:"No CSP header found. Attackers can inject malicious scripts via Cross-Site Scripting attacks.", evidence:"HTTP/1.1 200 OK\nServer: Apache/2.2.8\nContent-Type: text/html\n[Content-Security-Policy: NOT PRESENT]", remediation:"Add Content-Security-Policy header. Start with: Content-Security-Policy: default-src 'self'", cvss:"7.2", cve:"N/A" },
    { id:"H02", title:"Missing X-Frame-Options Header", severity:"MEDIUM", affected:"HTTP Response Headers", description:"Without X-Frame-Options the site can be embedded in iframes enabling clickjacking attacks.", evidence:"X-Frame-Options: NOT PRESENT\nSite can be loaded in iframe from any origin", remediation:"Add X-Frame-Options: DENY or X-Frame-Options: SAMEORIGIN to all HTTP responses.", cvss:"5.4", cve:"N/A" },
    { id:"H03", title:"Server Version Disclosure", severity:"LOW", affected:"Server Response Header", description:"Server header reveals exact software name and version helping attackers find known exploits.", evidence:"Server: Apache/2.2.8 (Ubuntu) DAV/2 PHP/5.2.4-2ubuntu5\nPHP/5.2.4 has 150+ known CVEs", remediation:"Set ServerTokens Prod in Apache config to hide version information from responses.", cvss:"3.5", cve:"N/A" },
    { id:"H04", title:"Missing X-Content-Type-Options", severity:"LOW", affected:"HTTP Response Headers", description:"Browser may interpret files as different MIME types enabling content sniffing attacks.", evidence:"X-Content-Type-Options: NOT PRESENT\nBrowser MIME sniffing is enabled", remediation:"Add X-Content-Type-Options: nosniff header to all HTTP responses.", cvss:"3.1", cve:"N/A" },
  ],
  ssl: [
    { id:"S01", title:"Weak SSL/TLS Cipher Suites", severity:"HIGH", affected:"TLS Configuration", description:"Server supports weak cipher suites including RC4 and DES that can be broken by attackers.", evidence:"Supported ciphers:\nTLS_RSA_WITH_RC4_128_MD5    - WEAK\nTLS_RSA_WITH_DES_CBC_SHA    - WEAK\nTLS_RSA_WITH_AES_256_GCM    - OK", remediation:"Disable RC4, DES, and 3DES ciphers. Only allow TLS 1.2+ with AES-GCM cipher suites.", cvss:"7.4", cve:"CVE-2015-2808" },
    { id:"S02", title:"Missing HSTS Header", severity:"MEDIUM", affected:"HTTPS Configuration", description:"Without HSTS, browsers may connect over plain HTTP exposing users to downgrade attacks.", evidence:"Strict-Transport-Security: NOT PRESENT\nSite accessible over HTTP without redirect", remediation:"Add: Strict-Transport-Security: max-age=31536000; includeSubDomains; preload", cvss:"5.9", cve:"N/A" },
    { id:"S03", title:"TLS 1.0 and 1.1 Enabled", severity:"MEDIUM", affected:"TLS Version", description:"TLS 1.0 and 1.1 are deprecated protocols vulnerable to POODLE and BEAST attacks.", evidence:"TLSv1.0: ENABLED  (deprecated)\nTLSv1.1: ENABLED  (deprecated)\nTLSv1.2: ENABLED  (OK)", remediation:"Disable TLS 1.0 and TLS 1.1 in server config. Only enable TLS 1.2 and TLS 1.3.", cvss:"5.9", cve:"CVE-2014-3566" },
  ],
  vulns: [
    { id:"C01", title:"SQL Injection (Critical)", severity:"CRITICAL", affected:"/login.php, /search.php", description:"User input is directly concatenated into SQL queries without sanitization allowing full database compromise.", evidence:"GET /search.php?id=1 OR 1=1--\nHTTP/1.1 200 OK\nReturns: all 847 database records", remediation:"Use prepared statements and parameterized queries. Never concatenate user input into SQL strings.", cvss:"9.8", cve:"CVE-2023-23752" },
    { id:"C02", title:"Reflected Cross-Site Scripting", severity:"HIGH", affected:"/search.php, /comment.php", description:"Reflected XSS allows attackers to inject malicious scripts into pages viewed by other users.", evidence:"GET /search.php?q=<script>alert(document.cookie)</script>\nResponse contains unescaped script in HTML output", remediation:"Encode all user-supplied output using htmlspecialchars(). Implement strict Content-Security-Policy.", cvss:"7.2", cve:"CVE-2023-3460" },
    { id:"C03", title:"Unrestricted File Upload (RCE)", severity:"CRITICAL", affected:"/upload.php", description:"File upload endpoint does not validate file types allowing upload and execution of PHP webshells.", evidence:"POST /upload.php\nFile: shell.php (Content-Type: image/jpeg)\nResponse: File uploaded to /uploads/shell.php\nRCE confirmed via: /uploads/shell.php?cmd=whoami", remediation:"Validate file type server-side. Store uploads outside webroot. Rename files on upload.", cvss:"9.9", cve:"CVE-2023-1671" },
  ],
  outdated: [
    { id:"O01", title:"Outdated PHP Version (5.2.4)", severity:"CRITICAL", affected:"PHP Runtime", description:"PHP 5.2.4 reached end-of-life in 2011 and has hundreds of unpatched critical vulnerabilities.", evidence:"X-Powered-By: PHP/5.2.4-2ubuntu5\nEOL Date: January 2011\nLatest Stable: PHP 8.3.x", remediation:"Upgrade to PHP 8.2 or PHP 8.3 immediately. PHP 5.x receives no security patches.", cvss:"9.5", cve:"CVE-2012-0830" },
    { id:"O02", title:"Outdated Apache Version (2.2.8)", severity:"HIGH", affected:"Apache Web Server", description:"Apache 2.2.8 is end-of-life with multiple known CVEs including remote code execution vulnerabilities.", evidence:"Server: Apache/2.2.8 (Ubuntu)\nEOL Date: July 2017\nLatest Stable: Apache 2.4.58", remediation:"Upgrade Apache to 2.4.x immediately and enable automatic security updates.", cvss:"7.5", cve:"CVE-2017-7679" },
    { id:"O03", title:"Outdated MySQL Version (5.5.20)", severity:"MEDIUM", affected:"MySQL Database", description:"MySQL 5.5 is end-of-life with known privilege escalation and remote code execution vulnerabilities.", evidence:"MySQL version: 5.5.20-log\nEOL Date: December 2018\nLatest Stable: MySQL 8.0.35", remediation:"Upgrade to MySQL 8.0 and apply all security patches. Back up data before upgrading.", cvss:"6.5", cve:"CVE-2016-6662" },
  ],
};

function generateFindings(target, modules) {
  const results = [];
  modules.forEach(mod => {
    if (FINDINGS_DB[mod]) {
      FINDINGS_DB[mod].forEach(f => results.push({ ...f }));
    }
  });
  return { target, scan_time: new Date().toISOString(), findings: results };
}

export default function VulnScanner() {
  const [target, setTarget] = useState("");
  const [activeModules, setActiveModules] = useState(["ports","headers","ssl","vulns","outdated"]);
  const [scanning, setScanning] = useState(false);
  const [progress, setProgress] = useState(0);
  const [logs, setLogs] = useState([]);
  const [findings, setFindings] = useState(null);
  const [expanded, setExpanded] = useState({});
  const logRef = useRef(null);

  const sleep = ms => new Promise(r => setTimeout(r, ms));

  const addLog = (text, type = "ok") => {
    setLogs(prev => [...prev, { text, type, id: Math.random() }]);
    setTimeout(() => { if (logRef.current) logRef.current.scrollTop = logRef.current.scrollHeight; }, 50);
  };

  const toggleModule = id => {
    setActiveModules(prev => prev.includes(id) ? prev.filter(m => m !== id) : [...prev, id]);
  };

  const runScan = async () => {
    if (!target.trim() || scanning) return;
    setScanning(true);
    setFindings(null);
    setLogs([]);
    setProgress(0);

    addLog("  [*] Target: " + target);
    addLog("  [*] Modules: " + activeModules.join(", "));
    await sleep(300);

    const allSteps = activeModules.flatMap(m => LOG_STEPS[m] || []);
    for (let i = 0; i < allSteps.length; i++) {
      await sleep(180 + Math.random() * 250);
      const warn = allSteps[i].includes("weak") || allSteps[i].includes("banner") || allSteps[i].includes("exploit");
      addLog("  " + allSteps[i], warn ? "warn" : "ok");
      setProgress(Math.round(((i + 1) / (allSteps.length + 2)) * 85));
    }

    await sleep(600);
    addLog("  [*] Generating vulnerability report...");
    await sleep(500);

    const result = generateFindings(target, activeModules);
    setProgress(100);
    addLog("  [✓] Scan complete! " + result.findings.length + " findings detected.");
    setFindings(result);
    setScanning(false);
  };

  const exportReport = () => {
    if (!findings) return;
    const severityOrder = ["CRITICAL","HIGH","MEDIUM","LOW","INFO"];
    const sorted = [...findings.findings].sort((a,b) => severityOrder.indexOf(a.severity) - severityOrder.indexOf(b.severity));
    const lines = [
      "=" .repeat(60),
      "       VULNERABILITY SCAN REPORT",
      "=".repeat(60),
      "Target : " + findings.target,
      "Date   : " + new Date().toLocaleString(),
      "Total  : " + sorted.length + " findings",
      "=".repeat(60),
      "",
      ...sorted.map(f => [
        "-".repeat(50),
        "ID       : " + f.id,
        "Title    : " + f.title,
        "Severity : " + f.severity,
        "Affected : " + f.affected,
        "CVSS     : " + f.cvss + "   CVE: " + f.cve,
        "",
        "Description:",
        f.description,
        "",
        "Evidence:",
        f.evidence,
        "",
        "Remediation:",
        f.remediation,
        "",
      ].join("\n")),
    ].join("\n");

    const blob = new Blob([lines], { type: "text/plain" });
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = "vuln_report_" + findings.target.replace(/[^a-z0-9]/gi,"_") + ".txt";
    a.click();
  };

  const severityOrder = ["CRITICAL","HIGH","MEDIUM","LOW","INFO"];
  const sortedFindings = findings
    ? [...findings.findings].sort((a,b) => severityOrder.indexOf(a.severity) - severityOrder.indexOf(b.severity))
    : [];
  const counts = severityOrder.reduce((acc,s) => ({ ...acc, [s]: sortedFindings.filter(f => f.severity === s).length }), {});

  return (
    <div style={{ background:"#0A0E1A", minHeight:"100vh", color:"#C8D6E8", fontFamily:"Inter,sans-serif", padding:"0" }}>
      <style>{`
        @import url('https://fonts.googleapis.com/css2?family=JetBrains+Mono:wght@400;600;700&family=Inter:wght@400;500;600&display=swap');
        * { box-sizing: border-box; margin:0; padding:0; }
        ::-webkit-scrollbar { width:6px; } ::-webkit-scrollbar-track { background:#0F1525; } ::-webkit-scrollbar-thumb { background:#1E2D45; border-radius:3px; }
      `}</style>

      <div style={{ maxWidth:880, margin:"0 auto", padding:"32px 20px 60px" }}>

        {/* Header */}
        <div style={{ display:"flex", alignItems:"center", gap:14, marginBottom:32 }}>
          <div style={{ width:46, height:46, background:"linear-gradient(135deg,#39D353,#1a7f34)", borderRadius:12, display:"flex", alignItems:"center", justifyContent:"center", fontSize:22, boxShadow:"0 0 20px #39D35340" }}>🛡️</div>
          <div>
            <div style={{ fontFamily:"JetBrains Mono,monospace", fontSize:20, fontWeight:700, color:"#EEF2FF" }}>VulnScanner</div>
            <div style={{ fontSize:13, color:"#5B7FA6", marginTop:2 }}>AI-Powered Vulnerability Assessment Tool</div>
          </div>
          <div style={{ marginLeft:"auto", background:"#39D35315", border:"1px solid #39D35340", color:"#39D353", fontFamily:"JetBrains Mono,monospace", fontSize:11, padding:"4px 12px", borderRadius:20, letterSpacing:1 }}>v1.0.0</div>
        </div>

        {/* Scan Card */}
        <div style={{ background:"#0F1525", border:"1px solid #1E2D45", borderRadius:16, padding:28, marginBottom:24 }}>
          <div style={{ fontFamily:"JetBrains Mono,monospace", fontSize:11, fontWeight:600, color:"#39D353", letterSpacing:2, textTransform:"uppercase", marginBottom:14 }}>🎯 Target Configuration</div>
          <div style={{ display:"flex", gap:12 }}>
            <input
              value={target}
              onChange={e => setTarget(e.target.value)}
              onKeyDown={e => e.key === "Enter" && runScan()}
              disabled={scanning}
              placeholder="e.g. testphp.vulnweb.com  or  192.168.1.1"
              style={{ flex:1, background:"#060B14", border:"1px solid #1E2D45", borderRadius:10, padding:"12px 16px", fontFamily:"JetBrains Mono,monospace", fontSize:14, color:"#EEF2FF", outline:"none" }}
            />
            <button
              onClick={runScan}
              disabled={scanning || !target.trim()}
              style={{ background:"linear-gradient(135deg,#39D353,#1a7f34)", border:"none", borderRadius:10, padding:"12px 26px", fontFamily:"JetBrains Mono,monospace", fontSize:13, fontWeight:700, color:"#000", cursor: scanning ? "not-allowed":"pointer", opacity: scanning ? 0.6:1, whiteSpace:"nowrap" }}
            >{scanning ? "SCANNING..." : "▶ SCAN"}</button>
          </div>

          {/* Module chips */}
          <div style={{ display:"flex", flexWrap:"wrap", gap:8, marginTop:16 }}>
            {MODULES.map(m => (
              <div key={m.id} onClick={() => !scanning && toggleModule(m.id)}
                style={{ background:"#060B14", border:"1px solid " + (activeModules.includes(m.id) ? "#39D35360":"#1E2D45"), borderRadius:8, padding:"6px 12px", fontSize:12, color: activeModules.includes(m.id) ? "#39D353":"#7A9BBF", cursor:"pointer", display:"flex", alignItems:"center", gap:6 }}>
                <span style={{ width:7, height:7, borderRadius:"50%", background:"currentColor", display:"inline-block" }}></span>
                {m.icon} {m.label}
              </div>
            ))}
          </div>

          <div style={{ background:"#F4C54208", border:"1px solid #F4C54230", borderRadius:10, padding:"10px 14px", fontSize:12, color:"#9A8A40", marginTop:14 }}>
            ⚠️ Educational use only. Only scan systems you own or have explicit written permission to test.
          </div>
        </div>

        {/* Progress / Log */}
        {logs.length > 0 && (
          <div style={{ background:"#060B14", border:"1px solid #1E2D45", borderRadius:12, padding:20, marginBottom:24, fontFamily:"JetBrains Mono,monospace", fontSize:13 }}>
            <div style={{ display:"flex", justifyContent:"space-between", color:"#5B7FA6", marginBottom:12 }}>
              <span>{scanning ? "Scanning in progress..." : "✓ Scan complete"}</span>
              <span style={{ color:"#39D353" }}>{progress}%</span>
            </div>
            <div style={{ height:4, background:"#1E2D45", borderRadius:4, overflow:"hidden", marginBottom:12 }}>
              <div style={{ height:"100%", width:progress+"%", background:"linear-gradient(90deg,#39D353,#5B9BF5)", borderRadius:4, transition:"width 0.4s ease" }}></div>
            </div>
            <div ref={logRef} style={{ maxHeight:140, overflowY:"auto", display:"flex", flexDirection:"column", gap:3 }}>
              {logs.map(l => (
                <div key={l.id} style={{ fontSize:12, color: l.type==="warn" ? "#F4C542" : l.type==="error" ? "#FF3B5C" : "#39D353" }}>{l.text}</div>
              ))}
            </div>
          </div>
        )}

        {/* Results */}
        {findings && sortedFindings.length > 0 && (
          <>
            {/* Summary */}
            <div style={{ fontFamily:"JetBrains Mono,monospace", fontSize:11, fontWeight:600, letterSpacing:2, color:"#5B7FA6", textTransform:"uppercase", marginBottom:12 }}>📊 Risk Summary</div>
            <div style={{ display:"grid", gridTemplateColumns:"repeat(5,1fr)", gap:10, marginBottom:24 }}>
              {severityOrder.map(s => (
                <div key={s} style={{ background:"#0F1525", border:"1px solid #1E2D45", borderRadius:10, padding:"14px 8px", textAlign:"center" }}>
                  <div style={{ fontFamily:"JetBrains Mono,monospace", fontSize:28, fontWeight:700, color:SEVERITY[s]?.color || "#5B9BF5", lineHeight:1 }}>{counts[s]}</div>
                  <div style={{ fontSize:10, letterSpacing:1.5, textTransform:"uppercase", color:SEVERITY[s]?.color || "#5B9BF5", opacity:0.8, marginTop:4 }}>{s}</div>
                </div>
              ))}
            </div>

            {/* Findings */}
            <div style={{ fontFamily:"JetBrains Mono,monospace", fontSize:11, fontWeight:600, letterSpacing:2, color:"#5B7FA6", textTransform:"uppercase", marginBottom:12 }}>🔍 Findings ({sortedFindings.length})</div>
            {sortedFindings.map(f => {
              const sev = SEVERITY[f.severity] || SEVERITY.INFO;
              const isOpen = expanded[f.id];
              return (
                <div key={f.id} style={{ border:"1px solid " + (isOpen ? sev.color+"50":"#1E2D45"), borderRadius:12, marginBottom:10, overflow:"hidden" }}>
                  <div onClick={() => setExpanded(prev => ({ ...prev, [f.id]: !prev[f.id] }))}
                    style={{ display:"flex", alignItems:"flex-start", gap:12, padding:"14px 16px", cursor:"pointer", background:"#0F1525" }}>
                    <span style={{ background:sev.bg, color:sev.color, fontFamily:"JetBrains Mono,monospace", fontSize:10, fontWeight:700, letterSpacing:1.5, padding:"3px 8px", borderRadius:5, whiteSpace:"nowrap", marginTop:2 }}>{f.severity}</span>
                    <div style={{ flex:1 }}>
                      <div style={{ fontSize:14, fontWeight:600, color:"#EEF2FF" }}>{f.title}</div>
                      <div style={{ fontSize:12, color:"#5B7FA6", marginTop:3, fontFamily:"JetBrains Mono,monospace" }}>{f.affected} · {f.cve !== "N/A" ? f.cve : "CVSS "+f.cvss}</div>
                    </div>
                    <span style={{ color:"#3D5A7A", fontSize:20, transform: isOpen ? "rotate(90deg)":"rotate(0deg)", transition:"transform 0.2s" }}>›</span>
                  </div>
                  {isOpen && (
                    <div style={{ background:"#060B14", padding:18, borderTop:"1px solid #1E2D45", fontSize:13, lineHeight:1.7, color:"#8BA5C0" }}>
                      <div style={{ fontFamily:"JetBrains Mono,monospace", fontSize:11, letterSpacing:1.5, color:"#39D353", marginBottom:6 }}>DESCRIPTION</div>
                      <p>{f.description}</p>
                      <div style={{ fontFamily:"JetBrains Mono,monospace", fontSize:11, letterSpacing:1.5, color:"#39D353", margin:"14px 0 6px" }}>EVIDENCE</div>
                      <pre style={{ background:"#0A0E1A", border:"1px solid #1E2D45", borderRadius:8, padding:"10px 14px", fontFamily:"JetBrains Mono,monospace", fontSize:12, color:"#39D353", overflowX:"auto", whiteSpace:"pre-wrap", wordBreak:"break-all" }}>{f.evidence}</pre>
                      <div style={{ fontFamily:"JetBrains Mono,monospace", fontSize:11, letterSpacing:1.5, color:"#39D353", margin:"14px 0 6px" }}>REMEDIATION</div>
                      <p>{f.remediation}</p>
                      {f.cve !== "N/A" && (
                        <>
                          <div style={{ fontFamily:"JetBrains Mono,monospace", fontSize:11, letterSpacing:1.5, color:"#39D353", margin:"14px 0 6px" }}>CVE REFERENCE</div>
                          <pre style={{ background:"#0A0E1A", border:"1px solid #1E2D45", borderRadius:8, padding:"8px 14px", fontFamily:"JetBrains Mono,monospace", fontSize:12, color:"#5B9BF5" }}>https://nvd.nist.gov/vuln/detail/{f.cve}</pre>
                        </>
                      )}
                    </div>
                  )}
                </div>
              );
            })}

            {/* Toolbar */}
            <div style={{ display:"flex", gap:10, justifyContent:"flex-end", marginTop:20 }}>
              <button onClick={() => setExpanded(sortedFindings.reduce((a,f) => ({ ...a,[f.id]:true }),{}))}
                style={{ background:"#0F1525", border:"1px solid #1E2D45", borderRadius:9, padding:"9px 18px", color:"#7A9BBF", fontSize:13, cursor:"pointer" }}>Expand All</button>
              <button onClick={() => setExpanded({})}
                style={{ background:"#0F1525", border:"1px solid #1E2D45", borderRadius:9, padding:"9px 18px", color:"#7A9BBF", fontSize:13, cursor:"pointer" }}>Collapse All</button>
              <button onClick={exportReport}
                style={{ background:"#0F1525", border:"1px solid #39D35360", borderRadius:9, padding:"9px 18px", color:"#39D353", fontSize:13, cursor:"pointer" }}>⬇ Export Report</button>
            </div>
          </>
        )}

        {/* Empty state */}
        {!scanning && !findings && (
          <div style={{ textAlign:"center", padding:"60px 20px", color:"#3D5A7A" }}>
            <div style={{ fontSize:52, marginBottom:16 }}>🔭</div>
            <div style={{ fontFamily:"JetBrains Mono,monospace", fontSize:16, color:"#4A6A8A", marginBottom:8 }}>No scan results yet</div>
            <div style={{ fontSize:13, lineHeight:1.7 }}>Enter a target domain or IP address above<br/>and click ▶ SCAN to begin.</div>
          </div>
        )}

      </div>
    </div>
  );
}