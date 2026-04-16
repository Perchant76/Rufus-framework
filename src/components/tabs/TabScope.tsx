// src/components/tabs/TabScope.tsx
// Scope enforcement — define in/out of scope, import from file, rate limiting, session resume
import React, { useState, useEffect, useRef } from "react";
import { invoke } from "@tauri-apps/api/core";
import { open as openDialog } from "@tauri-apps/plugin-dialog";

interface ScanSession {
  scan_id: string; target: string; current_phase: number;
  completed_phases: number[]; saved_at: string;
}
interface Props {
  scope: string[];             onScopeChange: (s: string[]) => void;
  rateLimitMs: number;         onRateLimitChange: (ms: number) => void;
  excludePatterns: string[];   onExcludeChange: (p: string[]) => void;
}

const F    = "'Orbitron', monospace";
const MONO = "'JetBrains Mono', monospace";

const RATE_PRESETS = [
  { label:"Aggressive", ms:0,    desc:"No delay — max speed, high noise",         color:"#ff1a3d" },
  { label:"Normal",     ms:200,  desc:"200ms — typical recon speed",               color:"#f59e0b" },
  { label:"Careful",    ms:1000, desc:"1s — less likely to trigger WAF",           color:"#3b82f6" },
  { label:"Stealth",    ms:3000, desc:"3s — very low noise profile",               color:"#00ff88" },
];

const SCOPE_EXAMPLES = [
  { label:"Domain",   ex:"target.com" },
  { label:"Wildcard", ex:"*.target.com" },
  { label:"CIDR",     ex:"10.0.0.0/24" },
  { label:"IP",       ex:"192.168.1.50" },
  { label:"Subdomain",ex:"api.target.com" },
];

// Parse a scope file — supports plain text (one entry per line),
// Burp Suite scope JSON, nuclei target lists, and Nmap -iL format
function parseScopeFile(filename: string, content: string): { entries: string[]; format: string; errors: string[] } {
  const errors: string[] = [];
  let entries: string[] = [];
  let format = "text";

  const ext = filename.toLowerCase();

  // ── Burp Suite scope JSON ─────────────────────────────────────────
  if (ext.endsWith(".json") || content.trim().startsWith("{") || content.trim().startsWith("[")) {
    try {
      const data = JSON.parse(content);
      format = "Burp Suite JSON";
      // Burp project scope: { "scope": { "include": [{ "host": "..." }] } }
      const include = data?.scope?.include ?? data?.target?.scope?.include ?? data?.include ?? [];
      const items: any[] = Array.isArray(include) ? include : Array.isArray(data) ? data : [];
      for (const item of items) {
        const host = item.host ?? item.hostname ?? item.domain ?? item.target ?? item.url;
        if (host) entries.push(host.replace(/^https?:\/\//, "").split("/")[0]);
      }
      if (entries.length === 0) {
        // Maybe it's just an array of strings
        if (Array.isArray(data)) {
          entries = data.filter((x: any) => typeof x === "string").map((x: string) => x.trim());
          format = "JSON array";
        }
      }
    } catch (e) {
      errors.push(`JSON parse error: ${e}`);
    }
  }

  // ── Plain text / Nmap -iL / nuclei targets ────────────────────────
  if (entries.length === 0) {
    format = "text";
    entries = content
      .split(/\r?\n/)
      .map(l => l.trim())
      // Strip comments
      .filter(l => l && !l.startsWith("#") && !l.startsWith("//") && !l.startsWith(";"))
      // Strip http(s):// prefix and paths for plain URL lists
      .map(l => {
        try {
          if (l.startsWith("http://") || l.startsWith("https://")) {
            return new URL(l).hostname;
          }
        } catch {}
        return l;
      })
      // Validate: must look like a domain, IP, CIDR, or wildcard
      .filter(l => {
        if (/^\*\./.test(l)) return true;                    // *.example.com
        if (/^\d{1,3}(\.\d{1,3}){3}(\/\d{1,2})?$/.test(l)) return true; // IP / CIDR
        if (/^[a-zA-Z0-9]([a-zA-Z0-9\-\.]+)?[a-zA-Z0-9]$/.test(l)) return true; // domain
        errors.push(`Skipped invalid entry: ${l}`);
        return false;
      });
  }

  // Deduplicate
  entries = [...new Set(entries)];
  return { entries, format, errors };
}

export default function TabScope({ scope, onScopeChange, rateLimitMs, onRateLimitChange, excludePatterns, onExcludeChange }: Props) {
  const [scopeInput,   setScopeInput]   = useState("");
  const [excludeInput, setExcludeInput] = useState("");
  const [sessions,     setSessions]     = useState<ScanSession[]>([]);
  const [sessionStatus,setSessionStatus]= useState("");
  const [importStatus, setImportStatus] = useState<{ msg: string; type: "ok"|"err"|"warn" } | null>(null);
  const [importDetails,setImportDetails]= useState<{ format: string; added: number; skipped: number; errors: string[] } | null>(null);
  const fileInputRef = useRef<HTMLInputElement>(null);

  useEffect(() => { loadSessions(); }, []);

  const loadSessions = async () => {
    try {
      const s = await invoke<ScanSession[]>("list_interrupted_scans");
      setSessions(s);
    } catch {}
  };

  // ── Add scope entries from textarea ──────────────────────────────────
  const addScope = () => {
    const entries = scopeInput.split("\n").map(s => s.trim()).filter(s => s && !scope.includes(s));
    if (entries.length) { onScopeChange([...scope, ...entries]); setScopeInput(""); }
  };

  const addExclude = () => {
    const entries = excludeInput.split("\n").map(s => s.trim()).filter(s => s && !excludePatterns.includes(s));
    if (entries.length) { onExcludeChange([...excludePatterns, ...entries]); setExcludeInput(""); }
  };

  // ── Import scope from file ────────────────────────────────────────────
  const importFromFile = async () => {
    setImportStatus(null); setImportDetails(null);
    try {
      const path = await openDialog({
        title: "Import Scope File",
        filters: [
          { name: "Scope Files", extensions: ["txt","text","json","list","scope","targets","xml","csv"] },
          { name: "All Files",   extensions: ["*"] },
        ],
        multiple: false,
      });
      if (!path || typeof path !== "string") return;

      const filename = path.split(/[\\/]/).pop() ?? path;
      const content  = await invoke<string>("read_template_file", { path });

      const { entries, format, errors } = parseScopeFile(filename, content);
      const newEntries  = entries.filter(e => !scope.includes(e));
      const skipped     = entries.length - newEntries.length;

      if (entries.length === 0) {
        setImportStatus({ msg: `No valid scope entries found in ${filename}`, type: "err" });
        return;
      }

      onScopeChange([...scope, ...newEntries]);
      setImportStatus({ msg: `✓ Imported from ${filename}`, type: "ok" });
      setImportDetails({ format, added: newEntries.length, skipped, errors });
    } catch(e) {
      setImportStatus({ msg: `Failed to read file: ${e}`, type: "err" });
    }
  };

  // ── Import via drag & drop ────────────────────────────────────────────
  const handleDrop = async (e: React.DragEvent) => {
    e.preventDefault();
    setImportStatus(null); setImportDetails(null);
    const file = e.dataTransfer.files[0];
    if (!file) return;
    const content = await file.text();
    const { entries, format, errors } = parseScopeFile(file.name, content);
    const newEntries = entries.filter(en => !scope.includes(en));
    const skipped    = entries.length - newEntries.length;
    if (entries.length === 0) { setImportStatus({ msg: "No valid entries found", type: "err" }); return; }
    onScopeChange([...scope, ...newEntries]);
    setImportStatus({ msg: `✓ Imported from ${file.name}`, type: "ok" });
    setImportDetails({ format, added: newEntries.length, skipped, errors });
  };

  const clearSession = async (id: string) => {
    await invoke("clear_scan_session", { scanId: id }).catch(() => {});
    await loadSessions();
    setSessionStatus(`Session cleared.`);
    setTimeout(() => setSessionStatus(""), 3000);
  };

  const exportScope = () => {
    if (scope.length === 0) return;
    const content = scope.join("\n");
    const blob = new Blob([content], { type: "text/plain" });
    const url  = URL.createObjectURL(blob);
    const a    = document.createElement("a"); a.href = url;
    a.download = "scope.txt"; a.click();
    URL.revokeObjectURL(url);
  };

  // ── Styles ────────────────────────────────────────────────────────────
  const CARD: React.CSSProperties = {
    background:"#0f1117", border:"1px solid #1e2438", borderRadius:12, padding:20, marginBottom:20,
  };
  const TA: React.CSSProperties = {
    width:"100%", background:"#060810", border:"1px solid #1e2438", color:"#ffffff",
    borderRadius:8, padding:"10px 12px", fontSize:12, outline:"none",
    resize:"vertical", fontFamily:MONO, boxSizing:"border-box",
  };

  return (
    <div style={{ height:"100%", overflowY:"auto", fontFamily:MONO }}>
      <div style={{ padding:24, maxWidth:900 }}>

        {/* Header */}
        <div style={{ marginBottom:24 }}>
          <div style={{ fontSize:14, color:"#e8001a", letterSpacing:2, fontWeight:700, marginBottom:4, fontFamily:F }}>
            🎯 SCOPE & RATE CONTROL
          </div>
          <div style={{ fontSize:12, color:"rgba(255,255,255,0.5)", lineHeight:1.7 }}>
            Define what is in scope. Import from a file, paste manually, or drag & drop.
            Findings outside scope are flagged but excluded from reports and exports.
          </div>
        </div>

        {/* ── IN-SCOPE TARGETS ─────────────────────────────────────── */}
        <div style={CARD}>
          <div style={{ display:"flex", alignItems:"center", justifyContent:"space-between", marginBottom:14 }}>
            <div>
              <div style={{ fontSize:12, color:"#ffffff", fontWeight:700, letterSpacing:1, fontFamily:F }}>IN-SCOPE TARGETS</div>
              <div style={{ fontSize:10, color:"rgba(255,255,255,0.4)", marginTop:3 }}>
                Supports: domains, *.wildcards, IPs, CIDR ranges
              </div>
            </div>
            <div style={{ display:"flex", gap:8 }}>
              {scope.length > 0 && (
                <button onClick={exportScope}
                  style={{ fontSize:10, color:"rgba(255,255,255,0.5)", background:"rgba(255,255,255,0.04)", border:"1px solid rgba(255,255,255,0.1)", padding:"5px 12px", borderRadius:6, cursor:"pointer", fontFamily:F, letterSpacing:1 }}>
                  ⬇ EXPORT .TXT
                </button>
              )}
              <span style={{ fontSize:11, color: scope.length > 0 ? "#00ff88" : "rgba(255,255,255,0.2)", background: scope.length > 0 ? "rgba(0,255,136,0.08)" : "rgba(255,255,255,0.04)", border:`1px solid ${scope.length > 0 ? "rgba(0,255,136,0.25)" : "rgba(255,255,255,0.08)"}`, padding:"4px 10px", borderRadius:6 }}>
                {scope.length} entr{scope.length === 1 ? "y" : "ies"}
              </span>
            </div>
          </div>

          {/* Example chips */}
          <div style={{ display:"flex", gap:6, flexWrap:"wrap", marginBottom:14 }}>
            {SCOPE_EXAMPLES.map(e => (
              <button key={e.label} onClick={() => setScopeInput(v => v ? v + "\n" + e.ex : e.ex)}
                style={{ padding:"4px 10px", background:"rgba(232,0,26,0.06)", border:"1px solid rgba(232,0,26,0.2)", color:"rgba(255,255,255,0.6)", borderRadius:6, fontSize:10, cursor:"pointer", fontFamily:MONO }}
                title={`Insert example: ${e.ex}`}>+ {e.label}</button>
            ))}
          </div>

          {/* Manual input */}
          <div style={{ display:"flex", gap:10, marginBottom:14 }}>
            <textarea value={scopeInput} onChange={e => setScopeInput(e.target.value)} rows={4}
              placeholder={"target.com\n*.target.com\n10.0.0.0/24\n192.168.1.50"}
              style={TA}
              onFocus={e => (e.target.style.borderColor="#e8001a")}
              onBlur={e  => (e.target.style.borderColor="#1e2438")}/>
            <button onClick={addScope}
              style={{ alignSelf:"flex-start", padding:"9px 18px", background:"#e8001a", color:"#fff", border:"none", borderRadius:8, fontSize:11, fontWeight:700, letterSpacing:1, cursor:"pointer", fontFamily:F, flexShrink:0, boxShadow:"0 0 12px rgba(232,0,26,0.3)" }}>
              ADD
            </button>
          </div>

          {/* ── File import area ── */}
          <div
            onDragOver={e => { e.preventDefault(); (e.currentTarget as HTMLElement).style.borderColor="#e8001a"; }}
            onDragLeave={e => { (e.currentTarget as HTMLElement).style.borderColor="rgba(232,0,26,0.25)"; }}
            onDrop={e => { (e.currentTarget as HTMLElement).style.borderColor="rgba(232,0,26,0.25)"; handleDrop(e); }}
            style={{ border:"2px dashed rgba(232,0,26,0.25)", borderRadius:10, padding:"18px 20px", background:"rgba(232,0,26,0.03)", marginBottom:14, transition:"border-color 0.15s" }}>
            <div style={{ display:"flex", alignItems:"center", justifyContent:"space-between", flexWrap:"wrap", gap:12 }}>
              <div>
                <div style={{ fontSize:12, color:"rgba(255,255,255,0.7)", marginBottom:4 }}>
                  📂 Import scope from file
                </div>
                <div style={{ fontSize:10, color:"rgba(255,255,255,0.35)", lineHeight:1.6 }}>
                  Accepts: <span style={{ color:"rgba(255,255,255,0.55)", fontFamily:MONO }}>.txt</span> (one per line) · <span style={{ color:"rgba(255,255,255,0.55)", fontFamily:MONO }}>.json</span> (Burp scope, array) · <span style={{ color:"rgba(255,255,255,0.55)", fontFamily:MONO }}>.list / .targets</span> (nuclei) · drag & drop any file
                </div>
              </div>
              <button onClick={importFromFile}
                style={{ padding:"9px 20px", background:"rgba(232,0,26,0.1)", border:"1px solid rgba(232,0,26,0.4)", color:"#e8001a", borderRadius:8, fontSize:11, fontWeight:700, letterSpacing:1, cursor:"pointer", fontFamily:F, flexShrink:0, transition:"all 0.15s" }}
                onMouseEnter={e => { (e.currentTarget as HTMLElement).style.background="rgba(232,0,26,0.2)"; }}
                onMouseLeave={e => { (e.currentTarget as HTMLElement).style.background="rgba(232,0,26,0.1)"; }}>
                📂 BROWSE FILE
              </button>
            </div>

            {/* Import result */}
            {importStatus && (
              <div style={{ marginTop:12, padding:"10px 14px", borderRadius:8,
                background: importStatus.type==="ok" ? "rgba(0,255,136,0.07)" : importStatus.type==="warn" ? "rgba(255,215,0,0.07)" : "rgba(255,26,61,0.07)",
                border: `1px solid ${importStatus.type==="ok" ? "rgba(0,255,136,0.25)" : importStatus.type==="warn" ? "rgba(255,215,0,0.25)" : "rgba(255,26,61,0.25)"}`,
              }}>
                <div style={{ fontSize:12, color: importStatus.type==="ok" ? "#00ff88" : importStatus.type==="warn" ? "#ffd700" : "#ff1a3d", fontWeight:700 }}>
                  {importStatus.msg}
                </div>
                {importDetails && (
                  <div style={{ marginTop:6, display:"flex", gap:16, fontSize:10, color:"rgba(255,255,255,0.5)" }}>
                    <span>Format: <span style={{ color:"rgba(255,255,255,0.7)" }}>{importDetails.format}</span></span>
                    <span>Added: <span style={{ color:"#00ff88", fontWeight:700 }}>{importDetails.added}</span></span>
                    {importDetails.skipped > 0 && <span>Duplicates skipped: <span style={{ color:"#ffd700" }}>{importDetails.skipped}</span></span>}
                    {importDetails.errors.length > 0 && <span>Warnings: <span style={{ color:"#f97316" }}>{importDetails.errors.length}</span></span>}
                  </div>
                )}
                {importDetails?.errors && importDetails.errors.length > 0 && (
                  <div style={{ marginTop:6, display:"flex", flexDirection:"column", gap:2 }}>
                    {importDetails.errors.slice(0,3).map((e, i) => (
                      <div key={i} style={{ fontSize:10, color:"rgba(249,115,22,0.8)", fontFamily:MONO }}>{e}</div>
                    ))}
                    {importDetails.errors.length > 3 && (
                      <div style={{ fontSize:10, color:"rgba(255,255,255,0.3)" }}>+{importDetails.errors.length-3} more warnings</div>
                    )}
                  </div>
                )}
              </div>
            )}
          </div>

          {/* Active scope tags */}
          {scope.length > 0 ? (
            <div>
              <div style={{ fontSize:9, color:"rgba(255,255,255,0.3)", letterSpacing:2, marginBottom:8, fontFamily:F }}>ACTIVE SCOPE</div>
              <div style={{ display:"flex", flexWrap:"wrap", gap:6, maxHeight:160, overflowY:"auto" }}>
                {scope.map(s => (
                  <div key={s} style={{ display:"flex", alignItems:"center", gap:6, background:"rgba(0,255,136,0.07)", border:"1px solid rgba(0,255,136,0.2)", borderRadius:6, padding:"4px 10px" }}>
                    <span style={{ fontSize:11, color:"#00ff88", fontFamily:MONO }}>{s}</span>
                    <button onClick={() => onScopeChange(scope.filter(x => x !== s))}
                      style={{ background:"none", border:"none", color:"rgba(0,255,136,0.4)", cursor:"pointer", fontSize:14, lineHeight:1, padding:0 }}
                      onMouseEnter={e => (e.currentTarget.style.color="#00ff88")}
                      onMouseLeave={e => (e.currentTarget.style.color="rgba(0,255,136,0.4)")}>×</button>
                  </div>
                ))}
              </div>
              <button onClick={() => onScopeChange([])}
                style={{ marginTop:10, fontSize:9, color:"rgba(255,26,61,0.6)", background:"none", border:"none", cursor:"pointer", fontFamily:F, letterSpacing:1 }}
                onMouseEnter={e => (e.currentTarget.style.color="#ff1a3d")}
                onMouseLeave={e => (e.currentTarget.style.color="rgba(255,26,61,0.6)")}>
                ✕ CLEAR ALL
              </button>
            </div>
          ) : (
            <div style={{ fontSize:11, color:"rgba(255,255,255,0.25)", fontStyle:"italic" }}>
              ⚠ No scope defined — all findings will be marked in-scope by default
            </div>
          )}
        </div>

        {/* ── OUT-OF-SCOPE EXCLUSIONS ───────────────────────────────── */}
        <div style={CARD}>
          <div style={{ fontSize:12, color:"#ffffff", fontWeight:700, letterSpacing:1, fontFamily:F, marginBottom:4 }}>OUT-OF-SCOPE EXCLUSIONS</div>
          <div style={{ fontSize:10, color:"rgba(255,255,255,0.4)", marginBottom:14 }}>
            These are explicitly blocked — tools will not test them and findings are suppressed.
          </div>
          <div style={{ display:"flex", gap:10, marginBottom:14 }}>
            <textarea value={excludeInput} onChange={e => setExcludeInput(e.target.value)} rows={3}
              placeholder={"staging.target.com\n*.cdn.target.com\n203.0.113.0/24"}
              style={TA}
              onFocus={e => (e.target.style.borderColor="#ff1a3d")}
              onBlur={e  => (e.target.style.borderColor="#1e2438")}/>
            <button onClick={addExclude}
              style={{ alignSelf:"flex-start", padding:"9px 18px", background:"rgba(255,26,61,0.12)", border:"1px solid rgba(255,26,61,0.35)", color:"#ff1a3d", borderRadius:8, fontSize:11, fontWeight:700, letterSpacing:1, cursor:"pointer", fontFamily:F, flexShrink:0 }}>
              EXCLUDE
            </button>
          </div>
          {excludePatterns.length > 0 && (
            <div style={{ display:"flex", flexWrap:"wrap", gap:6 }}>
              {excludePatterns.map(p => (
                <div key={p} style={{ display:"flex", alignItems:"center", gap:6, background:"rgba(255,26,61,0.07)", border:"1px solid rgba(255,26,61,0.2)", borderRadius:6, padding:"4px 10px" }}>
                  <span style={{ fontSize:11, color:"#ff1a3d", fontFamily:MONO }}>✗ {p}</span>
                  <button onClick={() => onExcludeChange(excludePatterns.filter(x => x !== p))}
                    style={{ background:"none", border:"none", color:"rgba(255,26,61,0.4)", cursor:"pointer", fontSize:14, lineHeight:1, padding:0 }}>×</button>
                </div>
              ))}
            </div>
          )}
        </div>

        {/* ── RATE LIMITING ─────────────────────────────────────────── */}
        <div style={CARD}>
          <div style={{ fontSize:12, color:"#ffffff", fontWeight:700, letterSpacing:1, fontFamily:F, marginBottom:4 }}>RATE LIMITING</div>
          <div style={{ fontSize:10, color:"rgba(255,255,255,0.4)", marginBottom:16 }}>
            Delay between requests. Lower = faster but more likely to trigger WAF / get blocked.
          </div>
          <div style={{ display:"grid", gridTemplateColumns:"1fr 1fr 1fr 1fr", gap:10, marginBottom:16 }}>
            {RATE_PRESETS.map(p => (
              <button key={p.label} onClick={() => onRateLimitChange(p.ms)}
                style={{ padding:"12px 8px", border:`2px solid ${rateLimitMs===p.ms?p.color:"#1e2438"}`, background:rateLimitMs===p.ms?`${p.color}14`:"#060810", borderRadius:8, cursor:"pointer", textAlign:"center", transition:"all 0.15s" }}>
                <div style={{ fontSize:12, fontWeight:700, color:rateLimitMs===p.ms?p.color:"#ffffff", marginBottom:4, fontFamily:F, letterSpacing:1 }}>{p.label}</div>
                <div style={{ fontSize:10, color:"rgba(255,255,255,0.4)", lineHeight:1.4 }}>{p.desc}</div>
              </button>
            ))}
          </div>
          <div style={{ display:"flex", alignItems:"center", gap:12 }}>
            <span style={{ fontSize:11, color:"rgba(255,255,255,0.5)" }}>Custom (ms):</span>
            <input type="number" min={0} max={30000} value={rateLimitMs}
              onChange={e => onRateLimitChange(parseInt(e.target.value)||0)}
              style={{ width:100, background:"#060810", border:"1px solid #1e2438", color:"#ffffff", borderRadius:6, padding:"6px 10px", fontSize:13, outline:"none", fontFamily:MONO }}
              onFocus={e => (e.target.style.borderColor="#e8001a")}
              onBlur={e  => (e.target.style.borderColor="#1e2438")}/>
            <span style={{ fontSize:11, color:"rgba(255,255,255,0.4)" }}>between requests</span>
          </div>
        </div>

        {/* ── SESSION PERSISTENCE ───────────────────────────────────── */}
        <div style={CARD}>
          <div style={{ fontSize:12, color:"#ffffff", fontWeight:700, letterSpacing:1, fontFamily:F, marginBottom:4 }}>SESSION PERSISTENCE</div>
          <div style={{ fontSize:11, color:"rgba(255,255,255,0.4)", marginBottom:14, lineHeight:1.6 }}>
            Rufus saves scan progress after each phase. If the app crashes, completed phase findings are safe in the database. Interrupted sessions appear below.
          </div>
          {sessions.length === 0 ? (
            <div style={{ fontSize:11, color:"#00ff88" }}>✓ No interrupted sessions</div>
          ) : sessions.map(s => (
            <div key={s.scan_id} style={{ display:"flex", alignItems:"center", gap:14, padding:"10px 14px", background:"#060810", border:"1px solid rgba(255,215,0,0.25)", borderRadius:8, marginBottom:8 }}>
              <div style={{ width:8, height:8, borderRadius:"50%", background:"#ffd700", flexShrink:0 }}/>
              <div style={{ flex:1, minWidth:0 }}>
                <div style={{ fontSize:11, color:"#ffffff", fontFamily:MONO, overflow:"hidden", textOverflow:"ellipsis", whiteSpace:"nowrap" }}>
                  {s.scan_id.slice(0,8)}... · Phase {s.current_phase} of 9 · {s.completed_phases.length} complete
                </div>
                <div style={{ fontSize:10, color:"rgba(255,255,255,0.35)", marginTop:2 }}>
                  {new Date(s.saved_at).toLocaleString()}
                </div>
              </div>
              <button onClick={() => clearSession(s.scan_id)}
                style={{ padding:"5px 12px", background:"rgba(255,26,61,0.1)", border:"1px solid rgba(255,26,61,0.3)", color:"#ff1a3d", borderRadius:6, fontSize:10, cursor:"pointer", fontFamily:F, letterSpacing:1 }}>
                CLEAR
              </button>
            </div>
          ))}
          {sessionStatus && <div style={{ marginTop:8, fontSize:11, color:"rgba(255,255,255,0.4)" }}>{sessionStatus}</div>}
        </div>

      </div>
    </div>
  );
}
