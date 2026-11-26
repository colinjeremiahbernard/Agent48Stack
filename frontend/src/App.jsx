import React, { useEffect, useRef, useState } from 'react'
import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  Database,
  Download,
  FileCode2,
  GitCommit,
  KeyRound,
  Play,
  RotateCcw,
  Send,
  ShieldCheck,
  Terminal,
  Upload,
} from 'lucide-react'

const STAGES = [
  { id: 'REASON', num: '01', desc: 'Plan hypotheses & slices' },
  { id: 'CONNECT', num: '02', desc: 'Introspect DB, logs & deploys' },
  { id: 'ACT', num: '03', desc: 'Execute SQL & correlate signals' },
  { id: 'PROVE', num: '04', desc: 'Seal SHA-256 Proof Bundle' },
]

function downloadTextFile(filename, content, mimeType) {
  const blob = new Blob([content], { type: mimeType })
  const url = URL.createObjectURL(blob)
  const a = document.createElement('a')
  a.href = url
  a.download = filename
  a.click()
  URL.revokeObjectURL(url)
}

export default function App() {
  const [sourceInfo, setSourceInfo] = useState(null)
  const [presets, setPresets] = useState([])
  const [selectedPresetId, setSelectedPresetId] = useState('')
  const [prompt, setPrompt] = useState('')
  const [alertTitle, setAlertTitle] = useState('')
  const [geminiKey, setGeminiKey] = useState('')
  const [showKeyInput, setShowKeyInput] = useState(false)

  const [isRunning, setIsRunning] = useState(false)
  const [activeStage, setActiveStage] = useState(null)
  const [completedStages, setCompletedStages] = useState([])
  const [liveSteps, setLiveSteps] = useState([])
  const [bundle, setBundle] = useState(null)
  const [errorMsg, setErrorMsg] = useState('')
  const [activeTab, setActiveTab] = useState('audit')
  const [remediationReceipt, setRemediationReceipt] = useState(null)

  const fileInputRef = useRef(null)

  async function refreshMetadata() {
    try {
      const [srcRes, preRes] = await Promise.all([
        fetch('/api/sources'),
        fetch('/api/presets'),
      ])
      if (srcRes.ok) setSourceInfo(await srcRes.json())
      if (preRes.ok) {
        const presetList = await preRes.json()
        setPresets(presetList)
        if (presetList.length > 0 && !prompt) {
          setSelectedPresetId(presetList[0].id)
          setPrompt(presetList[0].prompt)
          setAlertTitle(presetList[0].title)
        }
      }
    } catch (err) {
      setErrorMsg(`Failed to reach Agent48Stack backend: ${err.message}`)
    }
  }

  useEffect(() => {
    refreshMetadata()
  }, [])

  function selectPreset(preset) {
    setSelectedPresetId(preset.id)
    setPrompt(preset.prompt)
    setAlertTitle(preset.title)
  }

  async function handleFileUpload(e) {
    const file = e.target.files?.[0]
    if (!file) return
    setErrorMsg('')
    const formData = new FormData()
    formData.append('file', file)
    try {
      const res = await fetch('/api/upload', { method: 'POST', body: formData })
      const data = await res.json()
      if (!res.ok) throw new Error(data.detail || 'Upload failed')
      setSourceInfo(data)
      setSelectedPresetId('')
      setAlertTitle(`Anomaly Scan: ${file.name}`)
      setPrompt(`Scan ${file.name} for statistical anomalies, outliers, and concentrated failure slices.`)
      setBundle(null)
      setLiveSteps([])
    } catch (err) {
      setErrorMsg(err.message)
    } finally {
      e.target.value = ''
    }
  }

  async function handleResetDemo() {
    setErrorMsg('')
    const res = await fetch('/api/reset-demo', { method: 'POST' })
    if (res.ok) {
      const data = await res.json()
      setSourceInfo(data)
      if (presets.length > 0) selectPreset(presets[0])
      setBundle(null)
      setLiveSteps([])
      setRemediationReceipt(null)
    }
  }

  async function runInvestigation(customPrompt, customTitle) {
    const activePrompt = (customPrompt ?? prompt).trim()
    if (!activePrompt) return

    setIsRunning(true)
    setErrorMsg('')
    setBundle(null)
    setLiveSteps([])
    setCompletedStages([])
    setActiveStage('CONNECT')
    setRemediationReceipt(null)
    setActiveTab('audit')

    try {
      const res = await fetch('/api/investigate/stream', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          prompt: activePrompt,
          alert_title: (customTitle ?? alertTitle) || undefined,
          source_id: sourceInfo?.source_id,
          gemini_api_key: geminiKey.trim() || undefined,
        }),
      })
      if (!res.ok || !res.body) {
        throw new Error(`HTTP ${res.status} starting investigation stream`)
      }

      const reader = res.body.getReader()
      const decoder = new TextDecoder()
      let buffer = ''

      while (true) {
        const { done, value } = await reader.read()
        if (done) break
        buffer += decoder.decode(value, { stream: true })
        const events = buffer.split('\n\n')
        buffer = events.pop() || ''

        for (const chunk of events) {
          const line = chunk.trim()
          if (!line.startsWith('data:')) continue
          const payload = JSON.parse(line.slice(5).trim())

          if (payload.type === 'stage') {
            setActiveStage((prev) => {
              if (prev && prev !== payload.stage) {
                setCompletedStages((doneList) =>
                  doneList.includes(prev) ? doneList : [...doneList, prev]
                )
              }
              return payload.stage
            })
          } else if (payload.type === 'step') {
            setLiveSteps((prev) => [...prev, payload.step])
          } else if (payload.type === 'complete') {
            setBundle(payload.bundle)
            setCompletedStages(['REASON', 'CONNECT', 'ACT', 'PROVE'])
            setActiveStage(null)
          } else if (payload.type === 'error') {
            throw new Error(payload.message)
          }
        }
      }
    } catch (err) {
      setErrorMsg(err.message)
    } finally {
      setIsRunning(false)
    }
  }

  async function handleDispatchRemediation() {
    if (!bundle?.remediation) return
    try {
      const res = await fetch('/api/remediate', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          bundle_id: bundle.bundle_id,
          action_type: bundle.remediation.action_type,
          target: bundle.remediation.target,
          title: bundle.remediation.title,
          payload: bundle.remediation.payload,
        }),
      })
      const data = await res.json()
      if (!res.ok) throw new Error(data.detail || 'Dispatch failed')
      setRemediationReceipt(data)
    } catch (err) {
      setErrorMsg(err.message)
    }
  }

  const displayedSteps = bundle?.steps || liveSteps

  return (
    <div className="app-shell">
      <header className="topbar">
        <div>
          <h1 className="brand-title">
            AGENT48<span className="accent">STACK</span>
          </h1>
          <p className="brand-subtitle">
            Specialized Ops &amp; Data Anomaly Investigator · Reason → Connect → Act → Prove
          </p>
        </div>

        <div className="topbar-controls">
          {sourceInfo && (
            <span className="pill live">
              <Database size={14} />
              {sourceInfo.source_name}
            </span>
          )}

          <input
            ref={fileInputRef}
            type="file"
            accept=".csv,.db,.sqlite,.sqlite3"
            style={{ display: 'none' }}
            onChange={handleFileUpload}
          />
          <button className="btn" onClick={() => fileInputRef.current?.click()}>
            <Upload size={14} />
            Upload CSV / SQLite
          </button>

          {sourceInfo?.source_id !== 'seeded_ops' && (
            <button className="btn" onClick={handleResetDemo}>
              <RotateCcw size={14} />
              Reset Demo DB
            </button>
          )}

          <button className="btn" onClick={() => setShowKeyInput((v) => !v)}>
            <KeyRound size={14} />
            {geminiKey ? 'Gemini Key Set' : 'Gemini Key (Optional)'}
          </button>
        </div>
      </header>

      {showKeyInput && (
        <div className="panel" style={{ marginTop: 14, display: 'flex', gap: 10, alignItems: 'center' }}>
          <input
            type="password"
            className="text-input"
            placeholder="Optional GEMINI_API_KEY (leave blank to run local deterministic SQL+Log engine)"
            value={geminiKey}
            onChange={(e) => setGeminiKey(e.target.value)}
          />
          <button className="btn" onClick={() => setShowKeyInput(false)}>Done</button>
        </div>
      )}

      {/* 4-Stage Pipeline Bar */}
      <section className="pipeline-bar">
        {STAGES.map((st) => {
          const isDone = completedStages.includes(st.id)
          const isActive = activeStage === st.id
          return (
            <div
              key={st.id}
              className={`stage-card ${isActive ? 'active' : ''} ${isDone ? 'done' : ''}`}
            >
              <div className="stage-head">
                <span>
                  <span className="stage-num">{st.num}</span>
                  {st.id}
                </span>
                {isDone ? (
                  <CheckCircle2 size={15} color="#10b981" />
                ) : isActive ? (
                  <Activity size={15} color="#38bdf8" />
                ) : null}
              </div>
              <div className="stage-desc">{st.desc}</div>
            </div>
          )
        })}
      </section>

      {errorMsg && (
        <div
          className="panel"
          style={{
            marginBottom: 16,
            borderColor: 'rgba(239, 68, 68, 0.5)',
            color: '#fca5a5',
            display: 'flex',
            alignItems: 'center',
            gap: 8,
          }}
        >
          <AlertTriangle size={16} />
          <span>{errorMsg}</span>
        </div>
      )}

      <div className="workspace-grid">
        {/* Left Sidebar */}
        <aside>
          {sourceInfo?.source_id === 'seeded_ops' && presets.length > 0 && (
            <div className="panel">
              <div className="panel-title">
                <span>Incident Triggers</span>
                <span style={{ fontSize: '0.72rem', color: 'var(--accent-cyan)' }}>3 Seeded</span>
              </div>
              <div className="preset-list">
                {presets.map((p) => (
                  <button
                    key={p.id}
                    className={`preset-item ${selectedPresetId === p.id ? 'selected' : ''}`}
                    onClick={() => {
                      selectPreset(p)
                      runInvestigation(p.prompt, p.title)
                    }}
                    disabled={isRunning}
                  >
                    <div className="preset-top">
                      <span>{p.title}</span>
                      <span className={`sev-badge sev-${p.severity}`}>{p.severity}</span>
                    </div>
                    <div className="preset-sub">{p.summary}</div>
                  </button>
                ))}
              </div>
            </div>
          )}

          <div className="panel">
            <div className="panel-title">
              <span>01 Reason · Investigation Prompt</span>
            </div>
            <input
              className="text-input"
              style={{ marginBottom: 8 }}
              placeholder="Alert title (optional)"
              value={alertTitle}
              onChange={(e) => setAlertTitle(e.target.value)}
            />
            <textarea
              className="prompt-box"
              rows={4}
              value={prompt}
              onChange={(e) => setPrompt(e.target.value)}
              placeholder="Describe the anomaly or metric drop to investigate..."
            />
            <button
              className="btn btn-primary"
              style={{ width: '100%', justifyContent: 'center', marginTop: 10 }}
              onClick={() => runInvestigation()}
              disabled={isRunning || !prompt.trim()}
            >
              <Play size={15} />
              {isRunning ? 'Investigating...' : 'Run Reason → Prove Investigation'}
            </button>
          </div>

          {sourceInfo && (
            <div className="panel">
              <div className="panel-title">
                <span>02 Connect · Active Signals</span>
              </div>
              {sourceInfo.tables.map((t) => (
                <div key={t.name} className="schema-table">
                  <div className="schema-table-head">
                    <span>{t.name}</span>
                    <span style={{ color: 'var(--accent-cyan)' }}>{t.row_count.toLocaleString()} rows</span>
                  </div>
                  <div className="schema-cols">
                    {t.columns.map((c) => (
                      <span key={c.name} className="col-chip">
                        {c.name}
                      </span>
                    ))}
                  </div>
                </div>
              ))}
              {sourceInfo.log_entries_count > 0 && (
                <div className="schema-table" style={{ display: 'flex', justifyContent: 'space-between', fontSize: '0.78rem' }}>
                  <span>service_logs.jsonl</span>
                  <span style={{ color: '#6ee7b7' }}>{sourceInfo.log_entries_count} entries</span>
                </div>
              )}
              {sourceInfo.deploy_events_count > 0 && (
                <div className="schema-table" style={{ display: 'flex', justifyContent: 'space-between', fontSize: '0.78rem', marginBottom: 0 }}>
                  <span>deploys.json</span>
                  <span style={{ color: '#fcd34d' }}>{sourceInfo.deploy_events_count} releases</span>
                </div>
              )}
            </div>
          )}
        </aside>

        {/* Main Panel */}
        <main>
          {!bundle && displayedSteps.length === 0 && (
            <div className="panel empty-state">
              <ShieldCheck size={42} color="#38bdf8" style={{ marginBottom: 10 }} />
              <h2 style={{ margin: '0 0 8px', color: '#f8fafc' }}>Ready to Investigate &amp; Prove</h2>
              <p style={{ maxWidth: 520, margin: '0 auto', lineHeight: 1.5 }}>
                Pick an incident trigger on the left or upload your own <code>.csv</code> / <code>.sqlite</code> dataset.
                Agent48Stack will plan hypotheses, run read-only SQL &amp; log correlations, and seal a SHA-256 Proof Bundle.
              </p>
            </div>
          )}

          {bundle && (
            <div className="verdict-box">
              <div className="verdict-header">
                <div>
                  <div style={{ display: 'flex', alignItems: 'center', gap: 8, marginBottom: 6 }}>
                    <span className="pill live">
                      <ShieldCheck size={14} />
                      04 PROVE · {bundle.bundle_id}
                    </span>
                    <span className="pill">
                      Confidence: {Math.round(bundle.confidence_score * 100)}%
                    </span>
                    <span className="pill">Engine: {bundle.engine_mode}</span>
                  </div>
                  <h2 className="verdict-title">{bundle.alert_title}</h2>
                </div>

                <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
                  <button
                    className="btn"
                    onClick={() =>
                      downloadTextFile(
                        `${bundle.bundle_id}_report.md`,
                        bundle.markdown_report,
                        'text/markdown'
                      )
                    }
                  >
                    <Download size={14} />
                    Export Markdown
                  </button>
                  <button
                    className="btn"
                    onClick={() =>
                      downloadTextFile(
                        `${bundle.bundle_id}_proof.json`,
                        JSON.stringify(bundle, null, 2),
                        'application/json'
                      )
                    }
                  >
                    <FileCode2 size={14} />
                    Export Proof JSON
                  </button>
                </div>
              </div>

              <p className="verdict-text">{bundle.root_cause}</p>
              <p className="impact-text">
                <strong>Impact:</strong> {bundle.impact_summary}
              </p>
              <div style={{ marginTop: 10 }} className="hash-mono">
                Verification SHA-256: {bundle.verification_hash}
              </div>
            </div>
          )}

          {bundle?.evidence?.length > 0 && (
            <div className="evidence-grid">
              {bundle.evidence.map((ev, i) => (
                <div key={i} className="evidence-card">
                  <div className="evidence-metric">{ev.metric}</div>
                  <div className="evidence-segment">{ev.segment}</div>
                  <div className="evidence-values">
                    <span>
                      {ev.baseline_value} → <strong>{ev.incident_value}</strong>
                    </span>
                    <span className="delta-badge">
                      {ev.delta_pct > 0 ? `+${ev.delta_pct}%` : `${ev.delta_pct}%`}
                    </span>
                  </div>
                  <div className="hash-mono" style={{ marginTop: 8 }}>
                    Query SHA: {ev.query_hash.slice(0, 16)}...
                  </div>
                </div>
              ))}
            </div>
          )}

          {bundle && (
            <div className="panel" style={{ marginBottom: 14 }}>
              <div className="panel-title">
                <span>01 Reason · Hypotheses &amp; Counterfactuals</span>
              </div>
              {bundle.hypotheses.map((h) => (
                <div key={h.id} className="hyp-row">
                  <CheckCircle2
                    size={16}
                    className={h.status === 'confirmed' ? 'status-confirmed' : 'status-ruled_out'}
                    style={{ marginTop: 2, flexShrink: 0 }}
                  />
                  <div>
                    <div style={{ fontSize: '0.85rem', fontWeight: 700 }}>
                      {h.id}: {h.title}{' '}
                      <span style={{ fontSize: '0.72rem', color: 'var(--accent-cyan)', textTransform: 'uppercase' }}>
                        [{h.status}]
                      </span>
                    </div>
                    <div style={{ fontSize: '0.8rem', color: 'var(--text-secondary)', marginTop: 3 }}>
                      {h.finding || h.rationale}
                    </div>
                  </div>
                </div>
              ))}

              {bundle.ruled_out.length > 0 && (
                <div style={{ marginTop: 10, fontSize: '0.79rem', color: 'var(--text-secondary)' }}>
                  <strong style={{ color: 'var(--text-primary)' }}>Counterfactuals Ruled Out:</strong>
                  <ul style={{ margin: '6px 0 0', paddingLeft: 18 }}>
                    {bundle.ruled_out.map((item, idx) => (
                      <li key={idx} style={{ marginBottom: 3 }}>{item}</li>
                    ))}
                  </ul>
                </div>
              )}

              <div className="remediation-box">
                <div style={{ display: 'flex', flexWrap: 'wrap', justifyContent: 'space-between', gap: 10, alignItems: 'center' }}>
                  <div>
                    <div style={{ fontSize: '0.75rem', fontWeight: 800, color: '#fcd34d', textTransform: 'uppercase' }}>
                      Actionable Remediation · {bundle.remediation.action_type}
                    </div>
                    <div style={{ fontSize: '0.92rem', fontWeight: 700, marginTop: 3 }}>
                      {bundle.remediation.title}
                    </div>
                    <div style={{ fontSize: '0.8rem', color: 'var(--text-secondary)', marginTop: 3 }}>
                      {bundle.remediation.summary}
                    </div>
                  </div>

                  {!remediationReceipt ? (
                    <button className="btn btn-success" onClick={handleDispatchRemediation}>
                      <Send size={14} />
                      Dispatch Remediation
                    </button>
                  ) : (
                    <span className="pill live">
                      <CheckCircle2 size={14} />
                      Dispatched · {remediationReceipt.receipt_id}
                    </span>
                  )}
                </div>
                <pre className="sql-block" style={{ marginBottom: 0 }}>
                  {JSON.stringify(bundle.remediation.payload, null, 2)}
                </pre>
              </div>
            </div>
          )}

          {displayedSteps.length > 0 && (
            <div className="panel">
              <div className="tabs">
                <button
                  className={`tab-btn ${activeTab === 'audit' ? 'active' : ''}`}
                  onClick={() => setActiveTab('audit')}
                >
                  <Terminal size={13} style={{ marginRight: 5, verticalAlign: 'middle' }} />
                  Execution &amp; SQL Audit Trail ({displayedSteps.length})
                </button>
                {bundle?.correlated_logs?.length > 0 && (
                  <button
                    className={`tab-btn ${activeTab === 'logs' ? 'active' : ''}`}
                    onClick={() => setActiveTab('logs')}
                  >
                    Correlated Logs ({bundle.correlated_logs.length})
                  </button>
                )}
                {bundle?.correlated_deploys?.length > 0 && (
                  <button
                    className={`tab-btn ${activeTab === 'deploys' ? 'active' : ''}`}
                    onClick={() => setActiveTab('deploys')}
                  >
                    <GitCommit size={13} style={{ marginRight: 5, verticalAlign: 'middle' }} />
                    Correlated Deploys ({bundle.correlated_deploys.length})
                  </button>
                )}
              </div>

              {activeTab === 'audit' &&
                displayedSteps.map((step) => (
                  <div key={step.step_index} className="step-card">
                    <div className="step-header">
                      <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                        <span className={`stage-tag stage-${step.stage}`}>{step.stage}</span>
                        <strong style={{ fontSize: '0.86rem' }}>
                          #{step.step_index} {step.title}
                        </strong>
                      </div>
                      <span style={{ fontSize: '0.74rem', color: 'var(--text-secondary)' }}>
                        {step.tool_name} · {step.duration_ms}ms
                        {step.row_count !== null ? ` · ${step.row_count} rows` : ''}
                      </span>
                    </div>

                    <div style={{ fontSize: '0.8rem', color: 'var(--text-secondary)', marginTop: 6 }}>
                      {step.output_summary}
                    </div>

                    {step.result_sha256 && (
                      <div className="hash-mono" style={{ marginTop: 4 }}>
                        SHA-256: {step.result_sha256}
                      </div>
                    )}

                    {step.sql_query && <pre className="sql-block">{step.sql_query}</pre>}

                    {step.rows_preview?.length > 0 && (
                      <div className="preview-table-wrap">
                        <table className="preview-table">
                          <thead>
                            <tr>
                              {Object.keys(step.rows_preview[0]).map((col) => (
                                <th key={col}>{col}</th>
                              ))}
                            </tr>
                          </thead>
                          <tbody>
                            {step.rows_preview.slice(0, 6).map((row, idx) => (
                              <tr key={idx}>
                                {Object.keys(step.rows_preview[0]).map((col) => (
                                  <td key={col}>
                                    {typeof row[col] === 'object' && row[col] !== null
                                      ? JSON.stringify(row[col])
                                      : String(row[col] ?? '')}
                                  </td>
                                ))}
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>
                    )}
                  </div>
                ))}

              {activeTab === 'logs' && bundle?.correlated_logs && (
                <div>
                  {bundle.correlated_logs.map((log, i) => (
                    <pre key={i} className="sql-block">
                      {JSON.stringify(log, null, 2)}
                    </pre>
                  ))}
                </div>
              )}

              {activeTab === 'deploys' && bundle?.correlated_deploys && (
                <div>
                  {bundle.correlated_deploys.map((dep, i) => (
                    <div key={i} className="step-card">
                      <div className="step-header">
                        <strong>
                          {dep.deploy_id} · {dep.service} {dep.version}
                        </strong>
                        <span style={{ fontSize: '0.76rem', color: 'var(--text-secondary)' }}>
                          {dep.deployed_at}
                        </span>
                      </div>
                      <div style={{ fontSize: '0.82rem', marginTop: 6 }}>{dep.change_summary}</div>
                    </div>
                  ))}
                </div>
              )}
            </div>
          )}
        </main>
      </div>
    </div>
  )
}
