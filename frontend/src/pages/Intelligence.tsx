import React, { useState } from 'react';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { Database, ExternalLink, RefreshCw, Search } from 'lucide-react';
import { knowledgeApi } from '../api/knowledge';
import { modelsApi } from '../api/models';
import { reportsApi } from '../api/reports';
import { SecondaryNavigation } from '../components/layout/SecondaryNavigation';
import { ColumnDef, SecurityTable } from '../components/siem/SecurityTable';
import { SiemPanel } from '../components/siem/SiemPanel';
import { useAuth } from '../hooks/useAuth';
import type { CitationItem } from '../types/siem';
import { formatTimestamp } from '../utils/formatters';

export function IntelligencePage() {
  const qc = useQueryClient();
  const { user } = useAuth();
  const isAdmin = Boolean(user?.role === 'Administrator');

  const [tab, setTab] = useState<'knowledge' | 'models' | 'generalization' | 'rag'>('knowledge');
  const [queryText, setQueryText] = useState('CVE-2021-44228 Log4Shell mitigation');
  const [selectedCollection, setSelectedCollection] = useState('');
  const [retrievalMode, setRetrievalMode] = useState('hybrid');
  const [searchResult, setSearchResult] = useState<any>(null);
  const [searchBusy, setSearchBusy] = useState(false);
  const [actionMsg, setActionMsg] = useState<string | null>(null);

  const collectionsQ = useQuery({ queryKey: ['kb-collections'], queryFn: knowledgeApi.collections });
  const sourcesQ = useQuery({ queryKey: ['kb-sources'], queryFn: knowledgeApi.sources });
  const syncProgressQ = useQuery({
    queryKey: ['kb-sync-progress'],
    queryFn: knowledgeApi.syncProgress,
    refetchInterval: 4000,
  });

  const modelStatusQ = useQuery({ queryKey: ['model-status'], queryFn: modelsApi.status });
  const modelMetricsQ = useQuery({ queryKey: ['model-metrics'], queryFn: modelsApi.metrics });
  const registryQ = useQuery({ queryKey: ['model-registry'], queryFn: modelsApi.registry });
  const calibrationQ = useQuery({ queryKey: ['model-calibration'], queryFn: modelsApi.calibration });
  const edaPlotsQ = useQuery({ queryKey: ['eda-plots'], queryFn: modelsApi.edaPlots });
  const genQ = useQuery({ queryKey: ['model-generalization'], queryFn: modelsApi.generalization });

  const handlePromoteModel = async (version: string) => {
    setActionMsg(null);
    try {
      const res = await modelsApi.promote(version, false);
      setActionMsg(`Promoted model version ${res.active_version}. Rollback candidate: ${res.rollback_version || 'none'}.`);
      qc.invalidateQueries({ queryKey: ['model-registry'] });
      qc.invalidateQueries({ queryKey: ['model-status'] });
    } catch (e: any) {
      setActionMsg(e.message || 'Model promotion requires Administrator role.');
    }
  };

  const handleRollbackModel = async () => {
    setActionMsg(null);
    try {
      const res = await modelsApi.rollback();
      setActionMsg(`Rolled back active model to ${res.active_version}.`);
      qc.invalidateQueries({ queryKey: ['model-registry'] });
      qc.invalidateQueries({ queryKey: ['model-status'] });
    } catch (e: any) {
      setActionMsg(e.message || 'Model rollback failed or requires Administrator role.');
    }
  };

  const ragEvalQ = useQuery({
    queryKey: ['rag-eval-artifact'],
    queryFn: async () => {
      const text = await reportsApi.getArtifactText('rag_evaluation.json').catch(() => '');
      return text ? JSON.parse(text) : null;
    },
  });
  const unseenRagEvalQ = useQuery({
    queryKey: ['unseen-rag-eval-artifact'],
    queryFn: async () => {
      const text = await reportsApi.getArtifactText('unseen_rag_evaluation.json').catch(() => '');
      return text ? JSON.parse(text) : null;
    },
  });

  const runSearch = async (overrideQuery?: string) => {
    const q = (overrideQuery ?? queryText).trim();
    if (!q) return;
    setSearchBusy(true);
    setActionMsg(null);
    try {
      const res = await knowledgeApi.search({
        query: q,
        collections: selectedCollection ? [selectedCollection] : undefined,
        top_k: 6,
        mode: retrievalMode,
      });
      setSearchResult(res);
    } catch (e: any) {
      setActionMsg(e.message || 'Knowledge search failed.');
    } finally {
      setSearchBusy(false);
    }
  };

  const triggerSync = async (reindexOnly: boolean) => {
    setActionMsg(null);
    try {
      const res = reindexOnly ? await knowledgeApi.reindex(false) : await knowledgeApi.sync('sample', true);
      setActionMsg(res.message || 'Background synchronization started.');
      qc.invalidateQueries({ queryKey: ['kb-sync-progress'] });
    } catch (e: any) {
      setActionMsg(e.message || 'Sync requires Analyst/Admin role.');
    }
  };

  const sourceCols: ColumnDef<any>[] = [
    { key: 'name', header: 'Knowledge Source', render: (r) => <span className="font-medium text-[#F4F4F5]">{r.name}</span> },
    { key: 'col', header: 'Collection', render: (r) => <span className="font-mono text-[12px] text-[#BFC2CA]">{r.collection}</span> },
    { key: 'docs', header: 'Indexed Docs', render: (r) => <span className="tabular-nums text-[#F4F4F5]">{r.indexed_documents ?? 0}</span> },
    { key: 'ver', header: 'Version', render: (r) => <span className="font-mono text-[12px] text-[#858994]">{r.version || '—'}</span> },
    {
      key: 'st',
      header: 'Status',
      render: (r) => (
        <span className="text-[12px]" style={{ color: r.status === 'ready' || r.status === 'synced' ? '#7BA655' : '#D6B34B' }}>
          {r.status || 'indexed'}
        </span>
      ),
    },
    { key: 'sync', header: 'Last Synced', render: (r) => <span className="tabular-nums text-[12px] text-[#858994]">{formatTimestamp(r.last_synced)}</span> },
  ];

  const evalData = modelMetricsQ.data?.evaluation || {};
  const bestTest = evalData.best_test_metrics || {};
  const modelEntries = Object.entries(evalData.models || {});
  const matrix: number[][] = bestTest.confusion_matrix || [];
  const classNames: string[] = bestTest.class_names || [];
  const rawFi = bestTest.feature_importance;
  const featImp: Array<[string, number]> = Array.isArray(rawFi)
    ? rawFi
        .map((x: any) => [String(x?.feature ?? x?.name ?? ''), Number(x?.importance ?? x?.score ?? 0)] as [string, number])
        .filter(([f, s]) => Boolean(f) && Number.isFinite(s))
        .slice(0, 8)
    : Object.entries(rawFi || {})
        .map(([k, v]) => [k, Number(v)] as [string, number])
        .filter(([, s]) => Number.isFinite(s))
        .slice(0, 8);

  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <h1 className="text-[22px] font-semibold text-[#F4F4F5] m-0">Threat Intelligence &amp; ML Analytics</h1>
          <p className="text-[12px] text-[#858994] m-0">
            ChromaDB Hybrid Agentic RAG ({collectionsQ.data?.total_documents ?? 0} docs), ML Model Evaluation, and Generalization Audits
          </p>
        </div>
        <div className="text-[12px] text-[#BFC2CA]">
          Embedding: <span className="font-mono">{collectionsQ.data?.embedding_model || 'sentence-transformers/all-MiniLM-L6-v2'}</span>
        </div>
      </div>

      {actionMsg && (
        <div className="px-3 py-1.5 bg-[#26364B] border border-[#55779B] text-[12.5px] text-[#F4F4F5]">
          {actionMsg}
        </div>
      )}

      <SecondaryNavigation
        activeKey={tab}
        onSelect={(k) => setTab(k as any)}
        tabs={[
          { key: 'knowledge', label: 'Knowledge Intelligence', badge: collectionsQ.data?.total_documents ?? 0 },
          { key: 'models', label: 'Model Analytics', badge: modelStatusQ.data?.best_model || 'ML' },
          { key: 'generalization', label: 'Model Generalization' },
          { key: 'rag', label: 'RAG Evaluation' },
        ]}
      />

      {tab === 'knowledge' && (
        <div className="space-y-3">
          {/* Collection summary row */}
          <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-2.5">
            {Object.entries(collectionsQ.data?.collections || {}).map(([col, cnt]) => (
              <button
                key={col}
                type="button"
                onClick={() => setSelectedCollection((prev) => (prev === col ? '' : col))}
                className={`text-left p-2.5 border transition-colors ${
                  selectedCollection === col ? 'bg-[#26364B] border-[#55779B]' : 'bg-[#22252E] border-[#383C45] hover:border-[#484D58]'
                }`}
              >
                <div className="text-[11px] font-mono text-[#858994] truncate">{col}</div>
                <div className="text-[22px] font-semibold text-[#F4F4F5] tabular-nums mt-0.5">{String(cnt)}</div>
              </button>
            ))}
          </div>

          {/* Search & Quick Lookups */}
          <SiemPanel
            title="Hybrid Knowledge Search & Exact Identifier Lookup"
            subtitle="ChromaDB semantic + BM25 + RRF + Exact CVE / MITRE lookup"
            headerRight={
              isAdmin && (
                <div className="flex gap-1.5">
                  <button type="button" onClick={() => triggerSync(false)} className="siem-btn siem-btn-secondary py-1 text-[12px]">
                    <RefreshCw className="w-3.5 h-3.5" /> Sync Sources
                  </button>
                  <button type="button" onClick={() => triggerSync(true)} className="siem-btn siem-btn-secondary py-1 text-[12px]">
                    <Database className="w-3.5 h-3.5" /> Reindex
                  </button>
                </div>
              )
            }
            bodyClassName="p-3 space-y-3"
          >
            <div className="flex flex-wrap gap-2 items-center">
              <input
                value={queryText}
                onChange={(e) => setQueryText(e.target.value)}
                onKeyDown={(e) => e.key === 'Enter' && runSearch()}
                placeholder="Query CVE ID (CVE-2021-44228), MITRE technique (T1110), NIST or OWASP guidance..."
                className="siem-input flex-1 min-w-[260px]"
              />
              <select value={selectedCollection} onChange={(e) => setSelectedCollection(e.target.value)} className="siem-select">
                <option value="">All Collections</option>
                {Object.keys(collectionsQ.data?.collections || {}).map((c) => (
                  <option key={c} value={c}>{c}</option>
                ))}
              </select>
              <select value={retrievalMode} onChange={(e) => setRetrievalMode(e.target.value)} className="siem-select">
                <option value="hybrid">Hybrid (Vector + BM25 + Exact)</option>
                <option value="vector">Vector Only</option>
              </select>
              <button type="button" disabled={searchBusy} onClick={() => runSearch()} className="siem-btn siem-btn-primary">
                <Search className="w-3.5 h-3.5" /> {searchBusy ? 'Searching...' : 'Retrieve Evidence'}
              </button>
            </div>

            <div className="flex flex-wrap gap-2 text-[12px]">
              <span className="text-[#858994]">Quick lookups:</span>
              {['CVE-2021-44228', 'T1110', 'NIST SP 800-61 incident response', 'SSH brute force detection sigma'].map((preset) => (
                <button
                  key={preset}
                  type="button"
                  onClick={() => {
                    setQueryText(preset);
                    runSearch(preset);
                  }}
                  className="px-2 py-0.5 bg-[#1B1E26] border border-[#383C45] text-[#BFC2CA] hover:text-[#F4F4F5]"
                >
                  {preset}
                </button>
              ))}
            </div>

            {syncProgressQ.data && syncProgressQ.data.status !== 'idle' && (
              <div className="p-2 bg-[#1B1E26] border border-[#383C45] text-[12px] text-[#BFC2CA]">
                Knowledge Sync Status: <strong className="text-[#F4F4F5]">{syncProgressQ.data.status}</strong> ({syncProgressQ.data.progress_percent ?? 0}%)
              </div>
            )}

            {searchResult && (
              <div className="space-y-2 border-t border-[#383C45] pt-3">
                <div className="flex flex-wrap items-center justify-between gap-2 text-[12.5px]">
                  <span className="text-[#BFC2CA]">
                    Hits: <strong className="text-[#F4F4F5]">{searchResult.total_hits}</strong> | Latency:{' '}
                    <span className="tabular-nums">{Number(searchResult.retrieval_latency_ms || 0).toFixed(1)} ms</span>
                  </span>
                  {searchResult.insufficient_knowledge && (
                    <span className="px-2 py-0.5 bg-[#A32620]/30 border border-[#A32620] text-[#E65A50]">
                      Insufficient Knowledge: {searchResult.sufficiency_reason || 'Low relevance or abstained'}
                    </span>
                  )}
                </div>

                <div className="space-y-2">
                  {(searchResult.results || []).map((hit: CitationItem, i: number) => (
                    <div key={i} className="p-2.5 bg-[#1B1E26] border border-[#383C45] space-y-1">
                      <div className="flex flex-wrap items-center justify-between gap-2 text-[12px]">
                        <span className="font-semibold text-[#F4F4F5]">
                          {hit.title || hit.document_id || `Result #${i + 1}`}
                        </span>
                        <div className="flex items-center gap-2 font-mono text-[11px] text-[#858994]">
                          {hit.collection && <span>[{hit.collection}]</span>}
                          {hit.cve_id && <span className="text-[#E65A50]">{hit.cve_id}</span>}
                          {hit.mitre_technique_id && <span className="text-[#ED8C32]">{hit.mitre_technique_id}</span>}
                          <span>score={Number(hit.rrf_score ?? hit.score ?? 0).toFixed(3)}</span>
                        </div>
                      </div>
                      <p className="text-[12.5px] text-[#BFC2CA] m-0 whitespace-pre-wrap">
                        {hit.excerpt || hit.content || '—'}
                      </p>
                      {hit.source_url && (
                        <a
                          href={hit.source_url}
                          target="_blank"
                          rel="noreferrer"
                          className="inline-flex items-center gap-1 text-[11.5px] text-[#7BA655] hover:underline"
                        >
                          {hit.source_url} <ExternalLink className="w-3 h-3" />
                        </a>
                      )}
                    </div>
                  ))}
                </div>
              </div>
            )}
          </SiemPanel>

          <SiemPanel title="Indexed Knowledge Sources" subtitle="Manifest versions & collection counts">
            <SecurityTable
              columns={sourceCols}
              rows={sourcesQ.data?.sources || []}
              rowKey={(r, i) => r.id || String(i)}
            />
          </SiemPanel>
        </div>
      )}

      {tab === 'models' && (
        <div className="space-y-3">
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-2.5">
            <div className="siem-panel p-3">
              <div className="text-[11px] text-[#858994] uppercase">Best Selected Model</div>
              <div className="text-[20px] font-semibold text-[#F4F4F5] mt-1">{modelStatusQ.data?.best_model || '—'}</div>
              <div className="text-[11.5px] text-[#858994] mt-0.5">Dataset: {modelStatusQ.data?.active_dataset || '—'}</div>
            </div>
            <div className="siem-panel p-3">
              <div className="text-[11px] text-[#858994] uppercase">Test Accuracy</div>
              <div className="text-[20px] font-semibold text-[#7BA655] tabular-nums mt-1">
                {bestTest.accuracy !== undefined ? `${(Number(bestTest.accuracy) * 100).toFixed(2)}%` : '—'}
              </div>
              <div className="text-[11.5px] text-[#858994] mt-0.5">Weighted F1: {bestTest.f1_weighted !== undefined ? `${(Number(bestTest.f1_weighted) * 100).toFixed(2)}%` : '—'}</div>
            </div>
            <div className="siem-panel p-3">
              <div className="text-[11px] text-[#858994] uppercase">False Positive Rate</div>
              <div className="text-[20px] font-semibold text-[#ED8C32] tabular-nums mt-1">
                {bestTest.false_positive_rate !== undefined ? `${(Number(bestTest.false_positive_rate) * 100).toFixed(3)}%` : '—'}
              </div>
              <div className="text-[11.5px] text-[#858994] mt-0.5">FNR: {bestTest.false_negative_rate !== undefined ? `${(Number(bestTest.false_negative_rate) * 100).toFixed(3)}%` : '—'}</div>
            </div>
            <div className="siem-panel p-3">
              <div className="text-[11px] text-[#858994] uppercase">Model Version</div>
              <div className="text-[16px] font-mono text-[#F4F4F5] mt-1">{modelStatusQ.data?.model_version || '—'}</div>
              <div className="text-[11.5px] text-[#858994] mt-0.5">Trained: {formatTimestamp(modelStatusQ.data?.trained_at)}</div>
            </div>
          </div>

          <SiemPanel title="Supervised & Anomaly Model Comparison" subtitle={modelStatusQ.data?.selection_rationale || 'Validation & test set evaluation'}>
            <SecurityTable
              columns={[
                { key: 'name', header: 'Model', render: ([name]) => <span className="font-semibold text-[#F4F4F5]">{name}</span> },
                { key: 'acc', header: 'Accuracy', render: ([, m]: any) => <span className="tabular-nums">{m.test_metrics?.accuracy !== undefined ? `${(m.test_metrics.accuracy * 100).toFixed(2)}%` : '—'}</span> },
                { key: 'f1w', header: 'Weighted F1', render: ([, m]: any) => <span className="tabular-nums">{m.test_metrics?.f1_weighted !== undefined ? `${(m.test_metrics.f1_weighted * 100).toFixed(2)}%` : '—'}</span> },
                { key: 'f1m', header: 'Macro F1', render: ([, m]: any) => <span className="tabular-nums">{m.test_metrics?.f1_macro !== undefined ? `${(m.test_metrics.f1_macro * 100).toFixed(2)}%` : '—'}</span> },
                { key: 'fpr', header: 'FPR', render: ([, m]: any) => <span className="tabular-nums">{m.test_metrics?.false_positive_rate !== undefined ? `${(m.test_metrics.false_positive_rate * 100).toFixed(3)}%` : '—'}</span> },
                { key: 'lat', header: 'Latency (ms/sample)', render: ([, m]: any) => {
                  const lat = m.test_metrics?.inference_latency_ms_per_sample ?? m.test_metrics?.inference_latency_ms;
                  return <span className="tabular-nums">{lat !== undefined ? Number(lat).toFixed(4) : '—'}</span>;
                } },
              ]}
              rows={modelEntries}
              rowKey={([name]) => name}
            />
          </SiemPanel>

          <div className="grid grid-cols-1 lg:grid-cols-2 gap-2.5">
            <SiemPanel title="Confusion Matrix" subtitle="Holdout test evaluation" bodyClassName="p-3 overflow-x-auto">
              {matrix.length === 0 ? (
                <div className="text-[12.5px] text-[#858994]">Confusion matrix not available.</div>
              ) : (
                <table className="siem-table">
                  <thead>
                    <tr>
                      <th>True \ Pred</th>
                      {classNames.map((cn) => (
                        <th key={cn}>{cn}</th>
                      ))}
                    </tr>
                  </thead>
                  <tbody>
                    {matrix.map((row, rIdx) => (
                      <tr key={rIdx}>
                        <td className="font-semibold text-[#F4F4F5]">{classNames[rIdx] || rIdx}</td>
                        {row.map((val, cIdx) => (
                          <td
                            key={cIdx}
                            className="tabular-nums text-center"
                            style={{ backgroundColor: rIdx === cIdx && val > 0 ? 'rgba(82,134,59,0.22)' : undefined }}
                          >
                            {val}
                          </td>
                        ))}
                      </tr>
                    ))}
                  </tbody>
                </table>
              )}
            </SiemPanel>

            <SiemPanel title="Top Feature Importances" subtitle="Model feature contribution" bodyClassName="p-3 space-y-1.5">
              {featImp.length === 0 ? (
                <div className="text-[12.5px] text-[#858994]">Feature importance not available for current artifact.</div>
              ) : (
                featImp.map(([feat, score]) => {
                  const pct = Math.min(100, Math.max(2, Number(score) * 100));
                  return (
                    <div key={feat} className="space-y-0.5 text-[12px]">
                      <div className="flex justify-between text-[#BFC2CA]">
                        <span className="font-mono truncate">{feat}</span>
                        <span className="tabular-nums">{(Number(score) * 100).toFixed(2)}%</span>
                      </div>
                      <div className="h-1.5 bg-[#1B1E26] border border-[#383C45]">
                        <div className="h-full bg-[#ED8C32]" style={{ width: `${pct}%` }} />
                      </div>
                    </div>
                  );
                })
              )}
            </SiemPanel>
          </div>

          <SiemPanel
            title="Model Registry & Promotion Governance"
            subtitle={`Active: ${registryQ.data?.active_version || modelStatusQ.data?.model_version || 'N/A'} | Rollback: ${registryQ.data?.rollback_version || 'N/A'}`}
            headerRight={
              isAdmin && registryQ.data?.rollback_available ? (
                <button type="button" onClick={handleRollbackModel} className="siem-btn text-[12px]">
                  Rollback Model
                </button>
              ) : (
                <span className="text-[11px] text-[#858994]">
                  {isAdmin ? 'Admin promotion & rollback enabled' : 'Administrator role required for promotion'}
                </span>
              )
            }
          >
            <SecurityTable<any>
              columns={[
                { key: 'ver', header: 'Model Version', render: (r) => <span className="font-mono text-[12px] text-[#F4F4F5]">{r.model_version}</span> },
                { key: 'alg', header: 'Algorithm', render: (r) => <span>{r.algorithm}</span> },
                { key: 'ds', header: 'Dataset', render: (r) => <span className="font-mono text-[12px]">{r.dataset}</span> },
                { key: 'cal', header: 'Calibration', render: (r) => <span className="text-[12px]">{r.calibrated ? r.calibration_method : 'uncalibrated'}</span> },
                {
                  key: 'int',
                  header: 'Checksum Integrity',
                  render: (r) => (
                    <span className="text-[12px]" style={{ color: r.integrity?.ok ? '#7BA655' : '#E65A50' }}>
                      {r.integrity?.ok ? 'verified' : 'mismatch'}
                    </span>
                  ),
                },
                {
                  key: 'elig',
                  header: 'Eligibility',
                  render: (r) => (
                    <span className="text-[12px]" style={{ color: r.promotion_eligibility?.passed ? '#7BA655' : '#D6B34B' }}>
                      {r.promotion_eligibility?.passed ? 'eligible' : 'hold'}
                    </span>
                  ),
                },
                {
                  key: 'st',
                  header: 'Status / Action',
                  render: (r) =>
                    r.promotion_status === 'active' ? (
                      <span className="text-[12px] font-semibold text-[#7BA655]">active</span>
                    ) : isAdmin ? (
                      <button type="button" onClick={() => handlePromoteModel(r.model_version)} className="siem-btn text-[11.5px]">
                        Promote
                      </button>
                    ) : (
                      <span className="text-[12px] text-[#858994]">{r.promotion_status}</span>
                    ),
                },
              ]}
              rows={registryQ.data?.versions || []}
              rowKey={(r) => r.model_version}
              emptyMessage="No model versions registered."
            />
          </SiemPanel>

          <SiemPanel title="Probability Calibration Evaluation" subtitle="Reliability calibration metrics (Stratified Holdout)" bodyClassName="p-3">
            {calibrationQ.data?.available ? (
              <div className="grid grid-cols-1 md:grid-cols-3 gap-2.5 text-[12px]">
                {Object.entries(calibrationQ.data.stratified_holdout || {}).map(([name, m]: any) => (
                  <div key={name} className="p-2.5 bg-[#1B1E26] border border-[#383C45] space-y-1">
                    <div className="font-mono text-[#F4F4F5] font-semibold">{name}</div>
                    <div className="text-[#BFC2CA] tabular-nums">Brier Score: {m.brier_score ?? 'N/A'}</div>
                    <div className="text-[#BFC2CA] tabular-nums">ECE (10-bin): {m.ece ?? 'N/A'}</div>
                    <div className="text-[#BFC2CA] tabular-nums">Log Loss: {m.log_loss ?? 'N/A'}</div>
                  </div>
                ))}
              </div>
            ) : (
              <div className="text-[12.5px] text-[#858994]">Calibration evaluation metrics unavailable.</div>
            )}
          </SiemPanel>

          <SiemPanel title="Exploratory Data Analysis Visualizations" subtitle={`${edaPlotsQ.data?.plots_count ?? 0} generated plots`} bodyClassName="p-3">
            <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-2.5">
              {(edaPlotsQ.data?.plots || []).map((p) => (
                <div key={p.name} className="bg-[#1B1E26] border border-[#383C45] p-2">
                  <div className="text-[12px] font-mono text-[#BFC2CA] mb-1.5 truncate">{p.name}</div>
                  <img src={p.url} alt={p.name} className="w-full h-44 object-contain bg-[#11141B]" />
                </div>
              ))}
            </div>
          </SiemPanel>
        </div>
      )}

      {tab === 'generalization' && (
        <div className="space-y-3">
          <div className="px-3 py-2 bg-[#A32620]/20 border border-[#A32620] text-[12.5px] text-[#F4F4F5]">
            Honest Generalization Notice: Supervised classifiers generalize poorly to unseen capture-day attack families absent from training data.{' '}
            {(genQ.data?.dataset_limitations || []).join(' ')}
          </div>

          {genQ.data?.phase7_ml_generalization && (
            <SiemPanel
              title="Phase 7 Generalization Splits & Shortcut Audit"
              subtitle={`Deduplicated CSE-CIC-IDS2018 rows: ${genQ.data.phase7_ml_generalization.deduplicated_rows ?? 'N/A'} | Shortcut risk features removed in engineered mode: ${(genQ.data.phase7_ml_generalization.feature_shortcut_audit?.shortcut_risk_columns || []).join(', ') || 'none'}`}
              bodyClassName="p-3"
            >
              <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-2.5 text-[12px]">
                {Object.entries(genQ.data.phase7_ml_generalization.splits_summary || {}).map(([splitName, modes]: any) => (
                  <div key={splitName} className="p-2.5 bg-[#1B1E26] border border-[#383C45] space-y-1">
                    <div className="font-semibold text-[#F4F4F5]">{splitName}</div>
                    {Object.entries(modes || {}).map(([modeKey, val]: any) => (
                      <div key={modeKey} className="text-[#BFC2CA] tabular-nums border-t border-[#383C45]/60 pt-1">
                        <span className="font-mono text-[#ED8C32]">{modeKey}</span>: Acc {val.binary_metrics?.accuracy ?? val.multiclass_shared_metrics?.accuracy ?? 'N/A'} | Macro F1 {val.multiclass_shared_metrics?.f1_macro ?? 'N/A'} | Benign FPR {val.binary_metrics?.benign_fpr ?? 'N/A'}
                      </div>
                    ))}
                  </div>
                ))}
              </div>
            </SiemPanel>
          )}

          {genQ.data?.phase7_unknown_threat?.leave_one_capture_day_out && (
            <SiemPanel title="Leave-One-Capture-Day-Out (LODO) Unknown-Attack Recall vs Fixed Benign FPR" bodyClassName="p-3">
              <div className="grid grid-cols-1 md:grid-cols-3 gap-2.5 text-[12px]">
                {Object.entries(genQ.data.phase7_unknown_threat.leave_one_capture_day_out).map(([dayName, info]: any) => {
                  const fpr5 = info?.engineered_fixed_fpr?.fpr_5pct || info?.raw_xgb_fixed_fpr?.fpr_5pct || {};
                  return (
                    <div key={dayName} className="p-2.5 bg-[#1B1E26] border border-[#383C45] space-y-1">
                      <div className="font-mono text-[#F4F4F5] truncate" title={dayName}>{dayName}</div>
                      <div className="text-[#858994]">Excluded: {(info.excluded_attacks || []).join(', ') || 'N/A'}</div>
                      <div className="text-[#7BA655] tabular-nums">Unknown Recall @5% val FPR: {fpr5.unknown_threat_recall ?? 'N/A'}</div>
                      <div className="text-[#ED8C32] tabular-nums">Measured Benign FPR: {fpr5.measured_benign_fpr ?? 'N/A'} | FNR: {fpr5.fnr ?? 'N/A'}</div>
                    </div>
                  );
                })}
              </div>
            </SiemPanel>
          )}

          <div className="grid grid-cols-1 lg:grid-cols-2 gap-2.5">
            <SiemPanel title="Phase 4 ML Generalization Audit" subtitle="Capture-day & grouped-flow holdout" bodyClassName="p-3">
              <pre className="text-[11.5px] font-mono text-[#BFC2CA] bg-[#1B1E26] p-2.5 border border-[#383C45] overflow-auto max-h-[420px] m-0">
                {JSON.stringify(genQ.data?.ml_generalization_audit || { note: 'Audit file not found' }, null, 2)}
              </pre>
            </SiemPanel>

            <SiemPanel title="Phase 5 Unknown-Threat Layered Evaluation" subtitle="Supervised vs 5-layer combined pipeline" bodyClassName="p-3">
              <pre className="text-[11.5px] font-mono text-[#BFC2CA] bg-[#1B1E26] p-2.5 border border-[#383C45] overflow-auto max-h-[420px] m-0">
                {JSON.stringify(genQ.data?.unknown_threat_evaluation || { note: 'Unknown-threat evaluation not found' }, null, 2)}
              </pre>
            </SiemPanel>
          </div>
        </div>
      )}

      {tab === 'rag' && (
        <div className="space-y-3">
          {genQ.data?.phase7_rag_performance ? (
            <div className="grid grid-cols-2 sm:grid-cols-4 lg:grid-cols-6 gap-2.5">
              <div className="siem-panel p-2.5">
                <div className="text-[11px] text-[#858994] uppercase">Cold Retrieval Latency</div>
                <div className="text-[17px] font-semibold text-[#F4F4F5] tabular-nums mt-0.5">
                  {genQ.data.phase7_rag_performance.frozen_phase7_set_cold_uncached?.mean_latency_ms ?? 'N/A'} ms
                </div>
              </div>
              <div className="siem-panel p-2.5">
                <div className="text-[11px] text-[#858994] uppercase">Warm Cached Latency</div>
                <div className="text-[17px] font-semibold text-[#7BA655] tabular-nums mt-0.5">
                  {genQ.data.phase7_rag_performance.frozen_phase7_set_warm_cached?.mean_latency_ms ?? 'N/A'} ms
                </div>
              </div>
              <div className="siem-panel p-2.5">
                <div className="text-[11px] text-[#858994] uppercase">Recall@5 / MRR</div>
                <div className="text-[17px] font-semibold text-[#F4F4F5] tabular-nums mt-0.5">
                  {genQ.data.phase7_rag_performance.frozen_phase7_set_cold_uncached?.recall_at_k ?? 'N/A'} / {genQ.data.phase7_rag_performance.frozen_phase7_set_cold_uncached?.mrr ?? 'N/A'}
                </div>
              </div>
              <div className="siem-panel p-2.5">
                <div className="text-[11px] text-[#858994] uppercase">Citation Correctness</div>
                <div className="text-[17px] font-semibold text-[#7BA655] tabular-nums mt-0.5">
                  {genQ.data.phase7_rag_performance.frozen_phase7_set_cold_uncached?.citation_correctness ?? 'N/A'}
                </div>
              </div>
              <div className="siem-panel p-2.5">
                <div className="text-[11px] text-[#858994] uppercase">Insufficient Evidence</div>
                <div className="text-[17px] font-semibold text-[#7BA655] tabular-nums mt-0.5">
                  {genQ.data.phase7_rag_performance.frozen_phase7_set_cold_uncached?.insufficient_evidence_handling ?? 'N/A'}
                </div>
              </div>
              <div className="siem-panel p-2.5">
                <div className="text-[11px] text-[#858994] uppercase">Cache Invalidation</div>
                <div className="text-[14px] font-mono text-[#ED8C32] tabular-nums mt-0.5">
                  kb_v{genQ.data.phase7_rag_performance.index_status?.kb_version ?? 'N/A'}
                </div>
              </div>
            </div>
          ) : null}

          <div className="grid grid-cols-1 lg:grid-cols-2 gap-2.5">
            <SiemPanel title="Baseline vs Hybrid RAG Benchmark (30+ queries)" subtitle="Recall@K, Precision@K, MRR & Latency" bodyClassName="p-3">
              <pre className="text-[11.5px] font-mono text-[#BFC2CA] bg-[#1B1E26] p-2.5 border border-[#383C45] overflow-auto max-h-[440px] m-0">
                {JSON.stringify(ragEvalQ.data || { note: 'Run scripts/evaluate_rag.py to generate rag_evaluation.json' }, null, 2)}
              </pre>
            </SiemPanel>

            <SiemPanel title="Unseen & Held-Out RAG Evaluation" subtitle="Insufficient-evidence abstention & citations" bodyClassName="p-3">
              <pre className="text-[11.5px] font-mono text-[#BFC2CA] bg-[#1B1E26] p-2.5 border border-[#383C45] overflow-auto max-h-[440px] m-0">
                {JSON.stringify(unseenRagEvalQ.data || { note: 'unseen_rag_evaluation.json not found' }, null, 2)}
              </pre>
            </SiemPanel>
          </div>
        </div>
      )}
    </div>
  );
}
