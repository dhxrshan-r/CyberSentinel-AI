import React, { useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { Download, FileText } from 'lucide-react';
import { reportsApi } from '../api/reports';
import { SecondaryNavigation } from '../components/layout/SecondaryNavigation';
import { ColumnDef, SecurityTable } from '../components/siem/SecurityTable';
import { SeverityLabel } from '../components/siem/SeverityLabel';
import { SiemPanel } from '../components/siem/SiemPanel';
import { formatTimestamp } from '../utils/formatters';

function triggerDownload(blob: Blob, filename: string) {
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}

export function ReportsPage() {
  const [tab, setTab] = useState<'incidents' | 'model_eval' | 'knowledge_eval' | 'system_audit'>('incidents');
  const [previewName, setPreviewName] = useState<string | null>(null);
  const [previewText, setPreviewText] = useState<string>('');
  const [downloadErr, setDownloadErr] = useState<string | null>(null);

  const catalogQ = useQuery({ queryKey: ['reports-catalog'], queryFn: reportsApi.catalog });

  const openArtifactPreview = async (filename: string) => {
    setPreviewName(filename);
    setDownloadErr(null);
    try {
      const txt = await reportsApi.getArtifactText(filename);
      setPreviewText(txt);
    } catch (e: any) {
      setPreviewText(`Unable to load ${filename}: ${e.message}`);
    }
  };

  const downloadPdf = async (kind: 'investigation' | 'legacy', id: string) => {
    setDownloadErr(null);
    try {
      const blob =
        kind === 'investigation'
          ? await reportsApi.downloadInvestigationPdf(id)
          : await reportsApi.downloadLegacyIncidentPdf(id);
      triggerDownload(blob, `${id}_report.pdf`);
    } catch (e: any) {
      setDownloadErr(e.message || 'PDF download failed.');
    }
  };

  const artifacts = catalogQ.data?.artifact_reports || [];
  const modelArtifacts = artifacts.filter((a) => a.name.includes('ml_') || a.name.includes('unknown_') || a.name.includes('dataset_') || a.name.includes('phase2'));
  const kbArtifacts = artifacts.filter((a) => a.name.includes('rag_') || a.name.includes('knowledge_') || a.name.includes('phase3'));
  const auditArtifacts = artifacts.filter((a) => a.name.includes('audit') || a.name.includes('phase4') || a.name.includes('phase5') || a.name.includes('phase6'));

  const artifactCols: ColumnDef<any>[] = [
    { key: 'name', header: 'Report Artifact', render: (r) => <span className="font-mono text-[#F4F4F5]">{r.name}</span> },
    { key: 'fmt', header: 'Format', render: (r) => <span className="uppercase text-[11.5px] text-[#BFC2CA]">{r.format}</span> },
    { key: 'sz', header: 'Size', render: (r) => <span className="tabular-nums text-[#858994]">{(Number(r.size_bytes || 0) / 1024).toFixed(1)} KB</span> },
    { key: 'mod', header: 'Modified', render: (r) => <span className="tabular-nums text-[12px] text-[#858994]">{formatTimestamp(r.modified_at)}</span> },
    {
      key: 'act',
      header: 'Inspect',
      render: (r) => (
        <button type="button" onClick={() => openArtifactPreview(r.name)} className="siem-btn siem-btn-secondary py-0.5 px-2 text-[11.5px]">
          <FileText className="w-3 h-3" /> Preview
        </button>
      ),
    },
  ];

  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <h1 className="text-[22px] font-semibold text-[#F4F4F5] m-0">Security &amp; Compliance Reports</h1>
          <p className="text-[12px] text-[#858994] m-0">
            Evidence-backed Incident PDF exports, ML generalization audits, RAG benchmarks, and system verification artifacts
          </p>
        </div>
      </div>

      {downloadErr && (
        <div className="px-3 py-1.5 bg-[#A32620]/25 border border-[#A32620] text-[12.5px] text-[#F4F4F5]">
          {downloadErr}
        </div>
      )}

      <SecondaryNavigation
        activeKey={tab}
        onSelect={(k) => setTab(k as any)}
        tabs={[
          { key: 'incidents', label: 'Incident Reports', badge: (catalogQ.data?.investigations?.length || 0) + (catalogQ.data?.legacy_incidents?.length || 0) },
          { key: 'model_eval', label: 'Model Evaluation', badge: modelArtifacts.length },
          { key: 'knowledge_eval', label: 'Knowledge Evaluation', badge: kbArtifacts.length },
          { key: 'system_audit', label: 'System Audit', badge: auditArtifacts.length },
        ]}
      />

      {tab === 'incidents' && (
        <div className="space-y-3">
          <SiemPanel title="LangGraph Autonomous Investigations (PDF Export)" subtitle="Evidence, MITRE/CVE citations, execution trace & approval status">
            <SecurityTable
              columns={[
                { key: 'id', header: 'Investigation ID', render: (r) => <span className="font-mono text-[#F4F4F5]">{r.investigation_id}</span> },
                { key: 'type', header: 'Incident Type', render: (r) => <span className="text-[#BFC2CA]">{r.incident_type || '—'}</span> },
                { key: 'status', header: 'Status', render: (r) => <span className="text-[12px]">{r.status}</span> },
                { key: 'mode', header: 'Execution Mode', render: (r) => <span className="font-mono text-[11.5px] text-[#7BA655]">{r.execution_mode || '—'}</span> },
                { key: 'upd', header: 'Updated', render: (r) => <span className="tabular-nums text-[12px] text-[#858994]">{formatTimestamp(r.updated_at)}</span> },
                {
                  key: 'pdf',
                  header: 'Export PDF',
                  render: (r) => (
                    <button
                      type="button"
                      onClick={() => downloadPdf('investigation', r.investigation_id)}
                      className="siem-btn siem-btn-primary py-0.5 px-2 text-[11.5px]"
                    >
                      <Download className="w-3 h-3" /> PDF
                    </button>
                  ),
                },
              ]}
              rows={catalogQ.data?.investigations || []}
              rowKey={(r) => r.investigation_id}
              emptyMessage="No LangGraph investigations recorded yet."
            />
          </SiemPanel>

          <SiemPanel title="Legacy Incident Records (PDF Export)" subtitle="Workflow incidents stored in SQLite">
            <SecurityTable
              columns={[
                { key: 'id', header: 'Incident ID', render: (r) => <span className="font-mono text-[#F4F4F5]">{r.id}</span> },
                { key: 'sev', header: 'Severity', render: (r) => <SeverityLabel severity={r.severity || 'Medium'} /> },
                { key: 'status', header: 'Status', render: (r) => <span className="text-[12px]">{r.status}</span> },
                { key: 'src', header: 'Source', render: (r) => <span className="text-[#BFC2CA]">{r.source || '—'}</span> },
                { key: 'ts', header: 'Timestamp', render: (r) => <span className="tabular-nums text-[12px] text-[#858994]">{formatTimestamp(r.ts)}</span> },
                {
                  key: 'pdf',
                  header: 'Export PDF',
                  render: (r) => (
                    <button
                      type="button"
                      onClick={() => downloadPdf('legacy', r.id)}
                      className="siem-btn siem-btn-secondary py-0.5 px-2 text-[11.5px]"
                    >
                      <Download className="w-3 h-3" /> PDF
                    </button>
                  ),
                },
              ]}
              rows={catalogQ.data?.legacy_incidents || []}
              rowKey={(r) => r.id}
              emptyMessage="No legacy incident records."
            />
          </SiemPanel>
        </div>
      )}

      {tab === 'model_eval' && (
        <SiemPanel title="ML Model & Dataset Evaluation Artifacts" subtitle="reports/*.json & reports/*.md">
          <SecurityTable columns={artifactCols} rows={modelArtifacts} rowKey={(r) => r.name} />
        </SiemPanel>
      )}

      {tab === 'knowledge_eval' && (
        <SiemPanel title="RAG & Knowledge Audit Artifacts" subtitle="Baseline, unseen and held-out evaluations">
          <SecurityTable columns={artifactCols} rows={kbArtifacts} rowKey={(r) => r.name} />
        </SiemPanel>
      )}

      {tab === 'system_audit' && (
        <SiemPanel title="System Architecture & Phase Completion Audits" subtitle="Phase 4, Phase 5 & Phase 6 verification files">
          <SecurityTable columns={artifactCols} rows={auditArtifacts} rowKey={(r) => r.name} />
        </SiemPanel>
      )}

      {previewName && (
        <SiemPanel
          title={`Artifact Preview: ${previewName}`}
          headerRight={
            <button type="button" onClick={() => setPreviewName(null)} className="siem-btn siem-btn-secondary py-0.5 px-2 text-[11.5px]">
              Close
            </button>
          }
          bodyClassName="p-3"
        >
          <pre className="text-[11.5px] font-mono text-[#BFC2CA] bg-[#1B1E26] p-3 border border-[#383C45] overflow-auto max-h-[460px] m-0 whitespace-pre-wrap">
            {previewText}
          </pre>
        </SiemPanel>
      )}
    </div>
  );
}
