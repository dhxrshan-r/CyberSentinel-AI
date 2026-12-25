import React, { useMemo, useState } from 'react';
import { Background, Controls, MarkerType, ReactFlow, type Edge, type Node } from '@xyflow/react';
import '@xyflow/react/dist/style.css';

const STATE_COLORS: Record<string, string> = {
  pending: '#484D58',
  running: '#55779B',
  completed: '#427B2E',
  done: '#427B2E',
  failed: '#A32620',
  waiting_for_approval: '#D48B08',
  skipped: '#646975',
  replan: '#D48B08',
};

const DISPLAY_NAMES: Record<string, string> = {
  supervisor_plan: 'Supervisor Plan',
  log_analysis_agent: 'Log Analysis',
  threat_detection_agent: 'Threat Detection',
  memory_retrieval_agent: 'Memory Retrieval',
  investigation_agent: 'Investigation',
  knowledge_retrieval_agent: 'Knowledge Retrieval',
  evidence_validation: 'Evidence Validation',
  risk_assessment_agent: 'Risk Assessment',
  response_agent: 'Response Agent',
  approval_gate: 'Approval Gate',
  reporting_agent: 'Reporting Agent',
  unsupported_handler: 'Unsupported Input',
};

export function AgentWorkflowGraph({
  investigationPlan,
  executionPath,
  status,
  agentTraces,
  routingReason,
}: {
  investigationPlan: Array<{ step?: number; agent: string; status: string; revision?: number }>;
  executionPath: string[];
  status: string;
  agentTraces: Array<Record<string, any>>;
  routingReason?: string;
}) {
  const [selectedStep, setSelectedStep] = useState<Record<string, any> | null>(null);

  const { nodes, edges } = useMemo(() => {
    const stepList =
      investigationPlan && investigationPlan.length > 0
        ? investigationPlan.map((p) => p.agent)
        : executionPath;

    const fullSeq = ['supervisor_plan', ...stepList];
    const doneSet = new Set(executionPath);

    const nList: Node[] = fullSeq.map((agentKey, idx) => {
      const planItem = investigationPlan.find((p) => p.agent === agentKey);
      let nodeStatus = 'pending';
      if (agentKey === 'supervisor_plan') {
        nodeStatus = 'completed';
      } else if (doneSet.has(agentKey)) {
        nodeStatus = 'completed';
      } else if (planItem?.status === 'replan') {
        nodeStatus = 'replan';
      } else if (agentKey === 'approval_gate' && status === 'waiting_for_approval') {
        nodeStatus = 'waiting_for_approval';
      } else if (status === 'failed') {
        nodeStatus = 'failed';
      } else if (status === 'completed' || status === 'cancelled') {
        nodeStatus = 'skipped';
      }

      const col = idx % 4;
      const row = Math.floor(idx / 4);
      const bg = STATE_COLORS[nodeStatus] || '#484D58';

      return {
        id: `${agentKey}_${idx}`,
        data: {
          label: `${DISPLAY_NAMES[agentKey] || agentKey}\n[${nodeStatus.toUpperCase()}]`,
          agentKey,
          nodeStatus,
        },
        position: { x: col * 205 + 20, y: row * 105 + 20 },
        style: {
          background: bg,
          color: '#F4F4F5',
          border: '1px solid #11141B',
          borderRadius: '2px',
          fontSize: '12px',
          fontWeight: 600,
          width: 175,
          textAlign: 'center',
          padding: '8px 6px',
          whiteSpace: 'pre-line',
        },
      };
    });

    const eList: Edge[] = [];
    for (let i = 0; i < nList.length - 1; i++) {
      eList.push({
        id: `e_${i}`,
        source: nList[i].id,
        target: nList[i + 1].id,
        markerEnd: { type: MarkerType.ArrowClosed, color: '#858994' },
        style: { stroke: '#858994', strokeWidth: 1.5 },
      });
    }
    return { nodes: nList, edges: eList };
  }, [investigationPlan, executionPath, status]);

  return (
    <div className="space-y-2">
      {routingReason && (
        <div className="px-3 py-1.5 bg-[#1B1E26] border border-[#383C45] text-[12px] text-[#BFC2CA]">
          <strong className="text-[#F4F4F5]">Supervisor Routing Reason:</strong> {routingReason}
        </div>
      )}
      <div className="h-[310px] w-full bg-[#171A21] border border-[#383C45] rounded-[2px]">
        <ReactFlow
          nodes={nodes}
          edges={edges}
          fitView
          onNodeClick={(_ev, node) => {
            const key = String((node.data as any)?.agentKey || '');
            const matchedTrace = agentTraces.find(
              (t) =>
                String(t.agent_name || '').toLowerCase().includes(key.replace('_agent', '').replace('_', ' ')) ||
                String(t.selected_tool || '').includes(key),
            );
            setSelectedStep({
              node: DISPLAY_NAMES[key] || key,
              status: (node.data as any)?.nodeStatus,
              trace: matchedTrace || null,
            });
          }}
        >
          <Background color="#393D45" gap={18} />
          <Controls />
        </ReactFlow>
      </div>
      <div className="flex flex-wrap gap-3 text-[11.5px] text-[#BFC2CA]">
        {[
          ['Pending', '#484D58'],
          ['Running', '#55779B'],
          ['Completed', '#427B2E'],
          ['Waiting Approval', '#D48B08'],
          ['Failed', '#A32620'],
          ['Skipped', '#646975'],
        ].map(([lbl, hex]) => (
          <span key={lbl} className="inline-flex items-center gap-1.5">
            <span className="w-2.5 h-2.5 inline-block rounded-[1px]" style={{ backgroundColor: hex }} />
            {lbl}
          </span>
        ))}
      </div>
      {selectedStep && (
        <div className="p-2.5 bg-[#1B1E26] border border-[#383C45] rounded-[2px] text-[12px]">
          <div className="font-semibold text-[#F4F4F5] mb-1">
            Node Inspection: {selectedStep.node} ({selectedStep.status})
          </div>
          {selectedStep.trace ? (
            <div className="grid grid-cols-2 gap-2 text-[#BFC2CA]">
              <div>Tool: <span className="font-mono text-[#F4F4F5]">{selectedStep.trace.selected_tool || 'planner'}</span></div>
              <div>Duration: <span className="tabular-nums">{selectedStep.trace.duration_ms} ms</span></div>
              <div className="col-span-2">Decision Summary: {selectedStep.trace.output_summary || selectedStep.trace.routing_decision}</div>
            </div>
          ) : (
            <div className="text-[#858994]">No execution trace emitted for this node yet.</div>
          )}
        </div>
      )}
    </div>
  );
}
