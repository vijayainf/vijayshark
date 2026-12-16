"use client";

import { useState } from "react";
import { AlertOctagon, ArrowLeft, ArrowRight, Code2, GitCommitHorizontal } from "lucide-react";
import type { LadderDiagram as LadderDiagramType, LadderStep } from "@/types/ims";

interface Props {
  ladder: LadderDiagramType;
  onSelectFrame?: (frameNumber: number) => void;
}

export function LadderDiagram({ ladder, onSelectFrame }: Props) {
  const [mode, setMode] = useState<"visual" | "ascii" | "mermaid">("visual");
  const actorIndex = new Map(ladder.actors.map((a, idx) => [a.id, idx]));
  const colWidth = 175;
  const totalWidth = Math.max(640, ladder.actors.length * colWidth);

  return (
    <div className="rounded-xl border border-slate-800 bg-[#0e1526]">
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-800 px-4 py-3">
        <div className="flex items-center gap-2">
          <GitCommitHorizontal className="h-4 w-4 text-sky-400" />
          <h3 className="text-sm font-semibold text-white">IMS Signaling Ladder Diagram</h3>
          {ladder.failure_node && (
            <span className="inline-flex items-center gap-1 rounded bg-rose-500/15 px-2 py-0.5 text-xs font-semibold text-rose-300 ring-1 ring-rose-500/30">
              <AlertOctagon className="h-3 w-3" />
              Failure @ {ladder.failure_node} ({ladder.failure_label})
            </span>
          )}
        </div>
        <div className="flex items-center gap-1 rounded-lg bg-slate-900 p-1 ring-1 ring-slate-800">
          {(["visual", "ascii", "mermaid"] as const).map((tab) => (
            <button
              key={tab}
              type="button"
              onClick={() => setMode(tab)}
              className={`rounded-md px-2.5 py-1 text-xs font-medium capitalize transition-colors ${
                mode === tab ? "bg-sky-500/20 text-sky-300" : "text-slate-400 hover:text-white"
              }`}
            >
              {tab}
            </button>
          ))}
        </div>
      </div>

      {mode === "visual" && (
        <div className="overflow-x-auto p-4">
          <div style={{ minWidth: `${totalWidth}px` }}>
            {/* Actor Header Columns */}
            <div
              className="grid gap-2 border-b border-slate-800 pb-3"
              style={{ gridTemplateColumns: `repeat(${ladder.actors.length}, minmax(150px, 1fr))` }}
            >
              {ladder.actors.map((actor) => {
                const isFail = ladder.failure_node === actor.label;
                return (
                  <div
                    key={actor.id}
                    className={`rounded-lg px-2.5 py-2 text-center ring-1 ${
                      isFail
                        ? "bg-rose-500/15 ring-rose-500/50"
                        : "bg-slate-900/90 ring-slate-700/70"
                    }`}
                  >
                    <div className="text-xs font-bold text-white">{actor.label}</div>
                    <div className="text-[10px] font-medium text-sky-400">{actor.nf_type}</div>
                    {actor.ip_address && (
                      <div className="mt-0.5 font-mono text-[10px] text-slate-400">
                        {actor.ip_address}
                      </div>
                    )}
                  </div>
                );
              })}
            </div>

            {/* Steps Timeline */}
            <div className="relative mt-3 space-y-2">
              {ladder.steps.map((step: LadderStep) => {
                const fromIdx = actorIndex.get(step.from_actor) ?? 0;
                const toIdx = actorIndex.get(step.to_actor) ?? 0;
                const leftIdx = Math.min(fromIdx, toIdx);
                const rightIdx = Math.max(fromIdx, toIdx);
                const spanCols = Math.max(1, rightIdx - leftIdx);
                const leftPct = ((leftIdx + 0.5) / ladder.actors.length) * 100;
                const widthPct = (spanCols / ladder.actors.length) * 100;
                const goingRight = toIdx >= fromIdx;

                const colorClass = step.is_error
                  ? "border-rose-500 text-rose-300"
                  : step.protocol === "Diameter"
                  ? "border-violet-400 text-violet-300"
                  : step.is_request
                  ? "border-sky-400 text-sky-200"
                  : "border-emerald-400 text-emerald-300";

                return (
                  <button
                    key={step.sequence}
                    type="button"
                    onClick={() => onSelectFrame?.(step.frame_number)}
                    className="group relative flex w-full items-center py-2 text-left hover:bg-slate-800/30 rounded"
                  >
                    <div className="w-24 shrink-0 pl-1 font-mono text-[11px] text-slate-400">
                      #{step.frame_number} <span className="text-slate-600">+{step.rel_time_ms.toFixed(0)}ms</span>
                    </div>
                    <div className="relative flex-1">
                      <div
                        className="relative flex flex-col items-center"
                        style={{ marginLeft: `${leftPct}%`, width: `${Math.max(widthPct, 12)}%` }}
                      >
                        <div className="mb-1 flex items-center gap-1.5 text-xs font-medium">
                          <span
                            className={`rounded px-1.5 py-0.5 text-[10px] font-bold ${
                              step.protocol === "Diameter"
                                ? "bg-violet-500/20 text-violet-300"
                                : step.is_error
                                ? "bg-rose-500/20 text-rose-300"
                                : "bg-sky-500/15 text-sky-300"
                            }`}
                          >
                            {step.protocol}
                          </span>
                          <span className={step.is_error ? "font-semibold text-rose-300" : "text-slate-200"}>
                            {step.detail}
                          </span>
                        </div>
                        <div className={`relative w-full border-t-2 ${step.is_request ? "border-solid" : "border-dashed"} ${colorClass}`}>
                          {goingRight ? (
                            <ArrowRight className="absolute -right-1.5 -top-2.5 h-4 w-4" />
                          ) : (
                            <ArrowLeft className="absolute -left-1.5 -top-2.5 h-4 w-4" />
                          )}
                        </div>
                      </div>
                    </div>
                  </button>
                );
              })}
            </div>
          </div>
        </div>
      )}

      {mode === "ascii" && (
        <pre className="overflow-x-auto p-4 font-mono text-xs leading-relaxed text-slate-200">
          {ladder.ascii_diagram}
        </pre>
      )}

      {mode === "mermaid" && (
        <div className="p-4">
          <div className="mb-2 flex items-center gap-1.5 text-xs text-slate-400">
            <Code2 className="h-3.5 w-3.5" />
            Mermaid Sequence Diagram Source
          </div>
          <pre className="overflow-x-auto rounded-lg bg-slate-950 p-3 font-mono text-xs text-sky-200">
            {ladder.mermaid_diagram}
          </pre>
        </div>
      )}
    </div>
  );
}
