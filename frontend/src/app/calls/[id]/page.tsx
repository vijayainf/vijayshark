"use client";

import { useEffect, useState } from "react";
import Link from "next/link";
import { useParams } from "next/navigation";
import {
  AlertTriangle,
  ArrowLeft,
  CheckCircle2,
  Cpu,
  Layers,
  ShieldAlert,
} from "lucide-react";
import { CopilotChat } from "@/components/CopilotChat";
import { LadderDiagram } from "@/components/LadderDiagram";
import { CallStateBadge } from "@/components/StateBadge";
import { imsApi } from "@/lib/api";
import type { SipCallDetail } from "@/types/ims";

export default function CallDetailPage() {
  const params = useParams<{ id: string }>();
  const [call, setCall] = useState<SipCallDetail | null>(null);
  const [selectedFrame, setSelectedFrame] = useState<number | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!params.id) return;
    imsApi
      .getCallDetail(params.id)
      .then(setCall)
      .catch((err) => setError(err instanceof Error ? err.message : "Failed to load call detail"));
  }, [params.id]);

  if (error) {
    return (
      <div className="rounded-xl border border-rose-500/30 bg-rose-500/10 p-6 text-sm text-rose-200">
        {error}
      </div>
    );
  }

  if (!call) {
    return <div className="p-8 text-sm text-slate-400">Loading correlated IMS call trace...</div>;
  }

  const rca = call.root_cause;

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <Link
            href="/calls"
            className="mb-2 inline-flex items-center gap-1.5 text-xs text-sky-400 hover:text-sky-300"
          >
            <ArrowLeft className="h-3.5 w-3.5" />
            Back to Call Explorer
          </Link>
          <div className="flex flex-wrap items-center gap-3">
            <h1 className="font-mono text-lg font-bold text-white break-all">{call.call_id}</h1>
            <CallStateBadge state={call.call_state} />
          </div>
          <p className="mt-1 text-xs text-slate-400">
            Procedure: <span className="text-slate-200">{call.procedure_type}</span> · Caller:{" "}
            <span className="font-mono text-slate-200">{call.caller_uri || call.caller_msisdn || "-"}</span>{" "}
            → Callee:{" "}
            <span className="font-mono text-slate-200">{call.callee_uri || call.callee_msisdn || "-"}</span>{" "}
            · Duration: {(call.duration_ms ?? 0).toFixed(1)} ms
          </p>
        </div>

        <div className="flex items-center gap-3">
          <div className="rounded-lg border border-slate-800 bg-[#0e1526] px-3.5 py-2 text-right">
            <div className="text-[10px] uppercase tracking-wider text-slate-400">3GPP Score</div>
            <div className="text-lg font-bold text-sky-400">{call.compliance_score}%</div>
          </div>
          {call.failure_node_name && (
            <div className="rounded-lg border border-rose-500/30 bg-rose-500/10 px-3.5 py-2 text-right">
              <div className="text-[10px] uppercase tracking-wider text-rose-300">Failure Node</div>
              <div className="text-lg font-bold text-rose-200">{call.failure_node_name}</div>
            </div>
          )}
        </div>
      </div>

      {/* Main Split: Diagnostics + AI Copilot */}
      <div className="grid grid-cols-1 gap-6 xl:grid-cols-12">
        <div className="space-y-6 xl:col-span-8">
          {/* Root Cause Analysis Card */}
          {rca && (
            <div
              className={`rounded-xl border p-5 ${
                call.call_state === "SUCCESS"
                  ? "border-emerald-500/30 bg-emerald-500/5"
                  : "border-rose-500/30 bg-rose-500/5"
              }`}
            >
              <div className="flex items-start justify-between gap-4">
                <div className="flex items-center gap-2">
                  {call.call_state === "SUCCESS" ? (
                    <CheckCircle2 className="h-5 w-5 text-emerald-400" />
                  ) : (
                    <AlertTriangle className="h-5 w-5 text-rose-400" />
                  )}
                  <h2 className="text-sm font-bold text-white">
                    Automated Root Cause Analysis — {rca.failure_reason}
                  </h2>
                </div>
                <span className="rounded bg-slate-900 px-2 py-0.5 text-[11px] font-medium text-slate-300">
                  Confidence {Math.round(rca.confidence_score * 100)}%
                </span>
              </div>

              <p className="mt-2 text-xs leading-relaxed text-slate-200">{rca.summary}</p>

              <div className="mt-4 grid grid-cols-1 gap-4 md:grid-cols-2">
                {rca.likely_causes.length > 0 && (
                  <div>
                    <h3 className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                      Likely Root Causes
                    </h3>
                    <ul className="mt-1.5 list-disc space-y-1 pl-4 text-xs text-slate-200">
                      {rca.likely_causes.map((c, i) => (
                        <li key={i}>{c}</li>
                      ))}
                    </ul>
                  </div>
                )}

                {rca.recommended_checks.length > 0 && (
                  <div>
                    <h3 className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                      Recommended Engineer Checks
                    </h3>
                    <ul className="mt-1.5 list-disc space-y-1 pl-4 text-xs text-sky-200">
                      {rca.recommended_checks.map((c, i) => (
                        <li key={i}>{c}</li>
                      ))}
                    </ul>
                  </div>
                )}
              </div>
            </div>
          )}

          {/* Ladder Diagram */}
          {call.ladder && (
            <LadderDiagram
              ladder={call.ladder}
              onSelectFrame={(frame) => setSelectedFrame(frame)}
            />
          )}

          {/* Correlated Diameter Transactions */}
          <div className="rounded-xl border border-slate-800 bg-[#0e1526]">
            <div className="flex items-center gap-2 border-b border-slate-800 px-4 py-3">
              <Layers className="h-4 w-4 text-violet-400" />
              <h3 className="text-sm font-semibold text-white">
                Correlated Diameter Transactions ({call.diameter_sessions.length})
              </h3>
            </div>
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="border-b border-slate-800 bg-slate-900/60 text-slate-400">
                  <tr>
                    <th className="px-4 py-2.5">Interface / Cmd</th>
                    <th className="px-4 py-2.5">Session-Id</th>
                    <th className="px-4 py-2.5">Origin → Dest Host</th>
                    <th className="px-4 py-2.5">Result</th>
                    <th className="px-4 py-2.5">Correlation</th>
                    <th className="px-4 py-2.5">Frames</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/70">
                  {call.diameter_sessions.length === 0 ? (
                    <tr>
                      <td colSpan={6} className="px-4 py-4 text-center text-slate-500">
                        No Diameter Cx/Dx/Rx transactions correlated with this call.
                      </td>
                    </tr>
                  ) : (
                    call.diameter_sessions.map((d) => (
                      <tr key={d.id} className="hover:bg-slate-800/30">
                        <td className="px-4 py-2.5 font-semibold text-violet-300">
                          {d.interface_name} {d.command_abbrev}
                        </td>
                        <td className="px-4 py-2.5 font-mono text-slate-300">{d.session_id}</td>
                        <td className="px-4 py-2.5 font-mono text-slate-300">
                          {d.origin_host || d.origin_ip} → {d.destination_host || d.destination_ip}
                        </td>
                        <td className="px-4 py-2.5">
                          <span className={d.is_error ? "font-semibold text-rose-400" : "text-emerald-400"}>
                            {d.experimental_result_code || d.result_code || "-"}{" "}
                            {d.result_name || ""}
                          </span>
                        </td>
                        <td className="px-4 py-2.5 text-slate-400">
                          {d.correlation_method || "-"} ({Math.round((d.correlation_confidence || 0) * 100)}%)
                        </td>
                        <td className="px-4 py-2.5 font-mono text-slate-400">
                          #{d.request_frame || "-"} / #{d.answer_frame || "-"}
                        </td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          </div>

          {/* 3GPP Compliance Violations */}
          <div className="rounded-xl border border-slate-800 bg-[#0e1526]">
            <div className="flex items-center gap-2 border-b border-slate-800 px-4 py-3">
              <ShieldAlert className="h-4 w-4 text-amber-400" />
              <h3 className="text-sm font-semibold text-white">
                3GPP Compliance Validation (TS 24.229 / 23.228 / 29.228 / 29.229)
              </h3>
            </div>
            <div className="divide-y divide-slate-800/70">
              {!rca || rca.compliance_violations.length === 0 ? (
                <div className="p-4 text-xs text-emerald-400">
                  All checked 3GPP protocol rules passed.
                </div>
              ) : (
                rca.compliance_violations.map((v) => (
                  <div key={v.rule_id} className="p-4 text-xs">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <span className="font-semibold text-amber-300">{v.title}</span>
                      <span className="rounded bg-amber-500/15 px-2 py-0.5 font-mono text-[10px] text-amber-300">
                        {v.spec_reference}
                      </span>
                    </div>
                    <p className="mt-1 text-slate-300">{v.description}</p>
                  </div>
                ))
              )}
            </div>
          </div>

          {/* Packet Events Table */}
          <div className="rounded-xl border border-slate-800 bg-[#0e1526]">
            <div className="flex items-center gap-2 border-b border-slate-800 px-4 py-3">
              <Cpu className="h-4 w-4 text-sky-400" />
              <h3 className="text-sm font-semibold text-white">
                Protocol Packet Evidence ({call.events.length} frames)
              </h3>
            </div>
            <div className="max-h-96 overflow-auto">
              <table className="w-full text-left text-xs">
                <thead className="sticky top-0 bg-slate-900 text-slate-400">
                  <tr>
                    <th className="px-3 py-2">Frame</th>
                    <th className="px-3 py-2">Proto</th>
                    <th className="px-3 py-2">Source NF</th>
                    <th className="px-3 py-2">Dest NF</th>
                    <th className="px-3 py-2">Summary</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/70">
                  {call.events.map((ev) => (
                    <tr
                      key={ev.id}
                      className={`${
                        selectedFrame === ev.frame_number
                          ? "bg-sky-500/15"
                          : ev.is_error
                          ? "bg-rose-500/10"
                          : "hover:bg-slate-800/30"
                      }`}
                    >
                      <td className="px-3 py-2 font-mono text-slate-300">#{ev.frame_number}</td>
                      <td className="px-3 py-2 font-semibold text-sky-300">{ev.protocol}</td>
                      <td className="px-3 py-2 text-slate-300">
                        {ev.src_node_name} <span className="text-slate-500">({ev.src_ip})</span>
                      </td>
                      <td className="px-3 py-2 text-slate-300">
                        {ev.dst_node_name} <span className="text-slate-500">({ev.dst_ip})</span>
                      </td>
                      <td className={`px-3 py-2 ${ev.is_error ? "font-semibold text-rose-300" : "text-slate-200"}`}>
                        {ev.summary}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </div>

        {/* Sticky Right Column: AI Copilot */}
        <div className="xl:col-span-4">
          <div className="sticky top-20">
            <CopilotChat callDbId={call.id} />
          </div>
        </div>
      </div>
    </div>
  );
}
