"use client";

import { useEffect, useState } from "react";
import Link from "next/link";
import {
  Activity,
  AlertTriangle,
  ArrowRight,
  CheckCircle2,
  Database,
  HardDriveUpload,
  PhoneOff,
  ServerCrash,
} from "lucide-react";
import { CallStateBadge, CaptureStatusBadge } from "@/components/StateBadge";
import { formatBytes, imsApi } from "@/lib/api";
import type { CaptureSummary, NocOverview, SipCallSummary } from "@/types/ims";

export default function NocOverviewPage() {
  const [overview, setOverview] = useState<NocOverview | null>(null);
  const [captures, setCaptures] = useState<CaptureSummary[]>([]);
  const [failedCalls, setFailedCalls] = useState<SipCallSummary[]>([]);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    Promise.all([
      imsApi.getOverview(),
      imsApi.listCaptures(5),
      imsApi.searchCalls({ limit: 8 }),
    ])
      .then(([ov, caps, calls]) => {
        setOverview(ov);
        setCaptures(caps);
        setFailedCalls(calls.filter((c) => c.call_state !== "SUCCESS").slice(0, 6));
      })
      .catch((err) => setError(err instanceof Error ? err.message : "Unable to load NOC metrics"));
  }, []);

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold text-white">IMS NOC Troubleshooting Overview</h1>
          <p className="mt-1 text-sm text-slate-400">
            Automated streaming PCAP analysis, SIP/Diameter correlation, and 3GPP root cause intelligence.
          </p>
        </div>
        <div className="flex items-center gap-3">
          <Link
            href="/captures"
            className="inline-flex items-center gap-2 rounded-lg bg-sky-600 px-4 py-2 text-sm font-semibold text-white transition hover:bg-sky-500"
          >
            <HardDriveUpload className="h-4 w-4" />
            Upload PCAP / PCAPNG
          </Link>
        </div>
      </div>

      {error && (
        <div className="rounded-xl border border-amber-500/30 bg-amber-500/10 p-4 text-sm text-amber-200">
          Backend API unreachable ({error}). Ensure FastAPI is running on port 8000.
        </div>
      )}

      {/* KPI Cards */}
      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <KpiCard
          title="Analyzed Captures"
          value={overview?.total_captures ?? 0}
          icon={<Database className="h-5 w-5 text-sky-400" />}
          sub="Streaming .pcap / .pcapng"
        />
        <KpiCard
          title="SIP Sessions Built"
          value={overview?.total_sip_calls ?? 0}
          icon={<Activity className="h-5 w-5 text-indigo-400" />}
          sub={`${overview?.total_diameter_sessions ?? 0} correlated Diameter txs`}
        />
        <KpiCard
          title="Call Success Rate"
          value={`${overview?.success_rate_pct ?? 100}%`}
          icon={<CheckCircle2 className="h-5 w-5 text-emerald-400" />}
          sub={`${overview?.success_calls ?? 0} successful sessions`}
        />
        <KpiCard
          title="Failed / Abnormal Calls"
          value={overview?.failed_calls ?? 0}
          icon={<PhoneOff className="h-5 w-5 text-rose-400" />}
          sub="Auto-diagnosed by RCA engine"
        />
      </div>

      {/* Breakdown Grid */}
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        {/* Failures by IMS Node */}
        <div className="rounded-xl border border-slate-800 bg-[#0e1526] p-5">
          <div className="mb-4 flex items-center gap-2">
            <ServerCrash className="h-4 w-4 text-rose-400" />
            <h2 className="text-sm font-semibold text-white">Failure Point Distribution by IMS NF</h2>
          </div>
          {overview && Object.keys(overview.failures_by_node).length > 0 ? (
            <div className="space-y-3">
              {Object.entries(overview.failures_by_node).map(([nf, count]) => {
                const pct = overview.failed_calls
                  ? Math.round((count / overview.failed_calls) * 100)
                  : 0;
                return (
                  <div key={nf}>
                    <div className="mb-1 flex justify-between text-xs">
                      <span className="font-semibold text-slate-200">{nf}</span>
                      <span className="text-slate-400">
                        {count} failures ({pct}%)
                      </span>
                    </div>
                    <div className="h-2 overflow-hidden rounded-full bg-slate-800">
                      <div className="h-full bg-rose-500" style={{ width: `${pct}%` }} />
                    </div>
                  </div>
                );
              })}
            </div>
          ) : (
            <p className="text-sm text-slate-500">No failed IMS network elements recorded yet.</p>
          )}
        </div>

        {/* Call States Breakdown */}
        <div className="rounded-xl border border-slate-800 bg-[#0e1526] p-5">
          <div className="mb-4 flex items-center gap-2">
            <AlertTriangle className="h-4 w-4 text-amber-400" />
            <h2 className="text-sm font-semibold text-white">Call State Classification</h2>
          </div>
          {overview && Object.keys(overview.calls_by_state).length > 0 ? (
            <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
              {Object.entries(overview.calls_by_state).map(([state, count]) => (
                <div key={state} className="rounded-lg border border-slate-800 bg-slate-900/70 p-3">
                  <div className="text-[11px] font-medium text-slate-400">{state}</div>
                  <div className="mt-1 text-xl font-bold text-white">{count}</div>
                </div>
              ))}
            </div>
          ) : (
            <p className="text-sm text-slate-500">Upload a PCAP trace to classify IMS call states.</p>
          )}
        </div>
      </div>

      {/* Recent Failed Calls */}
      <div className="rounded-xl border border-slate-800 bg-[#0e1526]">
        <div className="flex items-center justify-between border-b border-slate-800 px-5 py-3.5">
          <h2 className="text-sm font-semibold text-white">Recent Troubled IMS Sessions</h2>
          <Link href="/calls" className="inline-flex items-center gap-1 text-xs text-sky-400 hover:text-sky-300">
            Explore all calls <ArrowRight className="h-3.5 w-3.5" />
          </Link>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-slate-800 bg-slate-900/60 text-slate-400">
              <tr>
                <th className="px-4 py-3">Call-ID</th>
                <th className="px-4 py-3">Procedure</th>
                <th className="px-4 py-3">Caller / Callee</th>
                <th className="px-4 py-3">State</th>
                <th className="px-4 py-3">Failure Node</th>
                <th className="px-4 py-3">Code</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {failedCalls.length === 0 ? (
                <tr>
                  <td colSpan={6} className="px-4 py-6 text-center text-slate-500">
                    No failed calls yet. Upload a PCAP trace on the Ingestion tab.
                  </td>
                </tr>
              ) : (
                failedCalls.map((c) => (
                  <tr key={c.id} className="hover:bg-slate-800/40">
                    <td className="px-4 py-3 font-mono text-sky-300">
                      <Link href={`/calls/${c.id}`} className="hover:underline">
                        {c.call_id.slice(0, 36)}
                      </Link>
                    </td>
                    <td className="px-4 py-3 text-slate-300">{c.procedure_type}</td>
                    <td className="px-4 py-3 text-slate-300">
                      {c.caller_msisdn || c.caller_uri || "-"} → {c.callee_msisdn || c.callee_uri || "-"}
                    </td>
                    <td className="px-4 py-3">
                      <CallStateBadge state={c.call_state} />
                    </td>
                    <td className="px-4 py-3 font-semibold text-rose-300">
                      {c.failure_node_name || c.failure_node || "-"}
                    </td>
                    <td className="px-4 py-3 font-mono text-slate-200">{c.final_response_code || "-"}</td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* Recent Captures */}
      <div className="rounded-xl border border-slate-800 bg-[#0e1526]">
        <div className="flex items-center justify-between border-b border-slate-800 px-5 py-3.5">
          <h2 className="text-sm font-semibold text-white">Recent PCAP Captures</h2>
          <Link href="/captures" className="inline-flex items-center gap-1 text-xs text-sky-400 hover:text-sky-300">
            Manage captures <ArrowRight className="h-3.5 w-3.5" />
          </Link>
        </div>
        <div className="divide-y divide-slate-800/70">
          {captures.length === 0 ? (
            <div className="p-5 text-center text-xs text-slate-500">No captures uploaded yet.</div>
          ) : (
            captures.map((cap) => (
              <div key={cap.id} className="flex flex-wrap items-center justify-between gap-4 px-5 py-3 text-xs">
                <div>
                  <div className="font-mono font-medium text-white">{cap.filename}</div>
                  <div className="text-slate-400">
                    {formatBytes(cap.file_size_bytes)} · {cap.total_packets.toLocaleString()} packets ·{" "}
                    {cap.total_sip_calls} SIP calls
                  </div>
                </div>
                <CaptureStatusBadge status={cap.status} />
              </div>
            ))
          )}
        </div>
      </div>
    </div>
  );
}

function KpiCard({
  title,
  value,
  icon,
  sub,
}: {
  title: string;
  value: string | number;
  icon: React.ReactNode;
  sub: string;
}) {
  return (
    <div className="rounded-xl border border-slate-800 bg-[#0e1526] p-5">
      <div className="flex items-center justify-between">
        <span className="text-xs font-medium text-slate-400">{title}</span>
        {icon}
      </div>
      <div className="mt-2 text-2xl font-bold text-white">{value}</div>
      <div className="mt-1 text-xs text-slate-500">{sub}</div>
    </div>
  );
}
