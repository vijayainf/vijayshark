"use client";

import { useCallback, useEffect, useState } from "react";
import Link from "next/link";
import { Search } from "lucide-react";
import { CallStateBadge } from "@/components/StateBadge";
import { imsApi } from "@/lib/api";
import type { CallState, NetworkFunction, SipCallSummary } from "@/types/ims";

const CALL_STATES: CallState[] = [
  "SUCCESS",
  "FAILED",
  "INCOMPLETE",
  "CANCELLED",
  "BUSY",
  "USER_NOT_FOUND",
  "TIMEOUT",
  "DECLINED",
];

const FAILURE_NODES: NetworkFunction[] = [
  "UE",
  "P-CSCF",
  "I-CSCF",
  "S-CSCF",
  "E-CSCF",
  "BGCF",
  "MGCF",
  "TAS",
  "SBC",
  "MRF",
  "PCRF",
  "PCF",
  "HSS",
  "UDM",
  "UDR",
  "SMF",
  "AMF",
  "IMS_AS",
];

export default function CallsExplorerPage() {
  const [calls, setCalls] = useState<SipCallSummary[]>([]);
  const [query, setQuery] = useState("");
  const [callState, setCallState] = useState("");
  const [failureNode, setFailureNode] = useState("");
  const [loading, setLoading] = useState(false);

  const runSearch = useCallback(async () => {
    setLoading(true);
    try {
      const params = new URLSearchParams(window.location.search);
      const captureId = params.get("capture_id") || undefined;
      const results = await imsApi.searchCalls({
        q: query || undefined,
        capture_id: captureId,
        call_state: callState || undefined,
        failure_node: failureNode || undefined,
        limit: 100,
      });
      setCalls(results);
    } finally {
      setLoading(false);
    }
  }, [query, callState, failureNode]);

  useEffect(() => {
    void runSearch();
  }, [runSearch]);

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold text-white">SIP &amp; Diameter Call Explorer</h1>
        <p className="mt-1 text-sm text-slate-400">
          Elasticsearch full-text search across Call-ID, MSISDN, IMPU, IMPI, and Diameter Session-ID.
        </p>
      </div>

      {/* Filter Bar */}
      <form
        onSubmit={(e) => {
          e.preventDefault();
          void runSearch();
        }}
        className="grid grid-cols-1 gap-3 rounded-xl border border-slate-800 bg-[#0e1526] p-4 md:grid-cols-12"
      >
        <div className="relative md:col-span-6">
          <Search className="absolute left-3 top-2.5 h-4 w-4 text-slate-500" />
          <input
            type="text"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Search Call-ID, MSISDN (+1555...), IMPU, IMPI, or Diameter Session-Id..."
            className="w-full rounded-lg border border-slate-700 bg-slate-950 py-2 pl-9 pr-3 text-xs text-white placeholder-slate-500 focus:border-sky-500 focus:outline-none"
          />
        </div>

        <div className="md:col-span-2">
          <select
            value={callState}
            onChange={(e) => setCallState(e.target.value)}
            className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-slate-200 focus:border-sky-500 focus:outline-none"
          >
            <option value="">All Call States</option>
            {CALL_STATES.map((s) => (
              <option key={s} value={s}>
                {s}
              </option>
            ))}
          </select>
        </div>

        <div className="md:col-span-2">
          <select
            value={failureNode}
            onChange={(e) => setFailureNode(e.target.value)}
            className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-slate-200 focus:border-sky-500 focus:outline-none"
          >
            <option value="">All Failure Nodes</option>
            {FAILURE_NODES.map((nf) => (
              <option key={nf} value={nf}>
                {nf}
              </option>
            ))}
          </select>
        </div>

        <div className="md:col-span-2">
          <button
            type="submit"
            className="w-full rounded-lg bg-sky-600 px-4 py-2 text-xs font-semibold text-white hover:bg-sky-500"
          >
            {loading ? "Searching..." : "Search Sessions"}
          </button>
        </div>
      </form>

      {/* Results Table */}
      <div className="rounded-xl border border-slate-800 bg-[#0e1526]">
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-slate-800 bg-slate-900/60 text-slate-400">
              <tr>
                <th className="px-4 py-3">Call-ID</th>
                <th className="px-4 py-3">IMS Procedure</th>
                <th className="px-4 py-3">Caller</th>
                <th className="px-4 py-3">Callee</th>
                <th className="px-4 py-3">State</th>
                <th className="px-4 py-3">SIP Code</th>
                <th className="px-4 py-3">Failure Node</th>
                <th className="px-4 py-3">3GPP Score</th>
                <th className="px-4 py-3">Pkts</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {calls.length === 0 ? (
                <tr>
                  <td colSpan={9} className="px-4 py-8 text-center text-slate-500">
                    No matching SIP sessions found.
                  </td>
                </tr>
              ) : (
                calls.map((c) => (
                  <tr key={c.id} className="hover:bg-slate-800/40">
                    <td className="px-4 py-3 font-mono">
                      <Link href={`/calls/${c.id}`} className="text-sky-300 hover:underline">
                        {c.call_id.length > 34 ? `${c.call_id.slice(0, 34)}...` : c.call_id}
                      </Link>
                    </td>
                    <td className="px-4 py-3 text-slate-200">{c.procedure_type}</td>
                    <td className="px-4 py-3 font-mono text-slate-300">
                      {c.caller_msisdn || c.caller_uri || "-"}
                    </td>
                    <td className="px-4 py-3 font-mono text-slate-300">
                      {c.callee_msisdn || c.callee_uri || "-"}
                    </td>
                    <td className="px-4 py-3">
                      <CallStateBadge state={c.call_state} />
                    </td>
                    <td className="px-4 py-3 font-mono text-slate-200">
                      {c.final_response_code || "-"}
                    </td>
                    <td className="px-4 py-3 font-semibold text-rose-300">
                      {c.failure_node_name || c.failure_node || "-"}
                    </td>
                    <td className="px-4 py-3">
                      <span
                        className={`font-semibold ${
                          c.compliance_score >= 90
                            ? "text-emerald-400"
                            : c.compliance_score >= 70
                            ? "text-amber-400"
                            : "text-rose-400"
                        }`}
                      >
                        {c.compliance_score}%
                      </span>
                    </td>
                    <td className="px-4 py-3 font-mono text-slate-400">{c.packet_count}</td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
