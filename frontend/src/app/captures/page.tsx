"use client";

import { useEffect, useState } from "react";
import Link from "next/link";
import { RefreshCw, Trash2 } from "lucide-react";
import { CaptureStatusBadge } from "@/components/StateBadge";
import { UploadDropzone } from "@/components/UploadDropzone";
import { formatBytes, imsApi } from "@/lib/api";
import type { CaptureSummary } from "@/types/ims";

export default function CapturesPage() {
  const [captures, setCaptures] = useState<CaptureSummary[]>([]);
  const [loading, setLoading] = useState(true);

  async function refresh() {
    setLoading(true);
    try {
      const list = await imsApi.listCaptures(100);
      setCaptures(list);
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    void refresh();
    const timer = setInterval(() => {
      void imsApi.listCaptures(100).then(setCaptures).catch(() => {});
    }, 4000);
    return () => clearInterval(timer);
  }, []);

  async function handleDelete(id: string) {
    await imsApi.deleteCapture(id);
    setCaptures((prev) => prev.filter((c) => c.id !== id));
  }

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-bold text-white">PCAP / PCAPNG Streaming Ingestion</h1>
          <p className="mt-1 text-sm text-slate-400">
            Supports 100 MB to 100 GB+ files via chunked upload and constant-memory TShark{" "}
            <code>-T fields</code> workers.
          </p>
        </div>
        <button
          type="button"
          onClick={() => void refresh()}
          className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 text-xs font-medium text-slate-200 hover:bg-slate-800"
        >
          <RefreshCw className={`h-3.5 w-3.5 ${loading ? "animate-spin" : ""}`} />
          Refresh
        </button>
      </div>

      <UploadDropzone onUploaded={(cap) => setCaptures((prev) => [cap, ...prev])} />

      <div className="rounded-xl border border-slate-800 bg-[#0e1526]">
        <div className="border-b border-slate-800 px-5 py-3.5">
          <h2 className="text-sm font-semibold text-white">Ingestion &amp; Analysis Jobs</h2>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-slate-800 bg-slate-900/60 text-slate-400">
              <tr>
                <th className="px-4 py-3">Capture File</th>
                <th className="px-4 py-3">Size</th>
                <th className="px-4 py-3">Status</th>
                <th className="px-4 py-3">Packets</th>
                <th className="px-4 py-3">SIP Calls</th>
                <th className="px-4 py-3">Diameter Txs</th>
                <th className="px-4 py-3">Failed Calls</th>
                <th className="px-4 py-3 text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {captures.length === 0 ? (
                <tr>
                  <td colSpan={8} className="px-4 py-8 text-center text-slate-500">
                    No PCAP captures found.
                  </td>
                </tr>
              ) : (
                captures.map((cap) => (
                  <tr key={cap.id} className="hover:bg-slate-800/40">
                    <td className="px-4 py-3">
                      <Link
                        href={`/calls?capture_id=${cap.id}`}
                        className="font-mono font-medium text-sky-300 hover:underline"
                      >
                        {cap.filename}
                      </Link>
                      {cap.error_message && (
                        <div className="mt-0.5 text-[11px] text-rose-400">{cap.error_message}</div>
                      )}
                    </td>
                    <td className="px-4 py-3 text-slate-300">{formatBytes(cap.file_size_bytes)}</td>
                    <td className="px-4 py-3">
                      <CaptureStatusBadge status={cap.status} />
                    </td>
                    <td className="px-4 py-3 font-mono text-slate-300">
                      {cap.total_packets.toLocaleString()}
                    </td>
                    <td className="px-4 py-3 font-mono text-slate-200">{cap.total_sip_calls}</td>
                    <td className="px-4 py-3 font-mono text-violet-300">
                      {cap.total_diameter_sessions}
                    </td>
                    <td className="px-4 py-3 font-mono text-rose-300">{cap.failed_calls}</td>
                    <td className="px-4 py-3 text-right">
                      <div className="inline-flex items-center gap-2">
                        <Link
                          href={`/calls?capture_id=${cap.id}`}
                          className="rounded bg-slate-800 px-2.5 py-1 text-xs text-sky-300 hover:bg-slate-700"
                        >
                          Inspect Calls
                        </Link>
                        <button
                          type="button"
                          onClick={() => void handleDelete(cap.id)}
                          className="rounded p-1 text-slate-500 hover:bg-rose-500/15 hover:text-rose-400"
                          title="Delete capture"
                        >
                          <Trash2 className="h-4 w-4" />
                        </button>
                      </div>
                    </td>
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
