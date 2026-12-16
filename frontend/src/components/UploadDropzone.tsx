"use client";

import { useRef, useState } from "react";
import { AlertCircle, CheckCircle2, FileUp, Loader2 } from "lucide-react";
import { formatBytes, imsApi } from "@/lib/api";
import type { CaptureSummary } from "@/types/ims";

interface Props {
  onUploaded: (capture: CaptureSummary) => void;
}

export function UploadDropzone({ onUploaded }: Props) {
  const inputRef = useRef<HTMLInputElement>(null);
  const [dragging, setDragging] = useState(false);
  const [uploading, setUploading] = useState(false);
  const [progress, setProgress] = useState(0);
  const [bytesSent, setBytesSent] = useState(0);
  const [selectedName, setSelectedName] = useState<string | null>(null);
  const [selectedSize, setSelectedSize] = useState<number>(0);
  const [error, setError] = useState<string | null>(null);
  const [doneMsg, setDoneMsg] = useState<string | null>(null);

  async function handleFile(file: File) {
    const lower = file.name.toLowerCase();
    if (!lower.endsWith(".pcap") && !lower.endsWith(".pcapng")) {
      setError("Unsupported file type. Please select a .pcap or .pcapng trace.");
      return;
    }

    setError(null);
    setDoneMsg(null);
    setSelectedName(file.name);
    setSelectedSize(file.size);
    setUploading(true);
    setProgress(0);
    setBytesSent(0);

    try {
      const cap = await imsApi.uploadCaptureChunked(file, (pct, sent) => {
        setProgress(pct);
        setBytesSent(sent);
      });
      setDoneMsg(`Capture queued for streaming TShark analysis (${cap.filename})`);
      onUploaded(cap);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Upload failed");
    } finally {
      setUploading(false);
    }
  }

  return (
    <div
      onDragOver={(e) => {
        e.preventDefault();
        setDragging(true);
      }}
      onDragLeave={() => setDragging(false)}
      onDrop={(e) => {
        e.preventDefault();
        setDragging(false);
        const f = e.dataTransfer.files?.[0];
        if (f) void handleFile(f);
      }}
      className={`rounded-xl border-2 border-dashed p-8 text-center transition-colors ${
        dragging
          ? "border-sky-400 bg-sky-500/10"
          : "border-slate-700 bg-slate-900/60 hover:border-slate-600"
      }`}
    >
      <input
        ref={inputRef}
        type="file"
        accept=".pcap,.pcapng"
        className="hidden"
        onChange={(e) => {
          const f = e.target.files?.[0];
          if (f) void handleFile(f);
        }}
      />

      <div className="mx-auto mb-3 flex h-12 w-12 items-center justify-center rounded-xl bg-sky-500/15 text-sky-400">
        {uploading ? <Loader2 className="h-6 w-6 animate-spin" /> : <FileUp className="h-6 w-6" />}
      </div>

      <h3 className="text-base font-semibold text-white">
        Streaming PCAP / PCAPNG Upload (100 MB – 100 GB+)
      </h3>
      <p className="mt-1 text-sm text-slate-400">
        Drag &amp; drop a trace file or{" "}
        <button
          type="button"
          disabled={uploading}
          onClick={() => inputRef.current?.click()}
          className="font-medium text-sky-400 underline hover:text-sky-300 disabled:opacity-50"
        >
          browse local disk
        </button>
        . Uses resumable 16 MB chunked streaming &amp; TShark <code className="text-slate-300">-T fields</code>.
      </p>

      {uploading && selectedName && (
        <div className="mx-auto mt-5 max-w-lg text-left">
          <div className="mb-1.5 flex justify-between text-xs text-slate-300">
            <span className="truncate font-mono">{selectedName}</span>
            <span>
              {formatBytes(bytesSent)} / {formatBytes(selectedSize)} ({progress}%)
            </span>
          </div>
          <div className="h-2 w-full overflow-hidden rounded-full bg-slate-800">
            <div
              className="h-full bg-sky-500 transition-all duration-150"
              style={{ width: `${progress}%` }}
            />
          </div>
        </div>
      )}

      {doneMsg && (
        <div className="mx-auto mt-4 flex max-w-lg items-center justify-center gap-2 rounded-lg bg-emerald-500/10 px-3 py-2 text-xs text-emerald-300 ring-1 ring-emerald-500/30">
          <CheckCircle2 className="h-4 w-4 shrink-0" />
          <span>{doneMsg}</span>
        </div>
      )}

      {error && (
        <div className="mx-auto mt-4 flex max-w-lg items-center justify-center gap-2 rounded-lg bg-rose-500/10 px-3 py-2 text-xs text-rose-300 ring-1 ring-rose-500/30">
          <AlertCircle className="h-4 w-4 shrink-0" />
          <span>{error}</span>
        </div>
      )}
    </div>
  );
}
