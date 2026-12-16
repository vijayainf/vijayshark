import type { CallState, CaptureStatus } from "@/types/ims";

const CALL_STATE_STYLES: Record<CallState, string> = {
  SUCCESS: "bg-emerald-500/15 text-emerald-300 ring-emerald-500/30",
  FAILED: "bg-rose-500/15 text-rose-300 ring-rose-500/30",
  TIMEOUT: "bg-amber-500/15 text-amber-300 ring-amber-500/30",
  USER_NOT_FOUND: "bg-orange-500/15 text-orange-300 ring-orange-500/30",
  BUSY: "bg-yellow-500/15 text-yellow-300 ring-yellow-500/30",
  CANCELLED: "bg-slate-500/20 text-slate-300 ring-slate-500/30",
  DECLINED: "bg-purple-500/15 text-purple-300 ring-purple-500/30",
  INCOMPLETE: "bg-sky-500/15 text-sky-300 ring-sky-500/30",
};

const CAPTURE_STATUS_STYLES: Record<CaptureStatus, string> = {
  COMPLETED: "bg-emerald-500/15 text-emerald-300 ring-emerald-500/30",
  FAILED: "bg-rose-500/15 text-rose-300 ring-rose-500/30",
  UPLOADING: "bg-sky-500/15 text-sky-300 ring-sky-500/30",
  QUEUED: "bg-indigo-500/15 text-indigo-300 ring-indigo-500/30",
  PARSING: "bg-cyan-500/15 text-cyan-300 ring-cyan-500/30",
  CORRELATING: "bg-violet-500/15 text-violet-300 ring-violet-500/30",
  ANALYZING: "bg-amber-500/15 text-amber-300 ring-amber-500/30",
};

export function CallStateBadge({ state }: { state: CallState }) {
  return (
    <span
      className={`inline-flex items-center rounded-md px-2 py-0.5 text-xs font-semibold ring-1 ${
        CALL_STATE_STYLES[state] || CALL_STATE_STYLES.INCOMPLETE
      }`}
    >
      {state}
    </span>
  );
}

export function CaptureStatusBadge({ status }: { status: CaptureStatus }) {
  return (
    <span
      className={`inline-flex items-center rounded-md px-2 py-0.5 text-xs font-semibold ring-1 ${
        CAPTURE_STATUS_STYLES[status] || CAPTURE_STATUS_STYLES.QUEUED
      }`}
    >
      {status}
    </span>
  );
}
