import type {
  CaptureSummary,
  CopilotAskResponse,
  CopilotMessage,
  NetworkElement,
  NetworkFunction,
  NocOverview,
  SipCallDetail,
  SipCallSummary,
} from "@/types/ims";

const API_BASE = process.env.NEXT_PUBLIC_API_BASE_URL || "http://localhost:8000/api/v1";

async function apiFetch<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(`${API_BASE}${path}`, {
    ...init,
    headers: {
      "Content-Type": "application/json",
      ...(init?.headers || {}),
    },
    cache: "no-store",
  });
  if (!res.ok) {
    const errText = await res.text();
    throw new Error(`API ${res.status}: ${errText}`);
  }
  if (res.status === 204) {
    return undefined as T;
  }
  return res.json() as Promise<T>;
}

export const imsApi = {
  getOverview: () => apiFetch<NocOverview>("/analytics/overview"),

  listCaptures: (limit = 50) => apiFetch<CaptureSummary[]>(`/captures?limit=${limit}`),

  getCapture: (id: string) => apiFetch<CaptureSummary>(`/captures/${id}`),

  deleteCapture: (id: string) => apiFetch<void>(`/captures/${id}`, { method: "DELETE" }),

  /**
   * Resumable chunked PCAP/PCAPNG uploader supporting multi-GB captures (100 MB - 100 GB+).
   * Streams slices directly via File.slice() without loading the file into browser memory.
   */
  uploadCaptureChunked: async (
    file: File,
    onProgress: (pct: number, bytesSent: number) => void,
    chunkSizeBytes = 16 * 1024 * 1024
  ): Promise<CaptureSummary> => {
    const initResp = await apiFetch<{
      upload_id: string;
      capture_id: string;
      chunk_size_bytes: number;
      total_chunks: number;
    }>("/captures/uploads/init", {
      method: "POST",
      body: JSON.stringify({
        filename: file.name,
        total_size_bytes: file.size,
        chunk_size_bytes: chunkSizeBytes,
      }),
    });

    let bytesSent = 0;
    for (let idx = 0; idx < initResp.total_chunks; idx++) {
      const start = idx * initResp.chunk_size_bytes;
      const end = Math.min(file.size, start + initResp.chunk_size_bytes);
      const blob = file.slice(start, end);

      const chunkRes = await fetch(
        `${API_BASE}/captures/uploads/${initResp.upload_id}/chunks/${idx}`,
        {
          method: "PUT",
          headers: { "Content-Type": "application/octet-stream" },
          body: blob,
        }
      );
      if (!chunkRes.ok) {
        throw new Error(`Chunk ${idx} failed (${chunkRes.status})`);
      }
      bytesSent += blob.size;
      onProgress(Math.round((bytesSent / file.size) * 100), bytesSent);
    }

    return apiFetch<CaptureSummary>(`/captures/uploads/${initResp.upload_id}/complete`, {
      method: "POST",
      body: JSON.stringify({}),
    });
  },

  searchCalls: (params: {
    q?: string;
    capture_id?: string;
    call_state?: string;
    failure_node?: string;
    limit?: number;
  }) => {
    const qs = new URLSearchParams();
    if (params.q) qs.set("q", params.q);
    if (params.capture_id) qs.set("capture_id", params.capture_id);
    if (params.call_state) qs.set("call_state", params.call_state);
    if (params.failure_node) qs.set("failure_node", params.failure_node);
    if (params.limit) qs.set("limit", String(params.limit));
    return apiFetch<SipCallSummary[]>(`/calls?${qs.toString()}`);
  },

  getCallDetail: (id: string) => apiFetch<SipCallDetail>(`/calls/${id}`),

  askCopilot: (callDbId: string, question: string, history: CopilotMessage[]) =>
    apiFetch<CopilotAskResponse>(`/calls/${callDbId}/copilot`, {
      method: "POST",
      body: JSON.stringify({ question, history }),
    }),

  listElements: () => apiFetch<NetworkElement[]>("/topology/elements"),

  createElement: (payload: {
    name: string;
    nf_type: NetworkFunction;
    ip_address: string;
    port?: number;
    fqdn?: string;
    diameter_host?: string;
    site?: string;
    description?: string;
  }) =>
    apiFetch<NetworkElement>("/topology/elements", {
      method: "POST",
      body: JSON.stringify(payload),
    }),

  deleteElement: (id: string) =>
    apiFetch<void>(`/topology/elements/${id}`, { method: "DELETE" }),
};

export function formatBytes(bytes: number): string {
  if (bytes === 0) return "0 B";
  const units = ["B", "KB", "MB", "GB", "TB"];
  const i = Math.floor(Math.log(bytes) / Math.log(1024));
  return `${(bytes / Math.pow(1024, i)).toFixed(2)} ${units[i]}`;
}
