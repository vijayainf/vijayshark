"use client";

import { useState } from "react";
import { Bot, Loader2, Send, Sparkles } from "lucide-react";
import { imsApi } from "@/lib/api";
import type { CopilotAskResponse, CopilotMessage } from "@/types/ims";

interface Props {
  callDbId: string;
}

const QUICK_QUESTIONS = [
  "Why did this call fail?",
  "Which network element caused the failure?",
  "Show correlated Diameter Cx/Rx transactions",
  "Are there any 3GPP compliance violations?",
];

export function CopilotChat({ callDbId }: Props) {
  const [messages, setMessages] = useState<CopilotMessage[]>([
    {
      role: "assistant",
      content:
        "vshark IMS Evidence-grounded 3GPP Troubleshooter is ready with offline 3GPP knowledge. Ask why this call failed, which node originated the error, SIP/Diameter headers, or 3GPP TS 24.229/29.228 rules.",
    },
  ]);
  const [latestMeta, setLatestMeta] = useState<CopilotAskResponse | null>(null);
  const [input, setInput] = useState("");
  const [loading, setLoading] = useState(false);

  async function sendQuestion(q: string) {
    const trimmed = q.trim();
    if (!trimmed || loading) return;

    const nextHistory = [...messages, { role: "user", content: trimmed }];
    setMessages(nextHistory);
    setInput("");
    setLoading(true);

    try {
      const resp = await imsApi.askCopilot(callDbId, trimmed, messages);
      setLatestMeta(resp);
      setMessages([...nextHistory, { role: "assistant", content: resp.answer }]);
    } catch (err) {
      setMessages([
        ...nextHistory,
        {
          role: "assistant",
          content: `Copilot error: ${err instanceof Error ? err.message : "Failed to query backend"}`,
        },
      ]);
    } finally {
      setLoading(false);
    }
  }

  return (
    <div className="flex h-[560px] flex-col rounded-xl border border-slate-800 bg-[#0e1526]">
      <div className="flex items-center justify-between border-b border-slate-800 px-4 py-3">
        <div className="flex items-center gap-2">
          <div className="flex h-7 w-7 items-center justify-center rounded-lg bg-sky-500/20 text-sky-400">
            <Bot className="h-4 w-4" />
          </div>
          <div>
            <h3 className="text-sm font-semibold text-white">vshark IMS</h3>
            <p className="text-[11px] text-slate-400">Evidence-grounded 3GPP Troubleshooter</p>
          </div>
        </div>
        <span className="inline-flex items-center gap-1 rounded bg-sky-500/10 px-2 py-0.5 text-[10px] font-medium text-sky-300">
          <Sparkles className="h-3 w-3" />
          {latestMeta?.provider || "telecom-engine"}
        </span>
      </div>

      {/* Quick Prompt Chips */}
      <div className="flex flex-wrap gap-1.5 border-b border-slate-800/80 bg-slate-900/40 px-3 py-2">
        {QUICK_QUESTIONS.map((q) => (
          <button
            key={q}
            type="button"
            onClick={() => void sendQuestion(q)}
            className="rounded-full bg-slate-800 px-2.5 py-1 text-[11px] text-slate-300 transition hover:bg-sky-500/20 hover:text-sky-200"
          >
            {q}
          </button>
        ))}
      </div>

      {/* Chat Messages */}
      <div className="flex-1 space-y-3 overflow-y-auto p-4">
        {messages.map((m, idx) => (
          <div
            key={idx}
            className={`flex ${m.role === "user" ? "justify-end" : "justify-start"}`}
          >
            <div
              className={`max-w-[90%] whitespace-pre-wrap rounded-xl px-3.5 py-2.5 text-xs leading-relaxed ${
                m.role === "user"
                  ? "bg-sky-600 text-white"
                  : "border border-slate-700/70 bg-slate-900 text-slate-200"
              }`}
            >
              {m.content}
            </div>
          </div>
        ))}
        {loading && (
          <div className="flex items-center gap-2 text-xs text-slate-400">
            <Loader2 className="h-4 w-4 animate-spin text-sky-400" />
            Correlating SIP frames &amp; Diameter AVPs...
          </div>
        )}
      </div>

      {/* Input Form */}
      <form
        onSubmit={(e) => {
          e.preventDefault();
          void sendQuestion(input);
        }}
        className="flex items-center gap-2 border-t border-slate-800 p-3"
      >
        <input
          type="text"
          value={input}
          onChange={(e) => setInput(e.target.value)}
          placeholder="Ask: Why did this call fail?"
          className="flex-1 rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-white placeholder-slate-500 focus:border-sky-500 focus:outline-none"
        />
        <button
          type="submit"
          disabled={loading || !input.trim()}
          className="inline-flex items-center gap-1.5 rounded-lg bg-sky-600 px-3.5 py-2 text-xs font-semibold text-white transition hover:bg-sky-500 disabled:opacity-50"
        >
          <Send className="h-3.5 w-3.5" />
          Ask
        </button>
      </form>
    </div>
  );
}
