"""AI Copilot Layer — Evidence-Grounded Telecom Troubleshooting Assistant."""

from __future__ import annotations

import httpx

from app.core.config import Settings
from app.schemas.domain import CopilotAskResponse, CopilotMessage, SipCallDetail


async def answer_copilot_question(
    call: SipCallDetail,
    question: str,
    history: list[CopilotMessage],
    settings: Settings,
) -> CopilotAskResponse:
    """Answer an engineer's troubleshooting question grounded in call trace evidence."""
    rca = call.root_cause
    failure_node = (
        rca.failure_node_name if rca and rca.failure_node_name
        else (call.failure_node_name or (call.failure_node.value if call.failure_node else "N/A"))
    )
    reason = (
        rca.failure_reason if rca
        else f"{call.final_response_code or ''} {call.final_reason_phrase or call.call_state.value}".strip()
    )
    evidence = (
        rca.evidence_packets if rca and rca.evidence_packets
        else ([call.failure_packet_number] if call.failure_packet_number else [])
    )
    checks = rca.recommended_checks if rca else []
    compliance_refs = [f"{v.spec_reference}: {v.title}" for v in (rca.compliance_violations if rca else [])]

    # Deterministic structured telecom response (always works offline / air-gapped)
    deterministic_answer = _synthesize_deterministic_answer(call, question, failure_node, reason, evidence, checks, compliance_refs)

    if settings.llm_provider in ("openai", "ollama") and (settings.llm_api_key or settings.llm_provider == "ollama"):
        try:
            llm_answer = await _call_external_llm(call, question, history, deterministic_answer, settings)
            return CopilotAskResponse(
                answer=llm_answer,
                failure_node=failure_node,
                reason=reason,
                evidence_packets=evidence,
                recommended_checks=checks,
                compliance_references=compliance_refs,
                provider=f"{settings.llm_provider}:{settings.llm_model}",
            )
        except Exception:
            # Safe fallback to deterministic synthesis
            pass

    return CopilotAskResponse(
        answer=deterministic_answer,
        failure_node=failure_node,
        reason=reason,
        evidence_packets=evidence,
        recommended_checks=checks,
        compliance_references=compliance_refs,
        provider="deterministic-telecom-engine",
    )


def _synthesize_deterministic_answer(
    call: SipCallDetail,
    question: str,
    failure_node: str,
    reason: str,
    evidence: list[int],
    checks: list[str],
    compliance_refs: list[str],
) -> str:
    q = question.lower()
    pkt_str = ", ".join(f"Packet {p}" for p in evidence) if evidence else "No specific failure frame"

    lines: list[str] = []
    if call.call_state.value == "SUCCESS" and not compliance_refs:
        lines.append(f"Call `{call.call_id}` completed successfully (`200 OK`, {call.procedure_type}).")
        if call.diameter_sessions:
            lines.append(
                f"Correlated Diameter transactions: "
                + ", ".join(f"{d.interface_name} {d.command_abbrev} ({d.result_name or 'OK'})" for d in call.diameter_sessions)
            )
        return "\n".join(lines)

    if "diameter" in q or "hss" in q or "pcrf" in q or "cx" in q or "rx" in q:
        if call.diameter_sessions:
            lines.append("Correlated Diameter Transactions:")
            for d in call.diameter_sessions:
                lines.append(
                    f"- {d.interface_name} {d.command_abbrev} (Session-Id: `{d.session_id}`) | "
                    f"Result: {d.experimental_result_code or d.result_code or 'Pending'} {d.result_name or ''} | "
                    f"Host: {d.origin_host or 'N/A'} -> {d.destination_host or 'N/A'} (Frames {d.request_frame}/{d.answer_frame})"
                )
        else:
            lines.append("No Diameter (Cx/Rx/Gx) transactions were correlated with this SIP Call-ID in the capture.")
        return "\n".join(lines)

    if "3gpp" in q or "compliance" in q or "spec" in q or "prack" in q:
        if compliance_refs:
            lines.append("3GPP Compliance Violations Detected:")
            for ref in compliance_refs:
                lines.append(f"- {ref}")
        else:
            lines.append("No 3GPP TS 24.229 / 23.228 / 29.228 / 29.229 compliance violations were detected.")
        return "\n".join(lines)

    # Default comprehensive RCA summary matching telecom NOC format
    lines.append(f"Call failed at {failure_node}.")
    lines.append(f"Reason: {reason}.")
    lines.append(f"Evidence: {pkt_str}.")
    lines.append(f"Node: {failure_node}.")
    lines.append(f"Procedure: {call.procedure_type} | State: {call.call_state.value}.")

    if call.root_cause and call.root_cause.likely_causes:
        lines.append("\nLikely causes:")
        for c in call.root_cause.likely_causes[:4]:
            lines.append(f"- {c}")

    if call.diameter_sessions:
        diam_errs = [d for d in call.diameter_sessions if d.is_error]
        if diam_errs:
            lines.append("\nCorrelated Diameter errors:")
            for d in diam_errs:
                lines.append(f"- {d.interface_name} {d.command_abbrev}: {d.result_name} (Packet {d.answer_frame})")

    if checks:
        lines.append("\nRecommended checks:")
        for chk in checks[:5]:
            lines.append(f"- {chk}")

    return "\n".join(lines)


async def _call_external_llm(
    call: SipCallDetail,
    question: str,
    history: list[CopilotMessage],
    ground_truth: str,
    settings: Settings,
) -> str:
    """Optionally enhance explanation using an OpenAI-compatible or Ollama endpoint."""
    system_prompt = (
        "You are IMS Copilot, a Principal 3GPP IMS Telecom Troubleshooter. "
        "Answer ONLY from the verified PCAP trace evidence below. Never invent packet numbers or nodes.\n\n"
        f"Call-ID: {call.call_id}\n"
        f"Procedure: {call.procedure_type}\n"
        f"State: {call.call_state.value}\n"
        f"Verified Analysis:\n{ground_truth}\n"
    )
    messages = [{"role": "system", "content": system_prompt}]
    for msg in history[-6:]:
        messages.append({"role": msg.role, "content": msg.content})
    messages.append({"role": "user", "content": question})

    headers = {"Content-Type": "application/json"}
    if settings.llm_api_key:
        headers["Authorization"] = f"Bearer {settings.llm_api_key}"

    url = f"{settings.llm_api_base.rstrip('/')}/chat/completions"
    async with httpx.AsyncClient(timeout=settings.llm_timeout_sec) as client:
        resp = await client.post(
            url,
            headers=headers,
            json={"model": settings.llm_model, "messages": messages, "temperature": 0.1},
        )
        resp.raise_for_status()
        data = resp.json()
        return data["choices"][0]["message"]["content"].strip()
