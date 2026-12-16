"""Automated IMS Call Flow Ladder Diagram Generator (JSON, ASCII, Mermaid)."""

from __future__ import annotations

from app.engines.state_failure import EventSnapshot
from app.schemas.domain import LadderActor, LadderDiagram, LadderStep, NetworkFunction

# Standard IMS signaling path ordering for left-to-right columns
NF_ORDER: dict[NetworkFunction, int] = {
    NetworkFunction.UE: 0,
    NetworkFunction.AMF: 1,
    NetworkFunction.SMF: 2,
    NetworkFunction.SBC: 3,
    NetworkFunction.P_CSCF: 4,
    NetworkFunction.E_CSCF: 5,
    NetworkFunction.I_CSCF: 6,
    NetworkFunction.S_CSCF: 7,
    NetworkFunction.TAS: 8,
    NetworkFunction.IMS_AS: 9,
    NetworkFunction.MRF: 10,
    NetworkFunction.BGCF: 11,
    NetworkFunction.MGCF: 12,
    NetworkFunction.HSS: 13,
    NetworkFunction.UDM: 14,
    NetworkFunction.UDR: 15,
    NetworkFunction.PCRF: 16,
    NetworkFunction.PCF: 17,
    NetworkFunction.DNS: 18,
    NetworkFunction.UNKNOWN: 19,
}


def generate_ladder_diagram(
    call_id: str,
    events: list[EventSnapshot],
    failure_node: NetworkFunction | None = None,
    failure_node_name: str | None = None,
    failure_packet_number: int | None = None,
) -> LadderDiagram:
    """Build an ordered ladder diagram from correlated SIP + Diameter + DNS events."""
    actor_map: dict[str, LadderActor] = {}

    def _actor_key(nf: NetworkFunction, name: str, ip: str) -> str:
        label = name or nf.value
        if label not in actor_map:
            actor_map[label] = LadderActor(
                id=label,
                label=label,
                nf_type=nf,
                ip_address=ip,
            )
        return label

    steps: list[LadderStep] = []
    for idx, ev in enumerate(events, start=1):
        src_id = _actor_key(ev.src_nf, ev.src_node_name, ev.src_ip)
        dst_id = _actor_key(ev.dst_nf, ev.dst_node_name, ev.dst_ip)
        label = ev.method_or_cmd or (str(ev.response_code) if ev.response_code else ev.protocol)
        if not ev.is_request and ev.response_code:
            label = f"{ev.response_code}"
        steps.append(
            LadderStep(
                sequence=idx,
                frame_number=ev.frame_number,
                timestamp=ev.timestamp,
                rel_time_ms=ev.rel_time_ms,
                protocol=ev.protocol,
                from_actor=src_id,
                to_actor=dst_id,
                label=label,
                detail=ev.summary,
                is_request=ev.is_request,
                is_error=ev.is_error,
                response_code=ev.response_code,
            )
        )

    actors = sorted(
        actor_map.values(),
        key=lambda a: (NF_ORDER.get(a.nf_type, 99), a.label),
    )

    ascii_diagram = _render_ascii(actors, steps, failure_node_name or (failure_node.value if failure_node else None), failure_packet_number)
    mermaid_diagram = _render_mermaid(actors, steps)

    return LadderDiagram(
        call_id=call_id,
        actors=actors,
        steps=steps,
        failure_node=failure_node_name or (failure_node.value if failure_node else None),
        failure_label=f"Packet #{failure_packet_number}" if failure_packet_number else None,
        ascii_diagram=ascii_diagram,
        mermaid_diagram=mermaid_diagram,
    )


def _render_ascii(
    actors: list[LadderActor],
    steps: list[LadderStep],
    failure_label: str | None,
    failure_pkt: int | None,
) -> str:
    if not actors:
        return "No signaling events"
    lines: list[str] = []
    header = " | ".join(a.label for a in actors)
    lines.append(header)
    lines.append("-" * max(len(header), 32))
    for step in steps:
        arrow = "-->" if step.is_request else "<--"
        mark = " [X FAILURE]" if (failure_pkt and step.frame_number == failure_pkt) or step.is_error else ""
        lines.append(
            f"#{step.frame_number:<6} +{step.rel_time_ms:>7.1f}ms  "
            f"{step.from_actor} {arrow} {step.to_actor} : [{step.protocol}] {step.detail}{mark}"
        )
    if failure_label:
        lines.append("-" * max(len(header), 32))
        lines.append(f"X Failure Node = {failure_label}" + (f" (Packet {failure_pkt})" if failure_pkt else ""))
    return "\n".join(lines)


def _render_mermaid(actors: list[LadderActor], steps: list[LadderStep]) -> str:
    lines = ["sequenceDiagram"]
    for a in actors:
        safe = a.id.replace("-", "_")
        lines.append(f'    participant {safe} as {a.label}')
    for step in steps:
        src = step.from_actor.replace("-", "_")
        dst = step.to_actor.replace("-", "_")
        arrow = "->>" if step.is_request else "-->>"
        lines.append(f"    {src}{arrow}{dst}: #{step.frame_number} {step.detail}")
    return "\n".join(lines)
