"""IMS Network Function (NF) topology resolver."""

from __future__ import annotations

import re
from dataclasses import dataclass

from app.schemas.domain import NetworkFunction

# Heuristic patterns matched against hostnames, User-Agent, Via, Origin-Host
NF_PATTERNS: list[tuple[re.Pattern[str], NetworkFunction]] = [
    (re.compile(r"\bp-?cscf\b", re.I), NetworkFunction.P_CSCF),
    (re.compile(r"\bi-?cscf\b", re.I), NetworkFunction.I_CSCF),
    (re.compile(r"\bs-?cscf\b", re.I), NetworkFunction.S_CSCF),
    (re.compile(r"\be-?cscf\b", re.I), NetworkFunction.E_CSCF),
    (re.compile(r"\bbgcf\b", re.I), NetworkFunction.BGCF),
    (re.compile(r"\bmgcf\b", re.I), NetworkFunction.MGCF),
    (re.compile(r"\btas\b|mmtel", re.I), NetworkFunction.TAS),
    (re.compile(r"\bsbc\b|acme|oracle-sbc|sonus|ribbon", re.I), NetworkFunction.SBC),
    (re.compile(r"\bmrf\b|mrfp|mrfc", re.I), NetworkFunction.MRF),
    (re.compile(r"\bpcrf\b", re.I), NetworkFunction.PCRF),
    (re.compile(r"\bpcf\b", re.I), NetworkFunction.PCF),
    (re.compile(r"\bhss\b", re.I), NetworkFunction.HSS),
    (re.compile(r"\budm\b", re.I), NetworkFunction.UDM),
    (re.compile(r"\budr\b", re.I), NetworkFunction.UDR),
    (re.compile(r"\bsmf\b", re.I), NetworkFunction.SMF),
    (re.compile(r"\bamf\b", re.I), NetworkFunction.AMF),
    (re.compile(r"\bims[-_]?as\b|appserver", re.I), NetworkFunction.IMS_AS),
]


@dataclass(slots=True)
class ResolvedNode:
    nf_type: NetworkFunction
    name: str
    ip_address: str


class NetworkElementResolver:
    """Resolves IPs, ports, Diameter hosts, and SIP headers into IMS Network Functions."""

    def __init__(self, known_elements: list[dict] | None = None) -> None:
        self._ip_map: dict[str, tuple[NetworkFunction, str]] = {}
        self._host_map: dict[str, tuple[NetworkFunction, str]] = {}
        self._auto_discovered: dict[str, ResolvedNode] = {}

        for item in known_elements or []:
            nf = NetworkFunction(item["nf_type"])
            name = item["name"]
            if item.get("ip_address"):
                self._ip_map[item["ip_address"]] = (nf, name)
            if item.get("fqdn"):
                self._host_map[item["fqdn"].lower()] = (nf, name)
            if item.get("diameter_host"):
                self._host_map[item["diameter_host"].lower()] = (nf, name)

    @staticmethod
    def infer_nf_from_hints(*hints: str | None) -> NetworkFunction | None:
        for hint in hints:
            if not hint:
                continue
            for pattern, nf in NF_PATTERNS:
                if pattern.search(hint):
                    return nf
        return None

    def resolve(
        self,
        ip_address: str,
        port: int | None = None,
        protocol: str = "SIP",
        host_hint: str | None = None,
        header_hint: str | None = None,
        is_client_ephemeral: bool = False,
    ) -> ResolvedNode:
        """Resolve an endpoint IP + protocol context to an IMS NetworkFunction + node name."""
        if ip_address in self._ip_map:
            nf, name = self._ip_map[ip_address]
            return ResolvedNode(nf_type=nf, name=name, ip_address=ip_address)

        if host_hint and host_hint.lower() in self._host_map:
            nf, name = self._host_map[host_hint.lower()]
            return ResolvedNode(nf_type=nf, name=name, ip_address=ip_address)

        inferred = self.infer_nf_from_hints(host_hint, header_hint)
        if inferred is not None:
            short_ip = ip_address.split(".")[-1]
            node_name = host_hint.split(".")[0].upper() if host_hint else f"{inferred.value}-{short_ip}"
            node = ResolvedNode(nf_type=inferred, name=node_name, ip_address=ip_address)
            self._ip_map[ip_address] = (inferred, node_name)
            self._auto_discovered[ip_address] = node
            return node

        # Protocol-level fallback heuristics
        if protocol == "DNS" or port == 53:
            return ResolvedNode(nf_type=NetworkFunction.DNS, name=f"DNS-{ip_address}", ip_address=ip_address)

        if is_client_ephemeral and protocol == "SIP":
            return ResolvedNode(nf_type=NetworkFunction.UE, name=f"UE-{ip_address}", ip_address=ip_address)

        return ResolvedNode(nf_type=NetworkFunction.UNKNOWN, name=ip_address, ip_address=ip_address)

    @property
    def auto_discovered_nodes(self) -> list[ResolvedNode]:
        return list(self._auto_discovered.values())
