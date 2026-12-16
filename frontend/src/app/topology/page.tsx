"use client";

import { useEffect, useState } from "react";
import { Network, Plus, Trash2 } from "lucide-react";
import { imsApi } from "@/lib/api";
import type { NetworkElement, NetworkFunction } from "@/types/ims";

const NF_TYPES: NetworkFunction[] = [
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
  "DNS",
];

export default function TopologyPage() {
  const [elements, setElements] = useState<NetworkElement[]>([]);
  const [name, setName] = useState("");
  const [nfType, setNfType] = useState<NetworkFunction>("TAS");
  const [ipAddress, setIpAddress] = useState("");
  const [fqdn, setFqdn] = useState("");
  const [diamHost, setDiamHost] = useState("");

  useEffect(() => {
    imsApi.listElements().then(setElements).catch(() => {});
  }, []);

  async function handleAdd(e: React.FormEvent) {
    e.preventDefault();
    if (!name.trim() || !ipAddress.trim()) return;
    const created = await imsApi.createElement({
      name: name.trim(),
      nf_type: nfType,
      ip_address: ipAddress.trim(),
      fqdn: fqdn.trim() || undefined,
      diameter_host: diamHost.trim() || undefined,
    });
    setElements((prev) => [...prev, created]);
    setName("");
    setIpAddress("");
    setFqdn("");
    setDiamHost("");
  }

  async function handleDelete(id: string) {
    await imsApi.deleteElement(id);
    setElements((prev) => prev.filter((el) => el.id !== id));
  }

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold text-white">IMS Network Elements Registry</h1>
        <p className="mt-1 text-sm text-slate-400">
          Map core IPs, FQDNs, and Diameter Origin-Hosts to IMS Network Functions for precise Failure Point Detection.
        </p>
      </div>

      {/* Add Form */}
      <form
        onSubmit={(e) => void handleAdd(e)}
        className="grid grid-cols-1 gap-3 rounded-xl border border-slate-800 bg-[#0e1526] p-4 md:grid-cols-6"
      >
        <input
          type="text"
          value={name}
          onChange={(e) => setName(e.target.value)}
          placeholder="Node Name (e.g. TAS02)"
          required
          className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-white focus:border-sky-500 focus:outline-none"
        />
        <select
          value={nfType}
          onChange={(e) => setNfType(e.target.value as NetworkFunction)}
          className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-slate-200 focus:border-sky-500 focus:outline-none"
        >
          {NF_TYPES.map((nf) => (
            <option key={nf} value={nf}>
              {nf}
            </option>
          ))}
        </select>
        <input
          type="text"
          value={ipAddress}
          onChange={(e) => setIpAddress(e.target.value)}
          placeholder="IP Address (e.g. 10.10.4.20)"
          required
          className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-white focus:border-sky-500 focus:outline-none"
        />
        <input
          type="text"
          value={fqdn}
          onChange={(e) => setFqdn(e.target.value)}
          placeholder="FQDN (optional)"
          className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-white focus:border-sky-500 focus:outline-none"
        />
        <input
          type="text"
          value={diamHost}
          onChange={(e) => setDiamHost(e.target.value)}
          placeholder="Diameter Host (optional)"
          className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-white focus:border-sky-500 focus:outline-none"
        />
        <button
          type="submit"
          className="inline-flex items-center justify-center gap-1.5 rounded-lg bg-sky-600 px-3 py-2 text-xs font-semibold text-white hover:bg-sky-500"
        >
          <Plus className="h-4 w-4" />
          Register NF
        </button>
      </form>

      {/* Table */}
      <div className="rounded-xl border border-slate-800 bg-[#0e1526]">
        <div className="flex items-center gap-2 border-b border-slate-800 px-5 py-3">
          <Network className="h-4 w-4 text-sky-400" />
          <h2 className="text-sm font-semibold text-white">Configured &amp; Auto-Discovered Elements</h2>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-slate-800 bg-slate-900/60 text-slate-400">
              <tr>
                <th className="px-4 py-3">Name</th>
                <th className="px-4 py-3">NF Type</th>
                <th className="px-4 py-3">IP Address</th>
                <th className="px-4 py-3">FQDN / Diameter Host</th>
                <th className="px-4 py-3">Discovery</th>
                <th className="px-4 py-3 text-right">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {elements.map((el) => (
                <tr key={el.id} className="hover:bg-slate-800/30">
                  <td className="px-4 py-3 font-semibold text-white">{el.name}</td>
                  <td className="px-4 py-3">
                    <span className="rounded bg-sky-500/15 px-2 py-0.5 text-[11px] font-semibold text-sky-300">
                      {el.nf_type}
                    </span>
                  </td>
                  <td className="px-4 py-3 font-mono text-slate-300">{el.ip_address}</td>
                  <td className="px-4 py-3 font-mono text-slate-400">
                    {el.fqdn || el.diameter_host || "-"}
                  </td>
                  <td className="px-4 py-3 text-slate-400">
                    {el.is_auto_discovered ? "Auto-discovered" : "Manual"}
                  </td>
                  <td className="px-4 py-3 text-right">
                    <button
                      type="button"
                      onClick={() => void handleDelete(el.id)}
                      className="rounded p-1 text-slate-500 hover:bg-rose-500/15 hover:text-rose-400"
                    >
                      <Trash2 className="h-4 w-4" />
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
