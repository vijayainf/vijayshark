"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";
import { Activity, Network, PhoneCall, UploadCloud } from "lucide-react";

const NAV_ITEMS = [
  { href: "/", label: "NOC Overview", icon: Activity },
  { href: "/captures", label: "PCAP Ingestion", icon: UploadCloud },
  { href: "/calls", label: "Call & Session Explorer", icon: PhoneCall },
  { href: "/topology", label: "IMS Topology", icon: Network },
];

export function Navbar() {
  const pathname = usePathname();

  return (
    <header className="sticky top-0 z-40 border-b border-slate-800 bg-[#0d1322]/95 backdrop-blur">
      <div className="mx-auto flex h-16 max-w-[1440px] items-center justify-between px-4 sm:px-6 lg:px-8">
        <div className="flex items-center gap-8">
          <Link href="/" className="flex items-center gap-2.5">
            <svg width="36" height="36" viewBox="0 0 100 100" aria-label="AT&T Logo">
              <defs>
                <linearGradient id="attNavGrad" x1="0%" y1="0%" x2="100%" y2="100%">
                  <stop offset="0%" stopColor="#38bdf8" />
                  <stop offset="100%" stopColor="#0057b8" />
                </linearGradient>
              </defs>
              <circle cx="50" cy="50" r="46" fill="url(#attNavGrad)" stroke="#ffffff" strokeWidth="3" />
              <path d="M12,32 Q50,24 88,32 L92,39 Q50,31 8,39 Z" fill="#ffffff" opacity="0.95" />
              <path d="M5,48 Q50,41 95,48 L95,55 Q50,48 5,55 Z" fill="#ffffff" opacity="0.95" />
              <path d="M9,64 Q50,58 91,64 L87,71 Q50,65 13,71 Z" fill="#ffffff" opacity="0.95" />
              <path d="M22,79 Q50,75 78,79 L72,85 Q50,81 28,85 Z" fill="#ffffff" opacity="0.95" />
            </svg>
            <div>
              <div className="text-sm font-bold tracking-wide text-white">vijayshark</div>
              <div className="text-[10px] font-medium uppercase tracking-widest text-sky-400">
                AT&amp;T IMS &amp; 3GPP Protocol Workbench
              </div>
            </div>
          </Link>

          <nav className="hidden items-center gap-1 md:flex">
            {NAV_ITEMS.map(({ href, label, icon: Icon }) => {
              const active = href === "/" ? pathname === "/" : pathname.startsWith(href);
              return (
                <Link
                  key={href}
                  href={href}
                  className={`flex items-center gap-2 rounded-lg px-3 py-2 text-sm font-medium transition-colors ${
                    active
                      ? "bg-sky-500/15 text-sky-300 ring-1 ring-sky-500/30"
                      : "text-slate-400 hover:bg-slate-800/70 hover:text-slate-100"
                  }`}
                >
                  <Icon className="h-4 w-4" />
                  {label}
                </Link>
              );
            })}
          </nav>
        </div>

        <div className="flex items-center gap-3">
          <span className="inline-flex items-center gap-1.5 rounded-full bg-emerald-500/10 px-2.5 py-1 text-xs font-medium text-emerald-400 ring-1 ring-emerald-500/25">
            <span className="h-1.5 w-1.5 rounded-full bg-emerald-400" />
            TShark Stream Engine Ready
          </span>
        </div>
      </div>
    </header>
  );
}
