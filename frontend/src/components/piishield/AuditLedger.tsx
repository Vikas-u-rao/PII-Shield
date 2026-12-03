import { Fragment, useState } from "react";
import { Panel, Tag, actionTone } from "./primitives";
import { AUDIT_ROWS } from "@/lib/piishield/mock-data";
import { cn } from "@/lib/utils";
import { Copy, Check, ShieldCheck, Lock, Hash } from "lucide-react";

export function AuditLedger() {
  const [copied, setCopied] = useState<string | null>(null);

  const copy = async (hash: string) => {
    try {
      await navigator.clipboard.writeText(hash);
      setCopied(hash);
      setTimeout(() => setCopied((c) => (c === hash ? null : c)), 1500);
    } catch {
      /* clipboard unavailable */
    }
  };

  const grouped = AUDIT_ROWS.reduce((acc, row) => {
    if (!acc[row.requestId]) acc[row.requestId] = [];
    acc[row.requestId].push(row);
    return acc;
  }, {} as Record<string, typeof AUDIT_ROWS>);

  return (
    <div className="flex flex-col gap-5 animate-fade-in">
      {/* Compliance banner */}
      <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between border border-emerald-200 bg-emerald-50/70 px-5 py-4 rounded-xl">
        <div className="flex items-start gap-3.5">
          <div className="mt-0.5 size-9 shrink-0 rounded-xl bg-emerald-100 flex items-center justify-center text-emerald-700">
            <ShieldCheck className="size-5" />
          </div>
          <div>
            <p className="font-mono text-xs tracking-wider text-emerald-800 font-bold">
              ZERO RAW PII IN PERSISTENT STORAGE
            </p>
            <p className="mt-1 text-sm text-slate-700 leading-relaxed">
              Audit records store one-way salted HMAC-SHA256 hashes only. Raw PII lives exclusively in the Fernet-encrypted session vault with TTL expiry.
            </p>
          </div>
        </div>
        <div className="flex items-center gap-2 shrink-0">
          <Tag tone="info">ISO 27701</Tag>
          <Tag tone="info">DPDP 2023</Tag>
        </div>
      </div>

      {/* Audit table */}
      <Panel
        title="Cryptographic Audit Ledger"
        icon={<Hash className="size-4" />}
        bodyClassName="overflow-auto"
      >
        <table className="w-full border-collapse">
          <thead>
            <tr className="border-b border-border bg-slate-50/80">
              {["Entity", "Detector", "Action", "Outcome", "HMAC-SHA256 Hash"].map((h) => (
                <th key={h} className="label-sm px-5 py-3 text-left">
                  {h}
                </th>
              ))}
            </tr>
          </thead>
          <tbody>
            {Object.entries(grouped).map(([reqId, rows]) => (
              <Fragment key={reqId}>
                <tr>
                  <td colSpan={5} className="bg-slate-50/60 px-5 py-2 border-y border-slate-200/80">
                    <div className="flex items-center gap-2">
                      <Lock className="size-3 text-slate-400" />
                      <span className="text-[11px] font-semibold uppercase tracking-wider text-slate-500">
                        Request
                      </span>
                      <span className="font-mono text-xs font-medium text-slate-700">{reqId}</span>
                    </div>
                  </td>
                </tr>
                {rows.map((row, i) => (
                  <tr
                    key={`${reqId}-${i}`}
                    className="border-b border-slate-100 hover:bg-slate-50/60 transition-colors"
                  >
                    <td className="px-5 py-3.5 font-mono text-sm font-semibold text-slate-900">
                      {row.entity}
                    </td>
                    <td className="px-5 py-3.5">
                      <span className="rounded-md bg-slate-100 px-2.5 py-1 font-mono text-xs text-slate-700">
                        {row.detector}
                      </span>
                    </td>
                    <td className="px-5 py-3.5">
                      <Tag tone={actionTone(row.action)}>{row.action}</Tag>
                    </td>
                    <td className="px-5 py-3.5">
                      <Tag tone={row.outcome === "BLOCKED" ? "danger" : "ok"} dot>
                        {row.outcome}
                      </Tag>
                    </td>
                    <td className="px-5 py-3.5">
                      <div className="flex items-center gap-2">
                        <code className="rounded bg-slate-100 px-2 py-0.5 font-mono text-xs text-slate-600 select-all">
                          {row.hash.slice(0, 12)}…{row.hash.slice(-4)}
                        </code>
                        <button
                          type="button"
                          onClick={() => copy(row.hash)}
                          className={cn(
                            "flex size-7 items-center justify-center rounded-lg border transition-all",
                            copied === row.hash
                              ? "border-emerald-200 bg-emerald-50 text-emerald-700"
                              : "border-slate-200 bg-white text-slate-500 hover:border-slate-300 hover:text-slate-900",
                          )}
                          title="Copy full hash"
                        >
                          {copied === row.hash ? (
                            <Check className="size-3.5" />
                          ) : (
                            <Copy className="size-3.5" />
                          )}
                        </button>
                      </div>
                    </td>
                  </tr>
                ))}
              </Fragment>
            ))}
          </tbody>
        </table>
      </Panel>
    </div>
  );
}
