import { Fragment, useState } from "react";
import { Panel, Tag, actionTone } from "./primitives";
import { POLICY_ROWS, type PolicyAction, type PolicyRow } from "@/lib/piishield/mock-data";
import { cn } from "@/lib/utils";
import { ChevronDown, Shield, Info } from "lucide-react";

const ACTIONS: PolicyAction[] = ["MASK", "PSEUDONYMIZE", "BLOCK", "ALLOW"];

function ActionSelect({ row, onChange }: { row: PolicyRow; onChange: (a: PolicyAction) => void }) {
  const [open, setOpen] = useState(false);

  return (
    <div className="relative inline-block">
      <button
        type="button"
        onClick={() => setOpen(!open)}
        className={cn(
          "inline-flex items-center gap-1.5 rounded-lg border px-2.5 py-1 font-mono text-xs font-medium transition-all",
          row.action === "BLOCK" && "border-rose-200 bg-rose-50 text-rose-700",
          row.action === "MASK" && "border-amber-200 bg-amber-50 text-amber-700",
          row.action === "PSEUDONYMIZE" && "border-violet-200 bg-violet-50 text-violet-700",
          row.action === "ALLOW" && "border-emerald-200 bg-emerald-50 text-emerald-700",
        )}
      >
        {row.action}
        <ChevronDown className="size-3.5 opacity-60" />
      </button>
      {open && (
        <>
          <div className="fixed inset-0 z-40" onClick={() => setOpen(false)} />
          <div className="absolute right-0 top-full z-50 mt-1.5 w-44 rounded-xl border border-slate-200 bg-white p-1.5 shadow-lg animate-fade-in">
            {ACTIONS.map((a) => (
              <button
                key={a}
                type="button"
                onClick={() => {
                  onChange(a);
                  setOpen(false);
                }}
                className={cn(
                  "flex w-full items-center rounded-lg px-2.5 py-2 text-left transition-colors",
                  a === row.action ? "bg-indigo-50" : "hover:bg-slate-50",
                )}
              >
                <Tag tone={actionTone(a)}>{a}</Tag>
              </button>
            ))}
          </div>
        </>
      )}
    </div>
  );
}

export function PolicyGovernance() {
  const [rows, setRows] = useState(POLICY_ROWS);

  const tierGroups = rows.reduce((acc, row) => {
    if (!acc[row.tier]) acc[row.tier] = [];
    acc[row.tier].push(row);
    return acc;
  }, {} as Record<string, PolicyRow[]>);

  const tierDescriptions: Record<string, string> = {
    "Tier 1": "Checksum-Validated Identifiers",
    "Tier 2": "Pattern-Matched Identifiers",
    "Tier 3": "NER-Resolved Entities",
  };

  return (
    <Panel
      title="Policy Rules"
      icon={<Shield className="size-4" />}
      right={
        <div className="flex items-center gap-2">
          <Tag tone="info">STRICT MODE</Tag>
          <Tag tone="ok" dot>FAIL-CLOSED</Tag>
        </div>
      }
      bodyClassName="overflow-auto"
      className="animate-fade-in"
    >
      <table className="w-full border-collapse">
        <thead>
          <tr className="border-b border-border bg-slate-50/80">
            {["Entity", "Detector", "Description", "Action"].map((h) => (
              <th key={h} className="label-sm px-5 py-3 text-left">
                {h}
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          {Object.entries(tierGroups).map(([tier, tierRows]) => (
            <Fragment key={tier}>
              <tr>
                <td colSpan={4} className="bg-slate-50/60 px-5 py-2.5 border-y border-slate-200/80">
                  <span className="text-xs font-semibold text-slate-800">{tier}</span>
                  <span className="ml-2 text-xs text-slate-500">
                    — {tierDescriptions[tier]}
                  </span>
                </td>
              </tr>
              {tierRows.map((row) => (
                <tr key={row.entity} className="border-b border-slate-100 hover:bg-slate-50/60 transition-colors">
                  <td className="px-5 py-3.5 font-mono text-sm font-semibold text-slate-900">
                    {row.entity}
                  </td>
                  <td className="px-5 py-3.5">
                    <span className="rounded-md bg-slate-100 px-2.5 py-1 font-mono text-xs text-slate-700">
                      {row.detector}
                    </span>
                  </td>
                  <td className="px-5 py-3.5 text-sm text-slate-600">{row.description}</td>
                  <td className="px-5 py-3.5">
                    <ActionSelect
                      row={row}
                      onChange={(action) => {
                        setRows((prev) =>
                          prev.map((r) => (r.entity === row.entity ? { ...r, action } : r)),
                        );
                      }}
                    />
                  </td>
                </tr>
              ))}
            </Fragment>
          ))}
        </tbody>
      </table>
      <div className="border-t border-border bg-slate-50/50 px-5 py-3.5 text-xs text-slate-600 flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <Info className="size-3.5 text-slate-400" />
          <span>
            Precedence (§3): Tier 1 Checksum › Tier 2 Pattern › Tier 3 NER. Unlisted entities →{" "}
            <strong className="font-mono text-rose-700">DENY</strong>
          </span>
        </div>
        <Tag tone="info">DPDP 2023</Tag>
      </div>
    </Panel>
  );
}
