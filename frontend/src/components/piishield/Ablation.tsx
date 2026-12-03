import { Panel, Tag } from "./primitives";
import { ABLATION_ROWS } from "@/lib/piishield/mock-data";
import { cn } from "@/lib/utils";
import { FlaskConical, Info, Trophy } from "lucide-react";

function AccuracyBar({ value, highlight }: { value: string; highlight: boolean }) {
  const num = parseInt(value, 10);
  if (isNaN(num)) return <span className="text-slate-400">—</span>;
  return (
    <div className="flex items-center gap-3">
      <div className="h-2.5 w-32 rounded-full bg-slate-100 overflow-hidden">
        <div
          className={cn(
            "h-full rounded-full animate-fill",
            highlight ? "bg-emerald-500" : "bg-indigo-400",
          )}
          style={{ width: `${num}%` }}
        />
      </div>
      <span
        className={cn(
          "font-mono text-sm tabular-nums",
          highlight ? "font-bold text-emerald-700" : "text-slate-700",
        )}
      >
        {value}
      </span>
    </div>
  );
}

export function Ablation() {
  return (
    <div className="flex flex-col gap-5 animate-fade-in">
      <Panel
        title="Architecture Ablation Study"
        icon={<FlaskConical className="size-4" />}
        right={<Tag tone="info">N=1000 SYNTHETIC CORPUS</Tag>}
        bodyClassName="overflow-auto"
      >
        <table className="w-full border-collapse">
          <thead>
            <tr className="border-b border-border bg-slate-50/80">
              <th className="label-sm px-5 py-3 text-left w-60">Pipeline Configuration</th>
              <th className="label-sm px-5 py-3 text-left">Detection Accuracy</th>
              <th className="label-sm px-5 py-3 text-right w-40">False Positive Rate</th>
              <th className="label-sm px-5 py-3 text-left">Empirical Finding</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-100">
            {ABLATION_ROWS.map((r) => (
              <tr
                key={r.architecture}
                className={cn(
                  "hover:bg-slate-50/70 transition-colors",
                  r.highlight && "bg-emerald-50/40 hover:bg-emerald-50/70",
                )}
              >
                <td className="px-5 py-4">
                  <div className="flex items-center gap-2">
                    {r.highlight && <Trophy className="size-4 text-emerald-600 shrink-0" />}
                    <span
                      className={cn(
                        "font-mono text-sm",
                        r.highlight ? "font-bold text-slate-900" : "text-slate-800",
                      )}
                    >
                      {r.architecture}
                    </span>
                    {r.highlight && <Tag tone="ok">OURS</Tag>}
                  </div>
                </td>
                <td className="px-5 py-4">
                  <AccuracyBar value={r.accuracy} highlight={r.highlight} />
                </td>
                <td
                  className={cn(
                    "px-5 py-4 text-right font-mono text-sm",
                    r.fpr === "0%*" ? "font-bold text-emerald-700" : "text-slate-700",
                  )}
                >
                  {r.fpr}
                </td>
                <td className="px-5 py-4 text-sm text-slate-600">{r.observation}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </Panel>

      {/* Methodology note */}
      <div className="border border-slate-200 bg-white rounded-xl p-5 text-sm text-slate-600 leading-relaxed flex gap-3.5 shadow-[0_1px_2px_rgba(15,23,42,0.04)]">
        <div className="mt-0.5 size-9 shrink-0 rounded-xl bg-sky-50 flex items-center justify-center text-sky-600">
          <Info className="size-4.5" />
        </div>
        <div>
          <div className="text-xs font-semibold text-slate-800 uppercase tracking-wider mb-1">
            Methodology Note
          </div>
          <p>
            Pure regex suffers high false positives by flagging arbitrary 12-digit numbers as Aadhaar without the Verhoeff D₅ checksum, while out-of-the-box Microsoft Presidio misses Indian national identifiers (PAN, Aadhaar, Voter ID). PIIShield&apos;s 4-tier hybrid pipeline combines{" "}
            <strong className="text-slate-900">mathematical checksums</strong> (Verhoeff, Luhn mod-10),{" "}
            <strong className="text-slate-900">structural patterns</strong>, and{" "}
            <strong className="text-slate-900">contextual NER</strong>.
          </p>
        </div>
      </div>
    </div>
  );
}
