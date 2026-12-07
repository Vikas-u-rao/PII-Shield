import { useMemo, useState } from "react";
import { Panel, Tag, actionTone, EmptyState } from "./primitives";
import { PRESETS, type SimulationResult } from "@/lib/piishield/mock-data";
import { cn } from "@/lib/utils";
import {
  Send,
  ShieldAlert,
  RotateCcw,
  Sparkles,
  ShieldCheck,
  MessageSquare,
  ListChecks,
  Loader2,
} from "lucide-react";

const SUBTABS = [
  { id: "inbound", label: "Scrubbed Prompt", icon: ShieldCheck },
  { id: "model", label: "LLM Saw & Replied", icon: Sparkles },
  { id: "outbound", label: "Final Restored", icon: MessageSquare },
  { id: "telemetry", label: "Detected PII", icon: ListChecks },
] as const;

type SubTab = (typeof SUBTABS)[number]["id"];

function Highlighted({ result }: { result: SimulationResult }) {
  const parts = useMemo(() => {
    const tokens = result.highlights.map((h) => h.text);
    if (!tokens.length) return [{ text: result.scrubbed, tone: null as null | string }];
    const pattern = new RegExp(
      `(${tokens.map((t) => t.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")).join("|")})`,
      "g",
    );
    return result.scrubbed.split(pattern).map((chunk) => ({
      text: chunk,
      tone: result.highlights.find((h) => h.text === chunk)?.tone ?? null,
    }));
  }, [result]);

  return (
    <div className="rounded-xl border border-slate-200 bg-slate-50/70 p-4 font-mono text-sm leading-8 text-slate-800 whitespace-pre-wrap">
      {parts.map((p, i) =>
        p.tone ? (
          <span
            key={i}
            className={cn(
              "inline-flex items-center rounded-md border px-2 py-0.5 text-xs font-semibold mx-0.5",
              p.tone === "mask"
                ? "border-amber-200 bg-amber-50 text-amber-800"
                : "border-violet-200 bg-violet-50 text-violet-800",
            )}
          >
            {p.text}
          </span>
        ) : (
          <span key={i}>{p.text}</span>
        ),
      )}
    </div>
  );
}

function MetaBlock({ items }: { items: [string, string][] }) {
  return (
    <dl className="mt-5 divide-y divide-slate-200/80 rounded-xl border border-slate-200 bg-white px-4">
      {items.map(([k, v]) => (
        <div key={k} className="flex items-baseline justify-between gap-4 py-3">
          <dt className="text-xs font-medium text-slate-500">{k}</dt>
          <dd className="text-right font-mono text-xs font-medium text-slate-800">{v}</dd>
        </div>
      ))}
    </dl>
  );
}

function BlockedView({ result }: { result: SimulationResult }) {
  const b = result.blocked!;
  return (
    <div className="p-5 space-y-4 animate-fade-in">
      <div className="rounded-xl border border-rose-200 bg-rose-50/70 p-5">
        <div className="flex items-center gap-2.5 text-rose-700">
          <ShieldAlert className="size-5 shrink-0" />
          <span className="text-sm font-bold tracking-tight">
            Request Blocked — Restricted PII Detected
          </span>
        </div>
        <p className="mt-2 text-sm text-slate-700 leading-relaxed">
          Entity <strong className="font-mono text-rose-700">{b.entity}</strong> matched a{" "}
          <strong className="font-mono text-rose-700">BLOCK</strong> policy rule (HTTP {b.http}). Zero bytes reached the external LLM.
        </p>
      </div>

      <div className="grid grid-cols-2 gap-3 sm:grid-cols-3">
        {[
          ["Policy Action", "BLOCK"],
          ["Restricted Entity", b.entity],
          ["Interception", b.gateway],
          ["HTTP Status", `${b.http} Forbidden`],
          ["Forwarded Bytes", `${b.forwardedBytes}`],
          ["Fail Mode", "Fail-Closed"],
        ].map(([k, v]) => (
          <div key={k} className="rounded-xl border border-slate-200 bg-slate-50/60 px-3.5 py-2.5">
            <div className="text-[11px] font-medium text-slate-500">{k}</div>
            <div className="mt-1 font-mono text-xs font-semibold text-slate-900">{v}</div>
          </div>
        ))}
      </div>
    </div>
  );
}

export function GatewayInspector({
  prompt,
  setPrompt,
  result,
  error,
  running,
  onDispatch,
  onReset,
  isLive,
  setIsLive,
}: {
  prompt: string;
  setPrompt: (v: string) => void;
  result: SimulationResult | null;
  error: string | null;
  running: boolean;
  onDispatch: () => void;
  onReset: () => void;
  isLive: boolean;
  setIsLive: (v: boolean) => void;
}) {
  const [sub, setSub] = useState<SubTab>("inbound");
  const blocked = result?.kind === "blocked";

  return (
    <div className="grid grid-cols-1 gap-5 lg:grid-cols-[420px_1fr] animate-fade-in">
      {/* Left: Request Dispatcher */}
      <Panel
        title="Send Prompt"
        icon={<Send className="size-4" />}
        right={
          <div className="inline-flex rounded-lg border border-slate-200 bg-slate-100 p-0.5">
            <button
              type="button"
              disabled={running}
              onClick={() => setIsLive(false)}
              className={cn(
                "rounded-md px-2.5 py-1 text-xs font-medium transition-all",
                "disabled:cursor-not-allowed disabled:opacity-50",
                !isLive
                  ? "bg-white text-slate-900 shadow-xs"
                  : "text-slate-500 hover:text-slate-800",
              )}
            >
              Simulation
            </button>
            <button
              type="button"
              disabled={running}
              onClick={() => setIsLive(true)}
              className={cn(
                "inline-flex items-center gap-1.5 rounded-md px-2.5 py-1 text-xs font-medium transition-all",
                "disabled:cursor-not-allowed disabled:opacity-50",
                isLive
                  ? "bg-emerald-600 text-white shadow-xs"
                  : "text-slate-500 hover:text-slate-800",
              )}
            >
              {isLive && <span className="size-1.5 rounded-full bg-white animate-pulse-dot" />}
              Live :8000
            </button>
          </div>
        }
        bodyClassName="flex flex-col p-5 gap-4"
      >
        {/* Presets */}
        <div>
          <div className="text-xs font-medium text-slate-500 mb-2">Sample Prompts</div>
          <div className="grid grid-cols-2 gap-2">
            {PRESETS.map((p) => {
              const selected = prompt === p.prompt;
              return (
                <button
                  key={p.id}
                  type="button"
                  disabled={running}
                  onClick={() => setPrompt(p.prompt)}
                  className={cn(
                    "rounded-lg border px-3 py-2 text-left text-xs font-medium transition-all",
                    "disabled:cursor-not-allowed disabled:opacity-50",
                    selected
                      ? "border-indigo-300 bg-indigo-50 text-indigo-700"
                      : "border-slate-200 bg-white text-slate-700 hover:border-slate-300 hover:bg-slate-50",
                  )}
                >
                  {p.label}
                </button>
              );
            })}
          </div>
        </div>

        {/* Prompt Editor */}
        <div className="flex flex-1 flex-col">
          <label htmlFor="gateway-prompt" className="text-xs font-medium text-slate-500 mb-1.5">
            Prompt Text
          </label>
          <textarea
            id="gateway-prompt"
            value={prompt}
            maxLength={4000}
            disabled={running}
            onChange={(e) => setPrompt(e.target.value)}
            spellCheck={false}
            placeholder="Enter a prompt containing Indian PII (Aadhaar, PAN, phone, card)..."
            className="min-h-[160px] flex-1 resize-none rounded-xl border border-slate-200 bg-slate-50/50 p-3.5 font-mono text-xs leading-relaxed text-slate-900 outline-none placeholder:text-slate-400 focus:border-indigo-400 focus:bg-white focus:ring-2 focus:ring-indigo-500/10"
          />
          <div className="mt-2 flex items-center justify-between text-xs text-slate-500">
            <span className="font-mono">{prompt.length.toLocaleString()} / 4,000</span>
            <span>{isLive ? "Calls the live PIIShield gateway" : "Deterministic local demo"}</span>
          </div>
        </div>

        {/* Actions */}
        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={onDispatch}
            disabled={running || !prompt.trim()}
            className={cn(
              "flex h-10 flex-1 items-center justify-center gap-2 rounded-xl font-semibold text-sm transition-all",
              "disabled:cursor-not-allowed disabled:opacity-40",
              running
                ? "bg-slate-100 text-slate-500 border border-slate-200"
                : "bg-indigo-600 text-white hover:bg-indigo-700 shadow-xs active:scale-[0.99]",
            )}
          >
            {running ? (
              <>
                <Loader2 className="size-4 animate-spin" />
                Processing…
              </>
            ) : (
              <>
                <Send className="size-4" />
                Send through Gateway
              </>
            )}
          </button>
          {result && (
            <button
              type="button"
              onClick={onReset}
              title="Clear result"
              className="flex size-10 shrink-0 items-center justify-center rounded-xl border border-slate-200 bg-white text-slate-500 hover:bg-slate-50 hover:text-slate-800"
            >
              <RotateCcw className="size-4" />
            </button>
          )}
        </div>
      </Panel>

      {/* Right: Multi-Stage Inspector */}
      <Panel
        title="Gateway Inspection"
        icon={<ShieldCheck className="size-4" />}
        right={
          result ? (
            <div className="flex items-center gap-2">
              {result.isLive && <Tag tone="ok" dot>LIVE</Tag>}
              <span className="font-mono text-xs text-slate-500">{result.requestId}</span>
            </div>
          ) : null
        }
        bodyClassName="flex flex-col"
      >
        {/* Clean Pill Sub-tabs */}
        <div className="flex shrink-0 flex-wrap gap-1 border-b border-border bg-slate-50/70 px-4 py-2">
          {SUBTABS.map((t) => {
            const Icon = t.icon;
            const active = sub === t.id;
            return (
              <button
                key={t.id}
                type="button"
                onClick={() => setSub(t.id)}
                className={cn(
                  "inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-medium transition-all",
                  active
                    ? "bg-white text-slate-900 shadow-xs border border-slate-200 font-semibold"
                    : "text-slate-600 hover:bg-white/60 hover:text-slate-900",
                )}
              >
                <Icon className="size-3.5" />
                {t.label}
              </button>
            );
          })}
        </div>

        {/* Content */}
        <div className="min-h-[340px] flex-1 overflow-auto">
          {!result && error ? (
            <div className="p-5" role="alert">
              <div className="rounded-xl border border-rose-200 bg-rose-50/70 p-5">
                <div className="flex items-center gap-2.5 text-rose-700">
                  <ShieldAlert className="size-5 shrink-0" />
                  <span className="text-sm font-bold tracking-tight">
                    Request was not verified
                  </span>
                </div>
                <p className="mt-2 text-sm leading-relaxed text-slate-700">{error}</p>
              </div>
            </div>
          ) : !result ? (
            <EmptyState
              icon={<Send className="size-5" />}
              title="Ready to inspect a request"
              description='Choose a sample prompt on the left and click "Send through Gateway" to see what gets masked, what the LLM sees, and how values are restored.'
            />
          ) : blocked && sub !== "telemetry" ? (
            <BlockedView result={result} />
          ) : sub === "inbound" ? (
            <div className="p-5 animate-fade-in">
              <div className="text-xs font-medium text-slate-500 mb-2">
                Prompt sent across the trust boundary (amber = masked, violet = pseudonymized):
              </div>
              <Highlighted result={result} />
              <MetaBlock
                items={[
                  ["Gateway Stage", "Inbound Scrubbing"],
                  ["Normalization", "Unicode NFC + Whitespace Mapping"],
                  ["Detectors", "Checksums (Verhoeff / Luhn) · Pattern · NER"],
                  ["Raw PII Sent to LLM", "0 bytes — stored encrypted in session vault"],
                ]}
              />
            </div>
          ) : sub === "model" ? (
            <div className="p-5 animate-fade-in">
              <div className="text-xs font-medium text-slate-500 mb-2">
                Raw reply returned by the external LLM (still using tokens):
              </div>
              <div className="rounded-xl border border-slate-200 bg-slate-50/70 p-4 font-mono text-sm leading-7 text-slate-800 whitespace-pre-wrap">
                {result.modelResponse || "(No response — request was blocked at gateway)"}
              </div>
              <MetaBlock
                items={[
                  ["Source", result.isLive ? "Live FastAPI backend" : "Deterministic simulation"],
                  ["Raw PII Exposed", "0 bytes (fully de-identified)"],
                  ["Token Format", "⟦PII_<TYPE>_<ID>⟧"],
                ]}
              />
            </div>
          ) : sub === "outbound" ? (
            <div className="p-5 animate-fade-in">
              <div className="text-xs font-medium text-slate-500 mb-2">
                Final response returned to user after response scan & verified restoration:
              </div>
              <div className="rounded-xl border border-emerald-200 bg-emerald-50/40 p-4 font-mono text-sm leading-7 text-slate-900 whitespace-pre-wrap">
                {result.outbound || "(No outbound — request blocked)"}
              </div>
              <MetaBlock
                items={[
                  ["Pre-Restore Scan", "Response scanned & classified before restoration"],
                  ["Token Integrity", "Verified against active Fernet session vault"],
                  ["Restoration", "Atomic all-or-nothing substitution complete"],
                ]}
              />
            </div>
          ) : (
            <div className="overflow-auto">
              {result.isLive && result.telemetry.length === 0 && (
                <p className="px-5 py-4 text-sm text-slate-500">
                  Detector telemetry was not included in the live gateway response.
                </p>
              )}
              <table className="w-full border-collapse">
                <thead>
                  <tr className="border-b border-border bg-slate-50/80">
                    {["Entity", "Tier", "Validation", "Action"].map((h) => (
                      <th key={h} className="label-sm px-5 py-3 text-left">
                        {h}
                      </th>
                    ))}
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100">
                  {result.telemetry.map((row) => (
                    <tr key={row.entity} className="hover:bg-slate-50/80 transition-colors">
                      <td className="px-5 py-3.5 font-mono text-sm font-semibold text-slate-900">
                        {row.entity}
                      </td>
                      <td className="px-5 py-3.5">
                        <span className="rounded-md bg-slate-100 px-2 py-0.5 font-mono text-xs text-slate-700">
                          {row.tier}
                        </span>
                      </td>
                      <td className="px-5 py-3.5 font-mono text-xs text-slate-600">
                        {row.validation}
                      </td>
                      <td className="px-5 py-3.5">
                        <Tag tone={actionTone(row.action)}>{row.action}</Tag>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      </Panel>
    </div>
  );
}
