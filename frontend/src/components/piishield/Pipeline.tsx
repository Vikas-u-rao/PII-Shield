import { useState } from "react";
import { PIPELINE_STAGES } from "@/lib/piishield/mock-data";
import { cn } from "@/lib/utils";
import { CheckCircle2, ChevronDown, ChevronUp, Loader2, XCircle } from "lucide-react";

const MACRO_STEPS = [
  {
    id: 0,
    title: "1. Detect",
    subtitle: "Normalize, 4-tier detect & merge",
    stageIndices: [0, 1, 2, 3],
  },
  {
    id: 1,
    title: "2. Protect",
    subtitle: "Policy check, audit & encrypt vault",
    stageIndices: [4, 5],
  },
  {
    id: 2,
    title: "3. External LLM",
    subtitle: "Zero raw PII leaves gateway",
    stageIndices: [6],
  },
  {
    id: 3,
    title: "4. Scan & Restore",
    subtitle: "Verify reply & restore tokens",
    stageIndices: [7, 8, 9],
  },
] as const;

export function Pipeline({
  activeIndex,
  haltedIndex,
  running = false,
  onInspectStage,
}: {
  activeIndex: number;
  haltedIndex: number | null;
  running?: boolean;
  onInspectStage?: (stageIndex: number) => void;
}) {
  const [expanded, setExpanded] = useState(false);

  const activeMacro =
    activeIndex < 0
      ? -1
      : MACRO_STEPS.findIndex((m) => (m.stageIndices as readonly number[]).includes(activeIndex));
  const haltedMacro =
    haltedIndex === null
      ? null
      : MACRO_STEPS.findIndex((m) => (m.stageIndices as readonly number[]).includes(haltedIndex));

  const statusText =
    haltedIndex !== null ? (
      <span className="inline-flex items-center gap-1.5 text-xs font-medium text-rose-600">
        <span className="size-1.5 rounded-full bg-rose-600 animate-pulse-dot" />
        Blocked — Fail-Closed
      </span>
    ) : running ? (
      <span className="inline-flex items-center gap-1.5 text-xs font-medium text-indigo-600">
        <span className="size-1.5 rounded-full bg-indigo-600 animate-pulse-dot" />
        Step {Math.max(1, activeMacro + 1)} of 4 ({PIPELINE_STAGES[activeIndex]?.key})
      </span>
    ) : activeIndex >= 0 ? (
      <span className="inline-flex items-center gap-1.5 text-xs font-medium text-emerald-600">
        <span className="size-1.5 rounded-full bg-emerald-600" />
        Complete
      </span>
    ) : (
      <span className="text-xs text-slate-400">Ready</span>
    );

  return (
    <div className="rounded-xl border border-border bg-surface shadow-[0_1px_2px_rgba(15,23,42,0.04)]">
      {/* Header row */}
      <div className="flex items-center justify-between px-4 py-2.5 border-b border-border/70">
        <div className="flex items-center gap-3">
          <span className="text-xs font-semibold text-foreground">Request Lifecycle</span>
          {statusText}
        </div>
        <button
          type="button"
          onClick={() => setExpanded((e) => !e)}
          className="inline-flex items-center gap-1 rounded-lg px-2.5 py-1 text-xs font-medium text-slate-600 hover:bg-slate-100 hover:text-slate-900"
        >
          {expanded ? "Hide 10-step details" : "10-step details"}
          {expanded ? <ChevronUp className="size-3.5" /> : <ChevronDown className="size-3.5" />}
        </button>
      </div>

      {/* Simple 4-step bar */}
      <div className="grid grid-cols-1 gap-2 p-3 sm:grid-cols-2 lg:grid-cols-4">
        {MACRO_STEPS.map((step) => {
          const halted = haltedMacro !== null && step.id === haltedMacro;
          const reached = haltedMacro !== null ? step.id <= haltedMacro : step.id <= activeMacro;
          const current = running && !halted && step.id === activeMacro && activeMacro >= 0;
          const done = reached && !current && !halted;

          return (
            <button
              key={step.id}
              type="button"
              onClick={() => onInspectStage?.(step.stageIndices[0])}
              title="Click to inspect this phase in How It Works"
              className={cn(
                "flex items-center gap-3 rounded-lg border px-3.5 py-2.5 text-left transition-all",
                onInspectStage && "cursor-pointer hover:border-slate-300",
                halted
                  ? "border-rose-200 bg-rose-50/70"
                  : current
                    ? "border-indigo-200 bg-indigo-50/70"
                    : done
                      ? "border-emerald-200 bg-emerald-50/50"
                      : "border-slate-200/80 bg-slate-50/50",
              )}
            >
              <div className="shrink-0">
                {halted ? (
                  <XCircle className="size-4.5 text-rose-600" />
                ) : current ? (
                  <Loader2 className="size-4.5 text-indigo-600 animate-spin" />
                ) : done ? (
                  <CheckCircle2 className="size-4.5 text-emerald-600" />
                ) : (
                  <span className="flex size-4.5 items-center justify-center rounded-full border border-slate-300 bg-white text-[10px] font-semibold text-slate-500">
                    {step.id + 1}
                  </span>
                )}
              </div>
              <div className="min-w-0 flex-1">
                <div
                  className={cn(
                    "text-xs font-semibold",
                    halted
                      ? "text-rose-700"
                      : current
                        ? "text-indigo-700"
                        : done
                          ? "text-slate-900"
                          : "text-slate-600",
                  )}
                >
                  {step.title}
                </div>
                <div className="truncate text-[11px] text-slate-500">{step.subtitle}</div>
              </div>
            </button>
          );
        })}
      </div>

      {/* Expandable 10-step breakdown */}
      {expanded && (
        <div className="border-t border-border bg-slate-50/70 px-3 py-2.5 animate-fade-in">
          <div className="grid grid-cols-2 gap-1.5 sm:grid-cols-5 lg:grid-cols-10">
            {PIPELINE_STAGES.map((stage, i) => {
              const halted = haltedIndex !== null && i === haltedIndex;
              const reached = haltedIndex !== null ? i <= haltedIndex : i <= activeIndex;
              const current = running && !halted && i === activeIndex && activeIndex >= 0;
              const done = reached && !current && !halted;

              return (
                <button
                  key={stage.key}
                  type="button"
                  onClick={() => onInspectStage?.(i)}
                  className={cn(
                    "flex flex-col items-start rounded-md border px-2.5 py-2 text-left transition-colors",
                    onInspectStage && "cursor-pointer hover:border-slate-300",
                    halted
                      ? "border-rose-200 bg-rose-50 text-rose-700"
                      : current
                        ? "border-indigo-200 bg-indigo-50 text-indigo-700"
                        : done
                          ? "border-emerald-200 bg-white text-slate-800"
                          : "border-slate-200 bg-white text-slate-500",
                  )}
                >
                  <div className="flex w-full items-center justify-between gap-1">
                    <span className="font-mono text-[10px] font-semibold">
                      {String(i + 1).padStart(2, "0")}
                    </span>
                    {halted ? (
                      <XCircle className="size-3 text-rose-600" />
                    ) : current ? (
                      <Loader2 className="size-3 text-indigo-600 animate-spin" />
                    ) : done ? (
                      <CheckCircle2 className="size-3 text-emerald-600" />
                    ) : null}
                  </div>
                  <div className="mt-0.5 font-mono text-[10px] font-semibold tracking-tight">
                    {stage.key}
                  </div>
                  <div className="w-full truncate text-[10px] text-slate-500">{stage.label}</div>
                </button>
              );
            })}
          </div>
        </div>
      )}
    </div>
  );
}
