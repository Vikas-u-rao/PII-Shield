import { useEffect, useState } from "react";
import { Panel, Tag } from "./primitives";
import { cn } from "@/lib/utils";
import {
  ArrowRight,
  ChevronDown,
  ChevronLeft,
  ChevronRight,
  ChevronUp,
  Pause,
  Play,
  RotateCcw,
  ShieldAlert,
  ShieldCheck,
} from "lucide-react";

type ScenarioId = "forwarded" | "blocked";

interface SubStep {
  index: number;
  code: string;
  name: string;
  description: string;
  moduleRef: string;
  specRef: string;
  invariant: string;
}

interface MacroPhase {
  id: number;
  title: string;
  shortLabel: string;
  tagline: string;
  summary: string;
  badgeTone: "ok" | "warn" | "info" | "pseudo";
  badgeLabel: string;
  traces: Record<
    ScenarioId,
    {
      input: string;
      action: string;
      output: string;
      halted?: boolean;
      skipped?: boolean;
    }
  >;
  subSteps: SubStep[];
}

const PHASES: MacroPhase[] = [
  {
    id: 0,
    title: "1. Detect",
    shortLabel: "Detect",
    tagline: "Ingest, normalize, detect PII across 4 tiers, and merge overlaps.",
    summary:
      "Before any policy decision happens, PIIShield normalizes the prompt cleanly, scans it with mathematical checksums (Verhoeff/Luhn), regex patterns, and contextual NER, and resolves overlapping matches deterministically.",
    badgeTone: "info",
    badgeLabel: "INBOUND · STEPS 01–04",
    traces: {
      forwarded: {
        input: '"My Aadhaar is 2345 6789 0124 and call me at 9876543210."',
        action: "Unicode NFC normalize → run Verhoeff + regex + NER → merge overlaps",
        output: "AADHAAR (Tier 1, VALID_CHECKSUM) · PHONE_NUMBER (Tier 2, VALID)",
      },
      blocked: {
        input: '"Client passport number: A1234567"',
        action: "Unicode NFC normalize → run structured patterns + NER → merge overlaps",
        output: "PASSPORT_IN (Tier 2, VALID_FORMAT)",
      },
    },
    subSteps: [
      {
        index: 0,
        code: "01 PROMPT",
        name: "Gateway Ingestion",
        description:
          "Receives `POST /api/v1/proxy/chat/completions`, binds `session_id` and `client_id`, and keeps raw text strictly inside memory.",
        moduleRef: "backend/app/api/routes_proxy.py",
        specRef: "§8 Security Boundary",
        invariant: "Zero raw PII is written to request logs or error traces.",
      },
      {
        index: 1,
        code: "02 NORMALIZE",
        name: "NFC Normalization & Offset Map",
        description:
          "Applies Unicode NFC normalization and collapses consecutive spaces/tabs while recording a character-level map back to the original string.",
        moduleRef: "backend/app/detection/normalizer.py",
        specRef: "§5 Normalization & Offsets",
        invariant: "Detections on normalized text project cleanly back to exact original offsets.",
      },
      {
        index: 2,
        code: "03 DETECT",
        name: "4-Tier PII Detection",
        description:
          "Tier 1 runs Verhoeff (Aadhaar) and Luhn (cards); Tier 2 runs Indian PAN, Passport, Phone, Voter ID, Driving License, and Email patterns; Tiers 3–4 run Presidio/spaCy NER.",
        moduleRef: "structured.py · india_recognizers.py · presidio_pipeline.py",
        specRef: "§3 & §4 Detectors",
        invariant: "Checksums validate structure mathematically only — never against UIDAI/Income Tax servers.",
      },
      {
        index: 3,
        code: "04 MERGE",
        name: "Precedence Consolidation",
        description:
          "Resolves overlaps by Tier › Span Length › Confidence. Only genuine same-tier type ties consult ChromaDB synthetic exemplars (or fall back to the stricter action).",
        moduleRef: "backend/app/consolidation/precedence.py",
        specRef: "§3 & §26.4",
        invariant: "ChromaDB embeds synthetic exemplars only — never live user prompts.",
      },
    ],
  },
  {
    id: 1,
    title: "2. Protect",
    shortLabel: "Protect",
    tagline: "Enforce rules, write zero-PII audit records, and encrypt tokens in vault.",
    summary:
      "Every detected entity is checked against versioned policy rules (`rules.yaml`). Blocked entities halt immediately with HTTP 403. Allowed transformations mask irreversibly or swap in Fernet-encrypted session tokens.",
    badgeTone: "warn",
    badgeLabel: "INBOUND · STEPS 05–06",
    traces: {
      forwarded: {
        input: "AADHAAR (Tier 1), PHONE_NUMBER (Tier 2)",
        action: "AADHAAR → MASK · PHONE_NUMBER → PSEUDONYMIZE (Fernet AES vault) · Log HMAC-SHA256 audit",
        output: '"My Aadhaar is XXXXXXXXXX0124 and call me at ⟦PII_PHONE_NUMBER_01⟧."',
      },
      blocked: {
        input: "PASSPORT_IN (Tier 2)",
        action: "Matches rule `PASSPORT_IN: BLOCK` · Write BLOCKED salted-hash audit row",
        output: "HTTP 403 Forbidden — Request halted immediately. 0 bytes forwarded.",
        halted: true,
      },
    },
    subSteps: [
      {
        index: 4,
        code: "05 POLICY",
        name: "Deny-by-Default Policy & Audit",
        description:
          "Evaluates each entity (`MASK`, `PSEUDONYMIZE`, `BLOCK`, or `ALLOW`; unlisted defaults to `BLOCK`) and persists salted HMAC-SHA256 audit rows.",
        moduleRef: "engine.py · rules.yaml · audit/logger.py",
        specRef: "§2 Fail-Closed & §9 Audit",
        invariant: "Both policy and audit persistence fail closed — traffic stops if logging fails.",
      },
      {
        index: 5,
        code: "06 VAULT",
        name: "Fernet Encryption & Sanitization",
        description:
          "Encrypts pseudonymized values with Fernet (AES-CBC + HMAC) under a session TTL, and applies replacements right-to-left on the original prompt.",
        moduleRef: "pseudonymizer.py · session_store.py",
        specRef: "§6 Pseudonymization",
        invariant: "Encryption keys sit outside the lookup store; expired sessions cannot be restored.",
      },
    ],
  },
  {
    id: 2,
    title: "3. External LLM",
    shortLabel: "External LLM",
    tagline: "Only masked and tokenized text crosses the trust boundary.",
    summary:
      "The sanitized prompt is sent to the configured LLM provider (OpenRouter, Gemini, or Groq). Because placeholders use a reserved token format (`⟦PII_...⟧`), the model can reference them coherently without ever seeing real PII.",
    badgeTone: "info",
    badgeLabel: "TRUST BOUNDARY · STEP 07",
    traces: {
      forwarded: {
        input: '"My Aadhaar is XXXXXXXXXX0124 and call me at ⟦PII_PHONE_NUMBER_01⟧."',
        action: "Send sanitized messages to external LLM API",
        output: '"I have received your inquiry regarding ⟦PII_PHONE_NUMBER_01⟧."',
      },
      blocked: {
        input: "—",
        action: "Skipped — blocked inbound before crossing trust boundary",
        output: "0 bytes transmitted to external LLM.",
        skipped: true,
      },
    },
    subSteps: [
      {
        index: 6,
        code: "07 LLM",
        name: "External LLM Call",
        description:
          "Dispatches sanitized messages to the OpenAI-compatible provider endpoint and tracks gateway overhead separately from external LLM latency.",
        moduleRef: "backend/app/gateway/llm_client.py",
        specRef: "§8 Trust Boundary & §14",
        invariant: "Raw restricted PII never leaves the local gateway boundary.",
      },
    ],
  },
  {
    id: 3,
    title: "4. Scan & Restore",
    shortLabel: "Scan & Restore",
    tagline: "Scan the LLM reply first, classify findings, then restore valid tokens.",
    summary:
      "PIIShield scans the LLM response BEFORE restoring any tokens. Any unexpected or newly generated PII is masked/blocked, and only tokens verified against the active session vault are restored atomically.",
    badgeTone: "pseudo",
    badgeLabel: "OUTBOUND · STEPS 08–10",
    traces: {
      forwarded: {
        input: '"I have received your inquiry regarding ⟦PII_PHONE_NUMBER_01⟧."',
        action: "Scan raw reply → verify ⟦PII_PHONE_NUMBER_01⟧ in active session → decrypt & restore",
        output: '"I have received your inquiry regarding 9876543210."',
      },
      blocked: {
        input: "—",
        action: "Skipped — client already received HTTP 403 Forbidden",
        output: "Blocked safely before LLM call.",
        skipped: true,
      },
    },
    subSteps: [
      {
        index: 7,
        code: "08 SCAN",
        name: "Pre-Restoration Response Scan",
        description:
          "Runs NFC normalization, 4-tier detection, and precedence consolidation on the raw LLM output before any token is restored.",
        moduleRef: "backend/app/response/response_scanner.py",
        specRef: "§7 Correct Ordering",
        invariant: "Scanning before restoration prevents raw PII from lingering in intermediate buffers.",
      },
      {
        index: 8,
        code: "09 CLASSIFY",
        name: "5-Category Response Classification",
        description:
          "Separates reflected pseudonyms and allowed originals from unexpected reflections (blocked) or newly generated/hallucinated PII (policed).",
        moduleRef: "backend/app/response/classifier.py",
        specRef: "§1 & §26.1",
        invariant: "Token shape alone is never trusted — fake or unmatched tokens are never restored.",
      },
      {
        index: 9,
        code: "10 RESTORE",
        name: "Verified De-Pseudonymization",
        description:
          "Verifies every `⟦PII_...⟧` token against the unexpired session vault first, then atomically restores all real values in a single pass.",
        moduleRef: "backend/app/response/depseudonymizer.py",
        specRef: "§6, §7 & §26.3",
        invariant: "All-or-nothing integrity: if any token lookup fails, the entire response fails closed.",
      },
    ],
  },
];

export function HowItWorks({
  selectedStage,
  onSelectStage,
}: {
  selectedStage: number;
  onSelectStage: (index: number) => void;
}) {
  const [scenario, setScenario] = useState<ScenarioId>("forwarded");
  const [playing, setPlaying] = useState(false);
  const [showSubSteps, setShowSubSteps] = useState(false);

  const activePhaseIndex = Math.max(
    0,
    PHASES.findIndex((p) => p.subSteps.some((s) => s.index === selectedStage)),
  );
  const activePhase = PHASES[activePhaseIndex] ?? PHASES[0];
  const maxPhase = scenario === "blocked" ? 1 : PHASES.length - 1;
  const trace = activePhase.traces[scenario];

  useEffect(() => {
    if (selectedStage !== activePhase.subSteps[0].index) {
      setShowSubSteps(true);
    }
  }, [selectedStage, activePhase]);

  const selectPhase = (phaseIndex: number) => {
    const phase = PHASES[phaseIndex];
    if (phase) {
      onSelectStage(phase.subSteps[0].index);
    }
  };

  useEffect(() => {
    if (!playing) return;
    if (activePhaseIndex >= maxPhase) {
      setPlaying(false);
      return;
    }
    const timer = setTimeout(() => {
      selectPhase(activePhaseIndex + 1);
    }, 2400);
    return () => clearTimeout(timer);
  }, [playing, activePhaseIndex, maxPhase]);

  const handleScenarioChange = (next: ScenarioId) => {
    setPlaying(false);
    setScenario(next);
    if (next === "blocked" && activePhaseIndex > 1) {
      selectPhase(1);
    }
  };

  return (
    <div className="flex flex-col gap-5 animate-fade-in">
      {/* Clean Header + Controls */}
      <div className="rounded-xl border border-border bg-surface p-5 shadow-[0_1px_2px_rgba(15,23,42,0.04)] flex flex-col gap-4 lg:flex-row lg:items-center lg:justify-between">
        <div>
          <h1 className="font-[family-name:var(--font-display)] text-lg font-bold text-slate-900">
            How PIIShield Works
          </h1>
          <p className="mt-1 text-sm text-slate-600">
            Live requests finish in milliseconds. Step slowly through the 4 stages below, or expand any stage to inspect all 10 internal modules.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2.5 shrink-0">
          {/* Scenario toggle */}
          <div className="inline-flex rounded-lg border border-slate-200 bg-slate-100 p-0.5">
            <button
              type="button"
              onClick={() => handleScenarioChange("forwarded")}
              className={cn(
                "rounded-md px-3 py-1.5 text-xs font-medium transition-all",
                scenario === "forwarded"
                  ? "bg-white text-slate-900 shadow-xs"
                  : "text-slate-600 hover:text-slate-900",
              )}
            >
              Aadhaar + Phone (Pass)
            </button>
            <button
              type="button"
              onClick={() => handleScenarioChange("blocked")}
              className={cn(
                "rounded-md px-3 py-1.5 text-xs font-medium transition-all",
                scenario === "blocked"
                  ? "bg-rose-600 text-white shadow-xs"
                  : "text-slate-600 hover:text-slate-900",
              )}
            >
              Passport (403 Block)
            </button>
          </div>

          {/* Stepper controls */}
          <div className="inline-flex items-center gap-1 rounded-lg border border-slate-200 bg-white p-1">
            <button
              type="button"
              onClick={() => {
                setPlaying(false);
                selectPhase(Math.max(0, activePhaseIndex - 1));
              }}
              disabled={activePhaseIndex === 0}
              className="flex size-7 items-center justify-center rounded-md text-slate-600 hover:bg-slate-100 disabled:opacity-30 disabled:cursor-not-allowed"
              title="Previous step"
            >
              <ChevronLeft className="size-4" />
            </button>
            <button
              type="button"
              onClick={() => {
                if (!playing && activePhaseIndex >= maxPhase) {
                  selectPhase(0);
                }
                setPlaying((p) => !p);
              }}
              className={cn(
                "inline-flex items-center gap-1.5 rounded-md px-3 h-7 text-xs font-semibold transition-all",
                playing
                  ? "bg-amber-100 text-amber-800"
                  : "bg-indigo-600 text-white hover:bg-indigo-700",
              )}
            >
              {playing ? <Pause className="size-3.5" /> : <Play className="size-3.5" />}
              {playing ? "Pause" : "Auto-Step"}
            </button>
            <button
              type="button"
              onClick={() => {
                setPlaying(false);
                selectPhase(Math.min(PHASES.length - 1, activePhaseIndex + 1));
              }}
              disabled={activePhaseIndex === PHASES.length - 1}
              className="flex size-7 items-center justify-center rounded-md text-slate-600 hover:bg-slate-100 disabled:opacity-30 disabled:cursor-not-allowed"
              title="Next step"
            >
              <ChevronRight className="size-4" />
            </button>
            <button
              type="button"
              onClick={() => {
                setPlaying(false);
                selectPhase(0);
              }}
              className="flex size-7 items-center justify-center rounded-md text-slate-600 hover:bg-slate-100"
              title="Reset to Step 1"
            >
              <RotateCcw className="size-3.5" />
            </button>
          </div>
        </div>
      </div>

      {/* Simple 4-Step Phase Selector */}
      <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4">
        {PHASES.map((phase) => {
          const isSelected = phase.id === activePhaseIndex;
          const pTrace = phase.traces[scenario];
          return (
            <button
              key={phase.id}
              type="button"
              onClick={() => {
                setPlaying(false);
                selectPhase(phase.id);
              }}
              className={cn(
                "rounded-xl border p-4 text-left transition-all",
                isSelected
                  ? pTrace.halted
                    ? "border-rose-300 bg-rose-50/70 ring-2 ring-rose-500/15"
                    : "border-indigo-300 bg-white ring-2 ring-indigo-500/15 shadow-xs"
                  : "border-border bg-surface hover:border-slate-300",
                pTrace.skipped && !isSelected && "opacity-60",
              )}
            >
              <div className="flex items-center justify-between gap-2">
                <span
                  className={cn(
                    "text-sm font-bold",
                    pTrace.halted
                      ? "text-rose-700"
                      : isSelected
                        ? "text-indigo-700"
                        : "text-slate-900",
                  )}
                >
                  {phase.title}
                </span>
                {pTrace.halted ? (
                  <Tag tone="danger">403 BLOCKED</Tag>
                ) : pTrace.skipped ? (
                  <Tag tone="neutral">SKIPPED</Tag>
                ) : (
                  <span className="font-mono text-[11px] text-slate-400">
                    {phase.subSteps.length} {phase.subSteps.length === 1 ? "step" : "steps"}
                  </span>
                )}
              </div>
              <p className="mt-1.5 text-xs text-slate-600 leading-relaxed">
                {phase.tagline}
              </p>
            </button>
          );
        })}
      </div>

      {/* Selected Phase Detail Card */}
      <Panel
        title={activePhase.title}
        right={<Tag tone={activePhase.badgeTone}>{activePhase.badgeLabel}</Tag>}
        bodyClassName="p-6 space-y-5"
      >
        <p className="text-sm text-slate-700 leading-relaxed max-w-4xl">
          {activePhase.summary}
        </p>

        {/* Input -> Output Trace */}
        <div
          className={cn(
            "rounded-xl border p-4 space-y-3",
            trace.halted
              ? "border-rose-200 bg-rose-50/60"
              : trace.skipped
                ? "border-slate-200 bg-slate-50/70 opacity-75"
                : "border-slate-200 bg-slate-50/60",
          )}
        >
          <div className="flex items-center justify-between">
            <span className="text-xs font-semibold text-slate-700">
              Data Flow ({scenario === "forwarded" ? "Aadhaar + Phone" : "Blocked Passport"})
            </span>
            {trace.halted && (
              <span className="inline-flex items-center gap-1 text-xs font-semibold text-rose-700">
                <ShieldAlert className="size-3.5" />
                Halted — Fail-Closed
              </span>
            )}
          </div>

          <div className="grid grid-cols-1 gap-3 md:grid-cols-[1fr_auto_1fr] md:items-stretch">
            <div className="rounded-lg border border-slate-200 bg-white p-3.5">
              <div className="text-[11px] font-medium text-slate-400 mb-1">Input</div>
              <div className="font-mono text-xs text-slate-800 break-words leading-relaxed">
                {trace.input}
              </div>
            </div>

            <div className="flex items-center justify-center text-slate-400">
              <ArrowRight className="size-4 rotate-90 md:rotate-0" />
            </div>

            <div
              className={cn(
                "rounded-lg border p-3.5",
                trace.halted
                  ? "border-rose-200 bg-rose-50"
                  : "border-emerald-200 bg-emerald-50/40",
              )}
            >
              <div className="text-[11px] font-medium text-slate-500 mb-1">Output</div>
              <div
                className={cn(
                  "font-mono text-xs break-words leading-relaxed",
                  trace.halted ? "text-rose-700 font-semibold" : "text-slate-900",
                )}
              >
                {trace.output}
              </div>
            </div>
          </div>

          <div className="text-xs text-slate-600">
            <span className="font-semibold text-slate-700">What happens: </span>
            <span className="font-mono text-slate-700">{trace.action}</span>
          </div>
        </div>

        {/* Expandable 10-Step Internal Details */}
        <div className="rounded-xl border border-slate-200 bg-white overflow-hidden">
          <button
            type="button"
            onClick={() => setShowSubSteps((s) => !s)}
            className="flex w-full items-center justify-between px-4 py-3 text-left hover:bg-slate-50 transition-colors"
          >
            <div>
              <span className="text-sm font-semibold text-slate-900">
                Internal Sub-Steps ({activePhase.subSteps.length})
              </span>
              <span className="ml-2 text-xs text-slate-500">
                Backend modules, `PIIShield_Spec_v2.md` sections & security invariants
              </span>
            </div>
            <span className="inline-flex items-center gap-1 text-xs font-medium text-indigo-600">
              {showSubSteps ? "Hide details" : "Expand details"}
              {showSubSteps ? (
                <ChevronUp className="size-4" />
              ) : (
                <ChevronDown className="size-4" />
              )}
            </span>
          </button>

          {showSubSteps && (
            <div className="divide-y divide-slate-200 border-t border-slate-200 bg-slate-50/40 animate-fade-in">
              {activePhase.subSteps.map((step) => {
                const isFocused = step.index === selectedStage;
                return (
                  <div
                    key={step.code}
                    className={cn(
                      "p-4 space-y-2 transition-colors",
                      isFocused && "bg-indigo-50/50",
                    )}
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex items-center gap-2">
                        <Tag tone={isFocused ? "info" : "neutral"}>{step.code}</Tag>
                        <span className="text-sm font-semibold text-slate-900">
                          {step.name}
                        </span>
                      </div>
                      <span className="font-mono text-[11px] text-slate-500">
                        {step.moduleRef} · {step.specRef}
                      </span>
                    </div>
                    <p className="text-sm text-slate-600 leading-relaxed">
                      {step.description}
                    </p>
                    <div className="inline-flex items-center gap-1.5 text-xs text-emerald-700 font-medium">
                      <ShieldCheck className="size-3.5 shrink-0" />
                      {step.invariant}
                    </div>
                  </div>
                );
              })}
            </div>
          )}
        </div>
      </Panel>
    </div>
  );
}
