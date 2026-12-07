import { useState, useCallback } from "react";
import { Pipeline } from "./components/piishield/Pipeline";
import { GatewayInspector } from "./components/piishield/GatewayInspector";
import { HowItWorks } from "./components/piishield/HowItWorks";
import { PolicyGovernance } from "./components/piishield/PolicyGovernance";
import { AuditLedger } from "./components/piishield/AuditLedger";
import { LinkageGraph } from "./components/piishield/LinkageGraph";
import { Ablation } from "./components/piishield/Ablation";
import { StatusBadge } from "./components/piishield/primitives";
import { PRESETS, simulate, type SimulationResult } from "./lib/piishield/mock-data";
import { cn } from "./lib/utils";
import { Shield } from "lucide-react";

// Same-origin in production (FastAPI serves the built UI); keep the local
// dev server talking to the FastAPI port as before.
const API_BASE_URL =
  import.meta.env.VITE_API_BASE_URL ??
  (import.meta.env.DEV ? "http://localhost:8000" : "");

type NavTab = "gateway" | "how-it-works" | "policy" | "audit" | "linkage" | "ablation";

const TABS: { id: NavTab; label: string }[] = [
  { id: "gateway", label: "Gateway" },
  { id: "how-it-works", label: "How It Works" },
  { id: "policy", label: "Policy" },
  { id: "audit", label: "Audit" },
  { id: "linkage", label: "Linkage" },
  { id: "ablation", label: "Ablation" },
];

export default function App() {
  const [activeTab, setActiveTab] = useState<NavTab>("gateway");
  const [selectedGuideStage, setSelectedGuideStage] = useState<number>(0);
  const [prompt, setPrompt] = useState(PRESETS[0].prompt);
  const [result, setResult] = useState<SimulationResult | null>(null);
  const [dispatchError, setDispatchError] = useState<string | null>(null);
  const [running, setRunning] = useState(false);
  const [isLive, setIsLive] = useState(false);
  const [activeStage, setActiveStage] = useState<number>(-1);
  const [haltedStage, setHaltedStage] = useState<number | null>(null);

  const handleReset = useCallback(() => {
    setResult(null);
    setDispatchError(null);
    setActiveStage(-1);
    setHaltedStage(null);
  }, []);

  const handlePromptChange = useCallback((nextPrompt: string) => {
    setPrompt(nextPrompt);
    setResult(null);
    setDispatchError(null);
    setActiveStage(-1);
    setHaltedStage(null);
  }, []);

  const handleDispatch = useCallback(async () => {
    if (!prompt.trim() || running) return;
    if (!isLive && !PRESETS.some((preset) => preset.prompt === prompt)) {
      setResult(null);
      setDispatchError(
        "Simulation mode only supports the sample prompts. Select a sample or switch to Live for a custom prompt.",
      );
      return;
    }

    setRunning(true);
    setResult(null);
    setDispatchError(null);
    setHaltedStage(null);

    if (isLive) {
      try {
        setActiveStage(0);
        await new Promise((r) => setTimeout(r, 120));
        setActiveStage(1);
        await new Promise((r) => setTimeout(r, 150));
        setActiveStage(2);
        await new Promise((r) => setTimeout(r, 180));
        setActiveStage(3);
        await new Promise((r) => setTimeout(r, 150));
        setActiveStage(4);

        const response = await fetch(`${API_BASE_URL}/api/v1/proxy/chat/completions`, {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "X-Client-ID": "piishield-console-ui",
          },
          body: JSON.stringify({
            messages: [{ role: "user", content: prompt }],
            temperature: 0.7,
          }),
        });

        if (response.status === 403) {
          const errorData = await response.json().catch(() => ({}));
          setHaltedStage(4);
          setActiveStage(4);
          setResult({
            kind: "blocked",
            requestId: `req_${Math.random().toString(36).substring(2, 8)}`,
            scrubbed: "",
            highlights: [],
            modelResponse: "",
            outbound: "",
            telemetry: [
              {
                entity: errorData.detail?.entity_type || "RESTRICTED_PII",
                tier: "Tier 1",
                validation: "POLICY_VIOLATION",
                action: "BLOCK",
              },
            ],
            isLive: true,
            blocked: {
              entity: errorData.detail?.entity_type || "RESTRICTED_PII",
              gateway: "INBOUND_ENFORCEMENT",
              http: 403,
              forwardedBytes: 0,
            },
          });
          setRunning(false);
          return;
        }

        if (!response.ok) throw new Error(`HTTP ${response.status}`);

        setActiveStage(5);
        await new Promise((r) => setTimeout(r, 120));
        setActiveStage(6);
        await new Promise((r) => setTimeout(r, 200));
        setActiveStage(7);
        await new Promise((r) => setTimeout(r, 120));
        setActiveStage(8);
        await new Promise((r) => setTimeout(r, 120));
        setActiveStage(9);

        const data = await response.json();
        const restoredContent =
          typeof data.response === "string" ? data.response : null;
        const sanitizedMessages = data.sanitized_messages;
        const scrubbedContent =
          Array.isArray(sanitizedMessages) &&
          typeof sanitizedMessages[sanitizedMessages.length - 1]?.content === "string"
            ? sanitizedMessages[sanitizedMessages.length - 1].content
            : null;
        if (restoredContent === null || scrubbedContent === null) {
          throw new Error("Gateway response did not contain the expected results.");
        }
        const rawModelContent =
          typeof data.raw_llm_response === "string"
            ? data.raw_llm_response
            : restoredContent;
        setResult({
          kind: "forwarded",
          requestId:
            typeof data.session_id === "string"
              ? data.session_id
              : `req_${Math.random().toString(36).substring(2, 8)}`,
          scrubbed: scrubbedContent,
          highlights: [],
          modelResponse: rawModelContent,
          outbound: restoredContent,
          telemetry: [],
          isLive: true,
        });
      } catch {
        setActiveStage(-1);
        setDispatchError(
          `No verified result came back from the live gateway. Check the connection to ${API_BASE_URL || window.location.origin} and try again.`,
        );
      } finally {
        setRunning(false);
      }
    } else {
      await runSimulationAnimation(prompt);
      setRunning(false);
    }
  }, [prompt, running, isLive]);

  const runSimulationAnimation = async (currentPrompt: string) => {
    const nextResult = simulate(currentPrompt);
    const isBlocked = nextResult.kind === "blocked";

    for (let i = 0; i <= (isBlocked ? 4 : 9); i++) {
      setActiveStage(i);
      await new Promise((r) => setTimeout(r, 100 + Math.random() * 60));
    }

    if (isBlocked) setHaltedStage(4);
    setResult(nextResult);
  };

  return (
    <div className="flex min-h-screen flex-col bg-background text-foreground antialiased">
      {/* ═══ CLEAN TOP NAVBAR ═══ */}
      <header className="sticky top-0 z-30 border-b border-border bg-surface/90 backdrop-blur-md">
        <div className="mx-auto flex h-14 max-w-7xl items-center justify-between gap-4 px-4 sm:px-6">
          {/* Brand */}
          <div className="flex items-center gap-2.5 shrink-0">
            <div className="flex size-8 items-center justify-center rounded-lg bg-indigo-600 text-white shadow-xs">
              <Shield className="size-4" />
            </div>
            <div className="flex items-baseline gap-2">
              <span className="font-[family-name:var(--font-display)] text-base font-bold tracking-tight text-slate-900">
                PIIShield
              </span>
              <span className="hidden sm:inline text-xs text-slate-500">
                Privacy Gateway
              </span>
            </div>
          </div>

          {/* Horizontal Tab Nav */}
          <nav className="flex items-center gap-1 overflow-x-auto py-1">
            {TABS.map((t) => {
              const active = activeTab === t.id;
              return (
                <button
                  key={t.id}
                  type="button"
                  onClick={() => setActiveTab(t.id)}
                  className={cn(
                    "rounded-lg px-3 py-1.5 text-sm font-medium whitespace-nowrap transition-colors",
                    active
                      ? "bg-indigo-50 text-indigo-700 font-semibold"
                      : "text-slate-600 hover:bg-slate-100 hover:text-slate-900",
                  )}
                >
                  {t.label}
                </button>
              );
            })}
          </nav>

          {/* Fail-closed Status */}
          <div className="hidden md:flex items-center shrink-0">
            <StatusBadge status="online" label="Fail-Closed Active" />
          </div>
        </div>
      </header>

      {/* ═══ CENTERED WORKSPACE ═══ */}
      <main className="mx-auto flex w-full max-w-7xl flex-1 flex-col gap-5 px-4 py-6 sm:px-6">
        {/* Pipeline shown ONLY on Gateway */}
        {activeTab === "gateway" && (
          <Pipeline
            activeIndex={activeStage}
            haltedIndex={haltedStage}
            running={running}
            onInspectStage={(stageIndex) => {
              setSelectedGuideStage(stageIndex);
              setActiveTab("how-it-works");
            }}
          />
        )}

        {activeTab === "gateway" && (
          <GatewayInspector
            prompt={prompt}
            setPrompt={handlePromptChange}
            result={result}
            error={dispatchError}
            running={running}
            onDispatch={handleDispatch}
            onReset={handleReset}
            isLive={isLive}
            setIsLive={setIsLive}
          />
        )}

        {activeTab === "how-it-works" && (
          <HowItWorks
            selectedStage={selectedGuideStage}
            onSelectStage={setSelectedGuideStage}
          />
        )}

        {activeTab === "policy" && <PolicyGovernance />}
        {activeTab === "audit" && <AuditLedger />}
        {activeTab === "linkage" && <LinkageGraph />}
        {activeTab === "ablation" && <Ablation />}
      </main>
    </div>
  );
}
