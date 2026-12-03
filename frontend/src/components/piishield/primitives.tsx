import type { ReactNode } from "react";
import { cn } from "@/lib/utils";

export function Panel({
  title,
  right,
  children,
  className,
  bodyClassName,
  icon,
}: {
  title?: string;
  right?: ReactNode;
  children: ReactNode;
  className?: string;
  bodyClassName?: string;
  icon?: ReactNode;
}) {
  return (
    <section
      className={cn(
        "flex min-h-0 flex-col border border-border bg-surface rounded-xl shadow-[0_1px_2px_rgba(15,23,42,0.04)] overflow-hidden",
        className,
      )}
    >
      {title ? (
        <header className="flex h-12 shrink-0 items-center justify-between gap-4 border-b border-border bg-surface px-5">
          <div className="flex items-center gap-2 text-foreground">
            {icon && <span className="text-muted-foreground">{icon}</span>}
            <h2 className="text-sm font-semibold tracking-tight">{title}</h2>
          </div>
          {right}
        </header>
      ) : null}
      <div className={cn("min-h-0 flex-1", bodyClassName)}>{children}</div>
    </section>
  );
}

const toneMap = {
  ok: "text-emerald-700 border-emerald-200 bg-emerald-50 font-medium",
  warn: "text-amber-700 border-amber-200 bg-amber-50 font-medium",
  pseudo: "text-violet-700 border-violet-200 bg-violet-50 font-medium",
  danger: "text-rose-700 border-rose-200 bg-rose-50 font-medium",
  info: "text-sky-700 border-sky-200 bg-sky-50 font-medium",
  neutral: "text-slate-600 border-slate-200 bg-slate-100 font-medium",
} as const;

export type Tone = keyof typeof toneMap;

export function Tag({
  tone = "neutral",
  children,
  className,
  dot,
}: {
  tone?: Tone;
  children: ReactNode;
  className?: string;
  dot?: boolean;
}) {
  return (
    <span
      className={cn(
        "inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 font-mono text-[11px] leading-5 whitespace-nowrap",
        toneMap[tone],
        className,
      )}
    >
      {dot && <Dot tone={tone} className="size-1.5" />}
      {children}
    </span>
  );
}

export function actionTone(action: string): Tone {
  switch (action) {
    case "MASK":
      return "warn";
    case "PSEUDONYMIZE":
      return "pseudo";
    case "BLOCK":
      return "danger";
    case "ALLOW":
      return "ok";
    default:
      return "neutral";
  }
}

export function Dot({ tone = "ok", className }: { tone?: Tone; className?: string }) {
  const color = {
    ok: "bg-ok",
    warn: "bg-warn",
    pseudo: "bg-pseudo",
    danger: "bg-danger",
    info: "bg-info",
    neutral: "bg-slate-400",
  }[tone];
  return <span className={cn("inline-block size-2 rounded-full", color, className)} />;
}

export function StatusBadge({
  status,
  label,
}: {
  status: "online" | "offline" | "error";
  label: string;
}) {
  const styles = {
    online: "border-emerald-200 bg-emerald-50 text-emerald-700",
    offline: "border-slate-200 bg-slate-100 text-slate-600",
    error: "border-rose-200 bg-rose-50 text-rose-700",
  };
  return (
    <div className={cn("inline-flex items-center gap-1.5 rounded-full border px-2.5 py-1 text-xs font-medium", styles[status])}>
      <span
        className={cn(
          "size-1.5 rounded-full",
          status === "online" && "bg-emerald-600 animate-pulse-dot",
          status === "offline" && "bg-slate-400",
          status === "error" && "bg-rose-600 animate-pulse-dot",
        )}
      />
      {label}
    </div>
  );
}

export function EmptyState({
  icon,
  title,
  description,
}: {
  icon: ReactNode;
  title: string;
  description: string;
}) {
  return (
    <div className="flex h-full min-h-[280px] items-center justify-center p-10 text-center animate-fade-in">
      <div className="max-w-sm">
        <div className="mx-auto size-12 rounded-2xl border border-slate-200 bg-slate-50 flex items-center justify-center mb-4 text-slate-400">
          {icon}
        </div>
        <p className="text-base font-semibold text-foreground">{title}</p>
        <p className="mt-1.5 text-sm text-muted-foreground leading-relaxed">
          {description}
        </p>
      </div>
    </div>
  );
}
