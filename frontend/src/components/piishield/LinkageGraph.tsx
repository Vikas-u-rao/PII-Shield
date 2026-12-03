import { useState } from "react";
import { Panel, Tag } from "./primitives";
import { GRAPH_EDGES, GRAPH_NODES, type GraphNode } from "@/lib/piishield/mock-data";
import { Network, Crosshair } from "lucide-react";

const KIND_COLORS: Record<
  GraphNode["kind"],
  { fill: string; stroke: string; label: string }
> = {
  person: { fill: "#7c3aed", stroke: "#6d28d9", label: "Person" },
  identifier: { fill: "#dc2626", stroke: "#b91c1c", label: "National ID" },
  contact: { fill: "#0284c7", stroke: "#0369a1", label: "Contact" },
  location: { fill: "#d97706", stroke: "#b45309", label: "Location" },
};

const SUMMARY: [string, string][] = [
  ["Tracked Entities", "5"],
  ["Co-occurrence Edges", "4"],
  ["Graph Density", "0.400"],
  ["Linkage Risk Score", "0.480"],
  ["Analysis Engine", "NetworkX §21"],
];

export function LinkageGraph() {
  const [selected, setSelected] = useState<string | null>(null);
  const nodeById = Object.fromEntries(GRAPH_NODES.map((n) => [n.id, n]));

  const connectedTo = (id: string) =>
    GRAPH_EDGES.filter(([a, b]) => a === id || b === id).flatMap(([a, b]) => [a, b]);

  return (
    <div className="grid grid-cols-1 gap-5 lg:grid-cols-[1fr_300px] animate-fade-in">
      <Panel
        title="Post-Session Linkage Risk Graph"
        icon={<Network className="size-4" />}
        right={<Tag tone="info" dot>OFFLINE · NON-BLOCKING</Tag>}
        bodyClassName="p-5 flex flex-col gap-4"
      >
        {/* Legend */}
        <div className="flex flex-wrap items-center gap-5">
          {Object.entries(KIND_COLORS).map(([kind, c]) => (
            <div key={kind} className="flex items-center gap-2">
              <span
                className="size-2.5 rounded-full"
                style={{ backgroundColor: c.fill }}
              />
              <span className="text-xs font-medium text-slate-600">{c.label}</span>
            </div>
          ))}
        </div>

        {/* Light Graph Canvas */}
        <div className="rounded-xl border border-slate-200 bg-slate-50/70 p-4">
          <svg viewBox="0 0 500 340" className="max-h-[380px] w-full">
            {GRAPH_EDGES.map(([a, b]) => {
              const na = nodeById[a];
              const nb = nodeById[b];
              const directlySelected = selected === a || selected === b;
              return (
                <line
                  key={`${a}-${b}`}
                  x1={na.x}
                  y1={na.y}
                  x2={nb.x}
                  y2={nb.y}
                  stroke={directlySelected ? KIND_COLORS[na.kind].fill : "#cbd5e1"}
                  strokeWidth={directlySelected ? 2.5 : 1.5}
                  strokeOpacity={selected && !directlySelected ? 0.25 : 0.9}
                  strokeDasharray={directlySelected ? "none" : "5 4"}
                  style={{ transition: "all 0.25s ease" }}
                />
              );
            })}

            {GRAPH_NODES.map((n) => {
              const active = selected === n.id;
              const connected = selected ? connectedTo(selected).includes(n.id) : false;
              const dimmed = selected && !active && !connected;
              const colors = KIND_COLORS[n.kind];
              return (
                <g
                  key={n.id}
                  onClick={() => setSelected(active ? null : n.id)}
                  className="cursor-pointer"
                  opacity={dimmed ? 0.25 : 1}
                  style={{ transition: "opacity 0.25s ease" }}
                >
                  {active && (
                    <circle
                      cx={n.x}
                      cy={n.y}
                      r={24}
                      fill={colors.fill}
                      fillOpacity={0.12}
                    />
                  )}
                  <circle
                    cx={n.x}
                    cy={n.y}
                    r={16}
                    fill="#ffffff"
                    stroke={active ? colors.stroke : "#cbd5e1"}
                    strokeWidth={active ? 2.5 : 1.5}
                  />
                  <circle cx={n.x} cy={n.y} r={5.5} fill={colors.fill} />
                  <text
                    x={n.x}
                    y={n.y + 31}
                    textAnchor="middle"
                    fontSize="11"
                    fontWeight={active ? 700 : 500}
                    fill={active ? colors.stroke : "#475569"}
                    fontFamily="var(--font-mono)"
                  >
                    {n.id}
                  </text>
                </g>
              );
            })}
          </svg>
        </div>
      </Panel>

      {/* Right sidebar */}
      <div className="flex flex-col gap-4">
        <Panel title="Risk Metrics" icon={<Crosshair className="size-4" />} bodyClassName="p-4">
          <dl className="divide-y divide-slate-100">
            {SUMMARY.map(([k, v]) => (
              <div key={k} className="flex items-baseline justify-between py-2.5">
                <dt className="text-xs text-slate-500">{k}</dt>
                <dd className="font-mono text-sm font-semibold text-slate-900">{v}</dd>
              </div>
            ))}
            <div className="flex items-center justify-between pt-3">
              <dt className="text-xs text-slate-500">Classification</dt>
              <dd><Tag tone="warn" dot>MODERATE</Tag></dd>
            </div>
          </dl>
        </Panel>

        <Panel
          title={selected ? `Node: ${selected}` : "Node Inspector"}
          icon={<Network className="size-4" />}
          bodyClassName="p-4"
        >
          {selected ? (
            <div className="space-y-3 animate-fade-in">
              <div className="flex items-center gap-2.5">
                <span
                  className="size-3.5 rounded-full"
                  style={{ backgroundColor: KIND_COLORS[nodeById[selected].kind].fill }}
                />
                <span className="font-mono text-sm font-semibold text-slate-900">{selected}</span>
                <Tag tone="neutral">{KIND_COLORS[nodeById[selected].kind].label}</Tag>
              </div>
              <div className="text-xs text-slate-600">
                <strong className="text-slate-900">
                  {connectedTo(selected).filter((id, i, arr) => arr.indexOf(id) === i && id !== selected).length}
                </strong>{" "}
                co-occurrence connections
              </div>
              <div className="space-y-1">
                {connectedTo(selected)
                  .filter((id, i, arr) => arr.indexOf(id) === i && id !== selected)
                  .map((id) => (
                    <button
                      key={id}
                      type="button"
                      onClick={() => setSelected(id)}
                      className="flex w-full items-center gap-2.5 rounded-lg border border-transparent px-3 py-2 text-left hover:border-slate-200 hover:bg-slate-50 transition-colors"
                    >
                      <span
                        className="size-2.5 rounded-full"
                        style={{ backgroundColor: KIND_COLORS[nodeById[id].kind].fill }}
                      />
                      <span className="font-mono text-xs font-medium text-slate-700">{id}</span>
                    </button>
                  ))}
              </div>
            </div>
          ) : (
            <p className="text-xs text-slate-500 leading-relaxed">
              Click any node in the graph to inspect co-occurrence links. Runs offline after a session closes (§21).
            </p>
          )}
        </Panel>
      </div>
    </div>
  );
}
