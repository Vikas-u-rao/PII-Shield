// Deterministic frontend mock data for the PIIShield Gateway demo.
// Also provides types for live API integration with the FastAPI backend.

export type PolicyAction = "MASK" | "PSEUDONYMIZE" | "BLOCK" | "ALLOW";

export const PIPELINE_STAGES = [
  { key: "PROMPT", label: "Prompt" },
  { key: "NORMALIZE", label: "NFC Normalizer" },
  { key: "DETECT", label: "4-Tier Detectors" },
  { key: "MERGE", label: "Precedence Merge" },
  { key: "POLICY", label: "Policy Engine" },
  { key: "VAULT", label: "Vault Storage" },
  { key: "LLM", label: "External LLM" },
  { key: "SCAN", label: "Response Scan" },
  { key: "CLASSIFY", label: "Response Classify" },
  { key: "RESTORE", label: "De-pseudonymizer" },
] as const;

export type StageKey = (typeof PIPELINE_STAGES)[number]["key"];

export interface EntityTelemetryRow {
  entity: string;
  tier: string;
  validation: string;
  action: PolicyAction;
}

export interface Preset {
  id: string;
  label: string;
  prompt: string;
}

export const PRESETS: Preset[] = [
  {
    id: "aadhaar",
    label: "Aadhaar + Phone",
    prompt: "My Aadhaar is 2345 6789 0124 and call me at 9876543210.",
  },
  {
    id: "pan",
    label: "PAN + Email",
    prompt: "My PAN is ABCPE1234F, email is user@example.com.",
  },
  {
    id: "card",
    label: "Payment Card",
    prompt: "Card verification 49927398716 for Alice.",
  },
  {
    id: "passport",
    label: "Blocked Passport",
    prompt: "Client passport number: A1234567",
  },
];

export interface SimulationResult {
  kind: "forwarded" | "blocked";
  requestId: string;
  scrubbed: string;
  highlights: { text: string; tone: "mask" | "pseudo" }[];
  modelResponse: string;
  outbound: string;
  telemetry: EntityTelemetryRow[];
  isLive?: boolean;
  blocked?: {
    entity: string;
    gateway: string;
    http: number;
    forwardedBytes: number;
  };
}

const DEFAULT_RESULT: SimulationResult = {
  kind: "forwarded",
  requestId: "req_8f31c2",
  scrubbed: "My Aadhaar is XXXXXXXXXX0124 and call me at ⟦PII_PHONE_NUMBER_01⟧.",
  highlights: [
    { text: "XXXXXXXXXX0124", tone: "mask" },
    { text: "⟦PII_PHONE_NUMBER_01⟧", tone: "pseudo" },
  ],
  modelResponse: "I have received your inquiry regarding ⟦PII_PHONE_NUMBER_01⟧.",
  outbound: "I have received your inquiry regarding 9876543210.",
  telemetry: [
    { entity: "AADHAAR", tier: "Tier 1", validation: "VALID_CHECKSUM", action: "MASK" },
    { entity: "PHONE_NUMBER", tier: "Tier 2", validation: "VALID", action: "PSEUDONYMIZE" },
  ],
};

const RESULTS: Record<string, SimulationResult> = {
  aadhaar: DEFAULT_RESULT,
  pan: {
    kind: "forwarded",
    requestId: "req_4a07de",
    scrubbed: "My PAN is XXXXX1234F, email is ⟦PII_EMAIL_ADDRESS_01⟧.",
    highlights: [
      { text: "XXXXX1234F", tone: "mask" },
      { text: "⟦PII_EMAIL_ADDRESS_01⟧", tone: "pseudo" },
    ],
    modelResponse: "Noted. I will follow up with ⟦PII_EMAIL_ADDRESS_01⟧ shortly.",
    outbound: "Noted. I will follow up with user@example.com shortly.",
    telemetry: [
      { entity: "PAN", tier: "Tier 1", validation: "VALID_FORMAT", action: "MASK" },
      { entity: "EMAIL_ADDRESS", tier: "Tier 2", validation: "VALID", action: "PSEUDONYMIZE" },
    ],
  },
  card: {
    kind: "forwarded",
    requestId: "req_c1d5b9",
    scrubbed: "Card verification XXXXXXX8716 for ⟦PII_PERSON_01⟧.",
    highlights: [
      { text: "XXXXXXX8716", tone: "mask" },
      { text: "⟦PII_PERSON_01⟧", tone: "pseudo" },
    ],
    modelResponse: "Verification for ⟦PII_PERSON_01⟧ completed against the masked instrument.",
    outbound: "Verification for Alice completed against the masked instrument.",
    telemetry: [
      { entity: "CREDIT_CARD", tier: "Tier 1", validation: "VALID_CHECKSUM", action: "MASK" },
      { entity: "PERSON", tier: "Tier 3", validation: "NER_CONTEXT", action: "PSEUDONYMIZE" },
    ],
  },
  passport: {
    kind: "blocked",
    requestId: "req_0b62aa",
    scrubbed: "",
    highlights: [],
    modelResponse: "",
    outbound: "",
    telemetry: [
      { entity: "PASSPORT_IN", tier: "Tier 1", validation: "VALID_FORMAT", action: "BLOCK" },
    ],
    blocked: {
      entity: "PASSPORT_IN",
      gateway: "INBOUND",
      http: 403,
      forwardedBytes: 0,
    },
  },
};

export function simulate(prompt: string): SimulationResult {
  const p = prompt.toLowerCase();
  if (p.includes("passport") || p.includes("a1234567")) return RESULTS.passport;
  if (p.includes("pan ") || p.includes("abcpe")) return RESULTS.pan;
  if (p.includes("card") || p.includes("49927398716")) return RESULTS.card;
  return DEFAULT_RESULT;
}

export interface PolicyRow {
  entity: string;
  tier: string;
  detector: string;
  description: string;
  action: PolicyAction;
}

export const POLICY_ROWS: PolicyRow[] = [
  {
    entity: "AADHAAR",
    tier: "Tier 1",
    detector: "Verhoeff checksum validation",
    description: "12-digit national identifier with checksum verification",
    action: "MASK",
  },
  {
    entity: "PAN",
    tier: "Tier 1",
    detector: "Structural pattern",
    description: "Permanent account number, 5A-4N-1A layout",
    action: "MASK",
  },
  {
    entity: "CREDIT_CARD",
    tier: "Tier 1",
    detector: "Luhn checksum validation",
    description: "Payment instrument primary account number",
    action: "MASK",
  },
  {
    entity: "PASSPORT_IN",
    tier: "Tier 2",
    detector: "Structural pattern",
    description: "Indian passport number, restricted entity class",
    action: "BLOCK",
  },
  {
    entity: "PHONE_NUMBER",
    tier: "Tier 2",
    detector: "Regex + prefix table",
    description: "10-digit subscriber number with carrier prefix check",
    action: "PSEUDONYMIZE",
  },
  {
    entity: "EMAIL_ADDRESS",
    tier: "Tier 2",
    detector: "RFC 5322 pattern",
    description: "Mailbox address including subaddressing",
    action: "PSEUDONYMIZE",
  },
  {
    entity: "VOTER_ID",
    tier: "Tier 2",
    detector: "Structural pattern",
    description: "Electoral photo identity card number",
    action: "MASK",
  },
  {
    entity: "DRIVING_LICENSE",
    tier: "Tier 2",
    detector: "State prefix pattern",
    description: "State-issued driving licence identifier",
    action: "MASK",
  },
  {
    entity: "PERSON",
    tier: "Tier 3",
    detector: "Contextual NER",
    description: "Named individual resolved from surrounding context",
    action: "PSEUDONYMIZE",
  },
  {
    entity: "LOCATION",
    tier: "Tier 3",
    detector: "Contextual NER",
    description: "Address or place reference",
    action: "ALLOW",
  },
];

export interface AuditRow {
  requestId: string;
  entity: string;
  detector: string;
  action: PolicyAction;
  outcome: string;
  hash: string;
}

export const AUDIT_ROWS: AuditRow[] = [
  {
    requestId: "req_8f31c2",
    entity: "AADHAAR",
    detector: "Verhoeff",
    action: "MASK",
    outcome: "FORWARDED",
    hash: "9b8c3f41e2a091fd4c77be0a5d1e3382",
  },
  {
    requestId: "req_8f31c2",
    entity: "PHONE_NUMBER",
    detector: "Regex",
    action: "PSEUDONYMIZE",
    outcome: "FORWARDED",
    hash: "1c4d77a90b25ef6318ad02c4f9e7b110",
  },
  {
    requestId: "req_4a07de",
    entity: "PAN",
    detector: "Pattern",
    action: "MASK",
    outcome: "FORWARDED",
    hash: "7f02ba61d9c3480e2a55f1cb83d6e074",
  },
  {
    requestId: "req_4a07de",
    entity: "EMAIL_ADDRESS",
    detector: "RFC 5322",
    action: "PSEUDONYMIZE",
    outcome: "FORWARDED",
    hash: "a3e81f77c05b29d4e6108bf27c93aa5d",
  },
  {
    requestId: "req_c1d5b9",
    entity: "CREDIT_CARD",
    detector: "Luhn",
    action: "MASK",
    outcome: "FORWARDED",
    hash: "5d9c20ae7b31f8406cc9e4a1287f30bb",
  },
  {
    requestId: "req_c1d5b9",
    entity: "PERSON",
    detector: "NER",
    action: "PSEUDONYMIZE",
    outcome: "FORWARDED",
    hash: "e07b41cd9a6528f3110de8b7c24a905f",
  },
  {
    requestId: "req_0b62aa",
    entity: "PASSPORT_IN",
    detector: "Pattern",
    action: "BLOCK",
    outcome: "BLOCKED",
    hash: "b62aa10f4ce8937d05a2e1bc77439de6",
  },
];

export interface GraphNode {
  id: string;
  x: number;
  y: number;
  kind: "person" | "identifier" | "contact" | "location";
}

export const GRAPH_NODES: GraphNode[] = [
  { id: "PERSON_01", x: 250, y: 60, kind: "person" },
  { id: "PHONE_01", x: 90, y: 165, kind: "contact" },
  { id: "AADHAAR_01", x: 410, y: 165, kind: "identifier" },
  { id: "LOCATION_01", x: 170, y: 285, kind: "location" },
  { id: "EMAIL_01", x: 380, y: 290, kind: "contact" },
];

export const GRAPH_EDGES: [string, string][] = [
  ["PERSON_01", "PHONE_01"],
  ["PERSON_01", "AADHAAR_01"],
  ["PERSON_01", "LOCATION_01"],
  ["PHONE_01", "EMAIL_01"],
];

export const ABLATION_ROWS = [
  {
    architecture: "Regex Only",
    accuracy: "80%*",
    fpr: "20%*",
    observation: "Flags invalid 12-digit numbers (no Verhoeff check) — *simulated on 5 examples",
    highlight: false,
  },
  {
    architecture: "Presidio Only",
    accuracy: "40%*",
    fpr: "—",
    observation: "Misses Indian Aadhaar/PAN formats out-of-box — *simulated on 5 examples",
    highlight: false,
  },
  {
    architecture: "Regex + Presidio",
    accuracy: "80%*",
    fpr: "—",
    observation: "Improved entity coverage without checksum precision — *simulated on 5 examples",
    highlight: false,
  },
  {
    architecture: "PIIShield Full Hybrid",
    accuracy: "100%*",
    fpr: "0%*",
    observation: "Checksum (Verhoeff/Luhn) + pattern + contextual NER — *simulated, real evaluation pending",
    highlight: true,
  },
];
