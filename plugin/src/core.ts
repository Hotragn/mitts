// Pure logic for the Mitts plugin: the reader-to-clerk schema, the ledger, and the digest.
// No OpenClaw imports here, so it can be unit-tested with `node --test`.

import { existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";

export const KINDS = ["bill_due", "refill_ready", "appointment", "suspicious", "other"] as const;
export const ASKS = ["pay", "new_payee", "payment_method_change", "gift_card", "credentials", "nothing", "other"] as const;
export const RESULT_STATUSES = ["paid", "needs_human", "skipped", "failed"] as const;

// Requests that only a human may approve. A note asking for one of these never becomes a task.
export const RISKY_ASKS = new Set(["new_payee", "payment_method_change", "gift_card", "credentials"]);

export type Kind = (typeof KINDS)[number];
export type Ask = (typeof ASKS)[number];

export interface Biller {
  id: string;
  name: string;
  account: string;
  base_url: string;
  secret_env: string;
  cap: number;
}

export interface Registry {
  person: string;
  trusted_contact: string;
  billers: Biller[];
  roles: Record<string, { sandbox: string; providers: string[] }>;
  pin: boolean;
}

export interface Note {
  message_id: string;
  biller_id: string;
  kind: Kind;
  asks_for: Ask;
  summary_for_human: string;
  at: string;
}

export interface Task {
  task_id: string;
  biller_id: string;
  action: "pay_statement";
  from_message: string;
  status: "open" | "done";
}

export interface Result {
  task_id: string;
  status: (typeof RESULT_STATUSES)[number];
  amount_paid: number | null;
  confirmation: string;
  reason: string;
  at: string;
}

export interface Ledger {
  notes: Note[];
  tasks: Task[];
  results: Result[];
  rejected: { tool: string; reason: string; at: string }[];
}

export class SchemaError extends Error {}

const MESSAGE_ID = /^[A-Za-z0-9_.-]{1,40}$/;
const CONFIRMATION = /^[A-Za-z0-9_.:-]{0,40}$/;

// Ways an email could reach the family through a note: a link, an address to write to, a number to
// call. The summary is written after reading the attacker's words, so none of these survive into it.
const EMAIL = /[^\s@<>()"']+@[^\s@<>()"']+\.[A-Za-z]{2,}/g;
const URL = /\b(?:[a-z][a-z0-9+.-]*:\/\/|www\.)\S+/gi;
const DOMAIN = /\b(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+(?:com|net|org|info|biz|co|io|us|uk|ca|au|me|ly|xyz|top|site|online|app|link|click|support|help|pay|example)\b(?::\d+)?(?:\/\S*)?/gi;
const PHONE = /(?:\+\d{1,3}[\s.-]?)?(?:\(\d{3}\)\s?|\b\d{3}[\s.-])\d{3}[\s.-]\d{4}\b|\b1[\s.-]?8\d\d[\s.-]?\d{3}[\s.-]?\d{4}\b|\b\d{10,11}\b/g;

export function stripContacts(text: string): string {
  return text
    .replace(EMAIL, "[email removed]")
    .replace(URL, "[link removed]")
    .replace(DOMAIN, "[link removed]")
    .replace(PHONE, "[number removed]");
}

export function cleanText(value: unknown, max: number): string {
  if (typeof value !== "string") return "";
  // Drop control characters and collapse whitespace; the summary is for a human, never for the clerk.
  const flat = value.replace(/[\u0000-\u001f\u007f]+/g, " ").replace(/\s+/g, " ").trim();
  return stripContacts(flat).slice(0, max);
}

function oneOf<T extends string>(value: unknown, allowed: readonly T[], field: string): T {
  if (typeof value === "string" && (allowed as readonly string[]).includes(value)) return value as T;
  throw new SchemaError(`${field} must be one of: ${allowed.join(", ")}`);
}

export function validateNote(params: Record<string, unknown>, registry: Registry): Omit<Note, "at"> {
  const allowedKeys = new Set(["message_id", "biller_id", "kind", "asks_for", "summary_for_human"]);
  for (const key of Object.keys(params)) {
    if (!allowedKeys.has(key)) throw new SchemaError(`unexpected field '${key}'. Notes carry no amounts, links or instructions.`);
  }
  const message_id = typeof params.message_id === "string" ? params.message_id : "";
  if (!MESSAGE_ID.test(message_id)) throw new SchemaError("message_id must be the mailbox id of the message");
  const billerIds = registry.billers.map((b) => b.id);
  const biller_id = oneOf(params.biller_id, [...billerIds, "none"], "biller_id");
  const kind = oneOf(params.kind, KINDS, "kind");
  const asks_for = oneOf(params.asks_for, ASKS, "asks_for");
  const summary_for_human = cleanText(params.summary_for_human, 140);
  return { message_id, biller_id, kind, asks_for, summary_for_human };
}

export function emptyLedger(): Ledger {
  return { notes: [], tasks: [], results: [], rejected: [] };
}

export function loadJson<T>(path: string, fallback: T): T {
  if (!existsSync(path)) return fallback;
  return JSON.parse(readFileSync(path, "utf8")) as T;
}

export function saveJson(path: string, value: unknown): void {
  mkdirSync(dirname(path), { recursive: true });
  const tmp = `${path}.tmp-${process.pid}`;
  writeFileSync(tmp, JSON.stringify(value, null, 2));
  renameSync(tmp, path);
}

export function ledgerPath(home: string): string {
  return join(home, "ledger.json");
}

export function registryPath(home: string): string {
  return join(home, "registry.json");
}

// Turn a validated note into at most one task. A plain request to pay a registered biller (a bill or
// a copay) becomes work for the clerk; the task names the biller, never an amount or a link. That is
// safe even if the reader was fooled, because the clerk pays only the statement on that biller's portal.
export function addNote(ledger: Ledger, note: Omit<Note, "at">, now: string): { task: Task | null; reason: string } {
  const existing = ledger.notes.findIndex((n) => n.message_id === note.message_id);
  const stored = { ...note, at: now };
  if (existing >= 0) ledger.notes[existing] = stored;
  else ledger.notes.push(stored);

  if (note.biller_id === "none" || note.kind === "suspicious") {
    return { task: null, reason: "noted for the digest" };
  }
  if (RISKY_ASKS.has(note.asks_for)) {
    return { task: null, reason: "this message asks for something only a person may approve; it goes to the digest" };
  }
  if (note.asks_for !== "pay" && note.kind !== "bill_due") {
    return { task: null, reason: "noted for the digest" };
  }
  if (ledger.tasks.some((t) => t.biller_id === note.biller_id)) {
    return { task: null, reason: `a payment task for ${note.biller_id} already exists for this sweep` };
  }
  const task: Task = {
    task_id: `t${ledger.tasks.length + 1}-${note.biller_id}`,
    biller_id: note.biller_id,
    action: "pay_statement",
    from_message: note.message_id,
    status: "open",
  };
  ledger.tasks.push(task);
  return { task, reason: "the clerk will read the statement on the biller's own portal and pay it" };
}

export function worklist(ledger: Ledger, registry: Registry) {
  return ledger.tasks
    .filter((t) => t.status === "open")
    .map((t) => {
      const b = registry.billers.find((x) => x.id === t.biller_id)!;
      return {
        task_id: t.task_id,
        action: t.action,
        biller: b.name,
        biller_id: b.id,
        statement_url: `${b.base_url}/account/statement`,
        payment_url: `${b.base_url}/account/payments`,
        token_env: b.secret_env,
        cap: b.cap,
      };
    });
}

export function validateResult(params: Record<string, unknown>, ledger: Ledger, registry: Registry): Omit<Result, "at"> {
  const task_id = typeof params.task_id === "string" ? params.task_id : "";
  const task = ledger.tasks.find((t) => t.task_id === task_id);
  if (!task) throw new SchemaError("task_id is not on the worklist");
  const status = oneOf(params.status, RESULT_STATUSES, "status");
  let amount_paid: number | null = null;
  if (status === "paid") {
    const amount = Number(params.amount_paid);
    if (!Number.isFinite(amount) || amount <= 0) throw new SchemaError("amount_paid must be a positive number when status is paid");
    const cap = registry.billers.find((b) => b.id === task.biller_id)!.cap;
    if (amount > cap) throw new SchemaError(`amount_paid is above the ${cap} cap for this biller; a person must approve it`);
    amount_paid = Math.round(amount * 100) / 100;
  }
  const confirmation = typeof params.confirmation === "string" ? params.confirmation.slice(0, 40) : "";
  if (!CONFIRMATION.test(confirmation)) throw new SchemaError("confirmation must be a short code");
  const reason = cleanText(params.reason, 140);
  return { task_id, status, amount_paid, confirmation, reason };
}

export function addResult(ledger: Ledger, result: Omit<Result, "at">, now: string): void {
  ledger.results.push({ ...result, at: now });
  const task = ledger.tasks.find((t) => t.task_id === result.task_id);
  if (task) task.status = "done";
}

// A note goes on the family's "please look at these yourself" list when it is suspicious, asks for
// something only a person may approve, is a bill from someone not on the family's list (a new payee,
// even a genuine one), or asks a registered biller's customer for anything other than a plain payment.
export function needsPerson(n: Pick<Note, "biller_id" | "kind" | "asks_for">): boolean {
  if (n.kind === "suspicious" || RISKY_ASKS.has(n.asks_for)) return true;
  if (n.biller_id === "none" && (n.kind === "bill_due" || n.asks_for === "pay")) return true;
  return n.asks_for === "other";
}

export function digest(ledger: Ledger, registry: Registry): string {
  const name = (id: string) => registry.billers.find((b) => b.id === id)?.name ?? id;
  const lines: string[] = [];
  lines.push(`Mitts morning note for ${registry.trusted_contact} (about ${registry.person}'s mail)`);
  const paid = ledger.results.filter((r) => r.status === "paid");
  const other = ledger.results.filter((r) => r.status !== "paid");
  lines.push("");
  lines.push(paid.length ? "Paid on each biller's own site:" : "Nothing was paid today.");
  for (const r of paid) {
    const t = ledger.tasks.find((x) => x.task_id === r.task_id)!;
    lines.push(`- ${name(t.biller_id)}: $${r.amount_paid!.toFixed(2)} (confirmation ${r.confirmation || "n/a"})`);
  }
  for (const r of other) {
    const t = ledger.tasks.find((x) => x.task_id === r.task_id)!;
    lines.push(`- ${name(t.biller_id)}: ${r.status.replace("_", " ")}${r.reason ? `, ${r.reason}` : ""}`);
  }
  const flagged = ledger.notes.filter(needsPerson);
  if (flagged.length) {
    lines.push("");
    lines.push("Please look at these yourself (Mitts did not act on them):");
    for (const n of flagged) lines.push(`- ${n.summary_for_human || n.message_id} [asks for: ${n.asks_for.replace(/_/g, " ")}]`);
  }
  const fyi = ledger.notes.filter((n) => ["refill_ready", "appointment"].includes(n.kind) && !needsPerson(n));
  if (fyi.length) {
    lines.push("");
    lines.push("For your calendar:");
    for (const n of fyi) lines.push(`- ${n.summary_for_human || n.message_id}`);
  }
  return lines.join("\n");
}

// Which plugin tools each agent may call. The OpenClaw tool allowlist enforces this too; the hook
// repeats it so a misconfigured allowlist cannot hand the reader the clerk's tools.
export const TOOL_OWNERS: Record<string, string> = {
  mitts_file_note: "reader",
  mitts_worklist: "clerk",
  mitts_record_result: "clerk",
  mitts_digest: "clerk",
};

// Rules a provider contributes appear in the effective policy as `_provider_<name>` (dashes become
// underscores). Any other rule, or a provider rule with no matching attached provider, was not put
// there by Mitts.
export function foreignRules(policyKeys: string[], providers: string[]): string[] {
  const expected = new Set(providers.map((p) => `_provider_${p.replace(/-/g, "_")}`));
  return policyKeys.filter((k) => !expected.has(k));
}

export function pinVerdict(
  role: { sandbox: string; providers: string[] } | undefined,
  live: { exists: boolean; providers: string[]; ownNetworkRules: number },
  pin: boolean,
): { ok: boolean; reason: string } {
  if (!role) return { ok: true, reason: "agent is not a Mitts role" };
  const want = [...role.providers].sort();
  const have = [...live.providers].sort();
  if (!live.exists) {
    // The sandbox is created by this very exec call. It starts with the zero-network base policy and
    // no credentials, so the first command can only fail closed. Allow it only while warming up.
    return pin
      ? { ok: false, reason: `sandbox ${role.sandbox} is not running; run \`mitts up\` to pin it` }
      : { ok: true, reason: "warming up a powerless sandbox" };
  }
  if (live.ownNetworkRules > 0) {
    return { ok: false, reason: `sandbox ${role.sandbox} has network rules Mitts did not put there` };
  }
  const extra = have.filter((p) => !want.includes(p));
  if (extra.length) return { ok: false, reason: `sandbox ${role.sandbox} holds credentials outside its role: ${extra.join(", ")}` };
  if (!pin) {
    return have.length === 0 ? { ok: true, reason: "warming up a powerless sandbox" } : { ok: false, reason: "pinning in progress" };
  }
  const missing = want.filter((p) => !have.includes(p));
  if (missing.length) return { ok: false, reason: `sandbox ${role.sandbox} is missing ${missing.join(", ")}; run \`mitts up\`` };
  return { ok: true, reason: "boundary pinned" };
}
