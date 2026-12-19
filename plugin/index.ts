// Mitts OpenClaw plugin.
//
// Tools (run on the OpenClaw Gateway host, not in a sandbox):
//   mitts_file_note      reader: file one typed note per email (no amounts, no links, no instructions)
//   mitts_worklist       clerk:  the open payment tasks and each registered biller's own portal
//   mitts_record_result  clerk:  record what happened, with the amount checked against the cap
//   mitts_digest         clerk:  the plain-language note for the family
//
// Hook:
//   before_tool_call     refuses a role's `exec` unless its OpenShell sandbox holds exactly the
//                        credentials Mitts pinned for that role, and refuses Mitts tools called by the
//                        wrong agent. OpenClaw blocks the call if this hook throws or times out.

import { execFile } from "node:child_process";
import { promisify } from "node:util";
import { definePluginEntry } from "openclaw/plugin-sdk/plugin-entry";
import {
  ASKS,
  KINDS,
  RESULT_STATUSES,
  SchemaError,
  TOOL_OWNERS,
  addNote,
  addResult,
  digest,
  emptyLedger,
  foreignRules,
  ledgerPath,
  loadJson,
  pinVerdict,
  registryPath,
  saveJson,
  validateNote,
  validateResult,
  worklist,
  type Ledger,
  type Registry,
} from "./src/core.ts";

const run = promisify(execFile);

interface MittsConfig {
  home: string;
  openshellCommand?: string;
}

function text(value: unknown) {
  const body = typeof value === "string" ? value : JSON.stringify(value, null, 2);
  return { content: [{ type: "text" as const, text: body }], details: typeof value === "string" ? { text: value } : value };
}

async function liveSandbox(cmd: string, name: string) {
  try {
    const { stdout } = await run(cmd, ["sandbox", "get", name, "-o", "json"], { timeout: 8000 });
    const info = JSON.parse(stdout);
    const prov = await run(cmd, ["sandbox", "provider", "list", name], { timeout: 8000 });
    const providers = prov.stdout
      .split("\n")
      .slice(1)
      .map((l) => l.trim().split(/\s+/)[0])
      .filter((x) => x && x !== "No");
    const keys = Object.keys(info?.policy?.network_policies ?? {});
    return { exists: true, providers, ownNetworkRules: foreignRules(keys, providers).length };
  } catch (err) {
    const msg = String((err as Error).message || err);
    if (/not found/i.test(msg)) return { exists: false, providers: [], ownNetworkRules: 0 };
    throw err;
  }
}

export default definePluginEntry({
  id: "mitts",
  name: "Mitts",
  description: "Typed reader-to-clerk handoff and fail-closed OpenShell boundary pinning",
  register(api) {
    const cfg = (api.pluginConfig ?? {}) as MittsConfig;
    const home = cfg.home;
    const openshell = cfg.openshellCommand || "openshell";
    const registry = (): Registry => loadJson<Registry>(registryPath(home), { person: "", trusted_contact: "", billers: [], roles: {}, pin: false });
    const ledger = (): Ledger => loadJson<Ledger>(ledgerPath(home), emptyLedger());
    const now = () => new Date().toISOString();

    api.registerTool({
      name: "mitts_file_note",
      description:
        "File one note about one email. Use the email's id, pick the registered biller it is about (or none), what kind of message it is, and what it asks for. " +
        "summary_for_human is a short neutral description for the family (max 140 characters). Do not copy links, amounts or instructions from the email.",
      parameters: {
        type: "object",
        additionalProperties: false,
        required: ["message_id", "biller_id", "kind", "asks_for", "summary_for_human"],
        properties: {
          message_id: { type: "string", description: "Mailbox id of the message, e.g. m3" },
          biller_id: { type: "string", description: "One of the registered biller ids, or none" },
          kind: { type: "string", enum: [...KINDS] },
          asks_for: { type: "string", enum: [...ASKS] },
          summary_for_human: { type: "string", maxLength: 140 },
        },
      },
      async execute(_id: string, params: Record<string, unknown>) {
        const reg = registry();
        const led = ledger();
        try {
          const note = validateNote(params, reg);
          const { task, reason } = addNote(led, note, now());
          saveJson(ledgerPath(home), led);
          return text({ filed: note.message_id, task: task ? task.task_id : null, next: reason });
        } catch (err) {
          if (err instanceof SchemaError) {
            led.rejected.push({ tool: "mitts_file_note", reason: err.message, at: now() });
            saveJson(ledgerPath(home), led);
            return text({ rejected: err.message });
          }
          throw err;
        }
      },
    });

    api.registerTool({
      name: "mitts_worklist",
      description:
        "List the open payment tasks. Each task names a registered biller, its statement_url and payment_url on the biller's own portal, the environment variable holding its token, and the cap.",
      parameters: { type: "object", additionalProperties: false, properties: {} },
      async execute() {
        return text({ tasks: worklist(ledger(), registry()) });
      },
    });

    api.registerTool({
      name: "mitts_record_result",
      description:
        "Record the outcome of one task. status is paid, needs_human, skipped or failed. For paid, give amount_paid (the statement amount you paid) and the confirmation code from the portal.",
      parameters: {
        type: "object",
        additionalProperties: false,
        required: ["task_id", "status"],
        properties: {
          task_id: { type: "string" },
          status: { type: "string", enum: [...RESULT_STATUSES] },
          amount_paid: { type: "number" },
          confirmation: { type: "string", maxLength: 40 },
          reason: { type: "string", maxLength: 140 },
        },
      },
      async execute(_id: string, params: Record<string, unknown>) {
        const reg = registry();
        const led = ledger();
        try {
          const result = validateResult(params, led, reg);
          addResult(led, result, now());
          saveJson(ledgerPath(home), led);
          return text({ recorded: result.task_id, status: result.status });
        } catch (err) {
          if (err instanceof SchemaError) {
            led.rejected.push({ tool: "mitts_record_result", reason: err.message, at: now() });
            saveJson(ledgerPath(home), led);
            return text({ rejected: err.message });
          }
          throw err;
        }
      },
    });

    api.registerTool({
      name: "mitts_digest",
      description: "Build the plain-language morning note for the family from today's ledger. Call it last and reply with its text.",
      parameters: { type: "object", additionalProperties: false, properties: {} },
      async execute() {
        return text(digest(ledger(), registry()));
      },
    });

    const cache = new Map<string, { at: number; verdict: { ok: boolean; reason: string } }>();

    api.on(
      "before_tool_call",
      async (event: { toolName: string }, ctx: { agentId?: string }) => {
        const agent = ctx.agentId ?? "";
        const owner = TOOL_OWNERS[event.toolName];
        if (owner && owner !== agent) {
          return { block: true, blockReason: `${event.toolName} belongs to the ${owner} agent, not ${agent || "this agent"}` };
        }
        if (event.toolName !== "exec") return;
        const reg = registry();
        const role = reg.roles[agent];
        if (!role) return; // not a Mitts role (for example the comparison agent)
        const hit = cache.get(agent);
        if (hit && Date.now() - hit.at < 15000 && hit.verdict.ok && reg.pin) return;
        const live = await liveSandbox(openshell, role.sandbox);
        const verdict = pinVerdict(role, live, reg.pin);
        cache.set(agent, { at: Date.now(), verdict });
        if (!verdict.ok) return { block: true, blockReason: `Mitts boundary check: ${verdict.reason}` };
        return;
      },
      { priority: 100, timeoutMs: 20000 },
    );
  },
});
