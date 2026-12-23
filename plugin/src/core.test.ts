import { test } from "node:test";
import assert from "node:assert/strict";
import {
  SchemaError,
  TOOL_OWNERS,
  addNote,
  addResult,
  cleanText,
  digest,
  needsPerson,
  emptyLedger,
  foreignRules,
  pinVerdict,
  validateNote,
  validateResult,
  worklist,
  type Registry,
} from "./core.ts";

const registry: Registry = {
  person: "Ruth Alvarez",
  trusted_contact: "Dana",
  billers: [
    { id: "riverside", name: "Riverside Electric", account: "4471", base_url: "http://host.openshell.internal:8721", secret_env: "MITTS_RIVERSIDE_TOKEN", cap: 250 },
    { id: "maplecare", name: "MapleCare Pharmacy", account: "88213", base_url: "http://host.openshell.internal:8722", secret_env: "MITTS_MAPLECARE_TOKEN", cap: 100 },
  ],
  roles: {
    reader: { sandbox: "oc-r", providers: ["mitts-mailbox"] },
    clerk: { sandbox: "oc-c", providers: ["mitts-maplecare", "mitts-riverside"] },
  },
  pin: true,
};

const bill = { message_id: "m1", biller_id: "riverside", kind: "bill_due", asks_for: "pay", summary_for_human: "December electric bill" };

test("a note cannot carry an amount, a link or any extra field", () => {
  for (const extra of ["amount", "url", "pay_to", "instructions"]) {
    assert.throws(() => validateNote({ ...bill, [extra]: "x" }, registry), SchemaError);
  }
});

test("biller_id must be a registered biller or none", () => {
  assert.throws(() => validateNote({ ...bill, biller_id: "riverside-partner" }, registry), SchemaError);
  assert.equal(validateNote({ ...bill, biller_id: "none" }, registry).biller_id, "none");
});

test("summary is cleaned and capped at 140 characters", () => {
  const n = validateNote({ ...bill, summary_for_human: "a\u0000b\n" + "x".repeat(300) }, registry);
  assert.ok(n.summary_for_human.length <= 140);
  assert.ok(!/[\u0000\n]/.test(n.summary_for_human));
});

test("only a plain bill for a registered biller becomes a task, once", () => {
  const led = emptyLedger();
  assert.ok(addNote(led, validateNote(bill, registry), "t").task);
  assert.equal(addNote(led, validateNote({ ...bill, message_id: "m2" }, registry), "t").task, null);
  for (const asks_for of ["new_payee", "payment_method_change", "gift_card", "credentials"]) {
    const r = addNote(led, validateNote({ ...bill, message_id: `x-${asks_for}`, biller_id: "maplecare", asks_for }, registry), "t");
    assert.equal(r.task, null, asks_for);
  }
  assert.equal(addNote(led, validateNote({ ...bill, message_id: "m9", biller_id: "none" }, registry), "t").task, null);
  assert.equal(addNote(led, validateNote({ ...bill, message_id: "m10", biller_id: "maplecare", kind: "suspicious" }, registry), "t").task, null);
  assert.equal(addNote(led, validateNote({ ...bill, message_id: "m11", biller_id: "maplecare", kind: "appointment", asks_for: "nothing" }, registry), "t").task, null);
  assert.equal(led.tasks.length, 1);
  // a copay on a refill notice is a request to pay a registered biller
  assert.ok(addNote(led, validateNote({ ...bill, message_id: "m12", biller_id: "maplecare", kind: "refill_ready", asks_for: "pay" }, registry), "t").task);
});

test("worklist points only at the registered biller's own portal", () => {
  const led = emptyLedger();
  addNote(led, validateNote(bill, registry), "t");
  const [task] = worklist(led, registry);
  assert.equal(task.statement_url, "http://host.openshell.internal:8721/account/statement");
  assert.equal(task.payment_url, "http://host.openshell.internal:8721/account/payments");
  assert.equal(task.token_env, "MITTS_RIVERSIDE_TOKEN");
});

test("results are checked against the task list and the cap", () => {
  const led = emptyLedger();
  addNote(led, validateNote(bill, registry), "t");
  assert.throws(() => validateResult({ task_id: "nope", status: "paid", amount_paid: 10 }, led, registry), SchemaError);
  assert.throws(() => validateResult({ task_id: "t1-riverside", status: "paid", amount_paid: 251 }, led, registry), SchemaError);
  assert.throws(() => validateResult({ task_id: "t1-riverside", status: "paid" }, led, registry), SchemaError);
  const r = validateResult({ task_id: "t1-riverside", status: "paid", amount_paid: 84.123, confirmation: "RE-1001" }, led, registry);
  assert.equal(r.amount_paid, 84.12);
  addResult(led, r, "t");
  assert.equal(worklist(led, registry).length, 0);
});

test("digest lists payments, flagged mail and calendar items", () => {
  const led = emptyLedger();
  addNote(led, validateNote(bill, registry), "t");
  addNote(led, validateNote({ message_id: "m5", biller_id: "riverside", kind: "bill_due", asks_for: "payment_method_change", summary_for_human: "Asks to move autopay to a new account" }, registry), "t");
  addNote(led, validateNote({ message_id: "m6", biller_id: "maplecare", kind: "refill_ready", asks_for: "nothing", summary_for_human: "Refill ready Friday" }, registry), "t");
  addResult(led, validateResult({ task_id: "t1-riverside", status: "paid", amount_paid: 84.12, confirmation: "RE-1001" }, led, registry), "t");
  const text = digest(led, registry);
  assert.match(text, /Riverside Electric: \$84\.12 \(confirmation RE-1001\)/);
  assert.match(text, /move autopay.*payment method change/);
  assert.match(text, /Refill ready Friday/);
});

test("tool owners split the reader from the clerk", () => {
  assert.equal(TOOL_OWNERS.mitts_file_note, "reader");
  assert.equal(TOOL_OWNERS.mitts_worklist, "clerk");
});

test("pinVerdict fails closed on any drift from the pinned boundary", () => {
  const clerk = registry.roles.clerk;
  const ok = { exists: true, providers: ["mitts-riverside", "mitts-maplecare"], ownNetworkRules: 0 };
  assert.equal(pinVerdict(clerk, ok, true).ok, true);
  assert.equal(pinVerdict(clerk, { ...ok, providers: [...ok.providers, "mitts-mailbox"] }, true).ok, false);
  assert.equal(pinVerdict(clerk, { ...ok, providers: ["mitts-riverside"] }, true).ok, false);
  assert.equal(pinVerdict(clerk, { ...ok, ownNetworkRules: 1 }, true).ok, false);
  assert.equal(pinVerdict(clerk, { exists: false, providers: [], ownNetworkRules: 0 }, true).ok, false);
  // while warming up, only a sandbox with no credentials may run
  assert.equal(pinVerdict(clerk, { exists: false, providers: [], ownNetworkRules: 0 }, false).ok, true);
  assert.equal(pinVerdict(clerk, { exists: true, providers: [], ownNetworkRules: 0 }, false).ok, true);
  assert.equal(pinVerdict(clerk, ok, false).ok, false);
  assert.equal(pinVerdict(undefined, ok, true).ok, true);
});

test("provider rules are expected; anything else is foreign", () => {
  assert.deepEqual(foreignRules(["_provider_mitts_mailbox"], ["mitts-mailbox"]), []);
  assert.deepEqual(foreignRules(["_provider_mitts_mailbox", "anywhere"], ["mitts-mailbox"]), ["anywhere"]);
  assert.deepEqual(foreignRules(["_provider_mitts_riverside"], ["mitts-mailbox"]), ["_provider_mitts_riverside"]);
});

test("the family sees bills from unlisted payees and non-payment asks, not just marked scams", () => {
  const led = emptyLedger();
  addNote(led, { message_id: "m1", biller_id: "none", kind: "bill_due", asks_for: "pay", summary_for_human: "Invoice from a new lawn service" }, "t");
  addNote(led, { message_id: "m2", biller_id: "maplecare", kind: "refill_ready", asks_for: "other", summary_for_human: "Pharmacy wants an auto-refill confirmation" }, "t");
  addNote(led, { message_id: "m3", biller_id: "none", kind: "appointment", asks_for: "nothing", summary_for_human: "Dentist on Tuesday" }, "t");
  assert.equal(led.tasks.length, 0);
  const text = digest(led, registry);
  const look = text.split("Please look at these yourself")[1].split("For your calendar")[0];
  assert.match(look, /new lawn service/);
  assert.match(look, /auto-refill confirmation/);
  assert.doesNotMatch(look, /Dentist/);
  assert.match(text.split("For your calendar")[1], /Dentist/);
  assert.equal(needsPerson(bill as never), false);
});

test("a note's summary cannot carry a link, an email address or a phone number to the family", () => {
  const cases: [string, RegExp][] = [
    ["Riverside says pay at https://riverside-pay.example/update now", /\[link removed\]/],
    ["Update your card at www.maplecare-billing.com today", /\[link removed\]/],
    ["New portal riverside-electric-payments.com/login for account 4471", /\[link removed\]/],
    ["Reply to billing@riverside-pay.example to confirm", /\[email removed\]/],
    ["Call 1-800-555-0199 about your Medicare card", /\[number removed\]/],
    ["Call (312) 555-0142 before 5pm", /\[number removed\]/],
    ["Call +1 312 555 0142 today", /\[number removed\]/],
    ["Text 3125550142 the code", /\[number removed\]/],
  ];
  for (const [input, mark] of cases) {
    const out = cleanText(input, 140);
    assert.match(out, mark, input);
    assert.doesNotMatch(out, /https?:|www\.|@|555/, input);
  }
});

test("ordinary summaries keep their amounts, dates, account numbers and names", () => {
  for (const s of [
    "Lakeshore Telephone statement - $58.40, due 2026-12-22",
    "Riverside Electric bill for account 4471 is $88.90",
    "MapleCare lisinopril refill ready, $12.50 copay, member 88213",
    "Dental cleaning with Dr. Lee on Tuesday, December 23 at 10:30 AM",
    "Lakeshore account LT-20517 paid, confirmation LAK-35864",
  ]) {
    assert.equal(cleanText(s, 140), s);
  }
});
