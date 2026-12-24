// Run with `npm test`.
import assert from "node:assert/strict";
import { test } from "node:test";
import { jobText, light, needsMe, nowText, progress, securityFixes, summary, urgent } from "../src/status.ts";

const repo = (change = {}) => ({
  fullName: "me/a", defaultBranch: "main", findings: [], pushes: [], problems: [],
  scan: null, scannedAt: 1, stage: null, mainFailure: null, ...change,
});
const failed = { ci: "failed", advice: "1. Add a secret", reran: true };

test("a scan that failed is never called up to date", () => {
  assert.equal(summary(repo()), "Up to date");
  assert.equal(summary(repo({ problems: ["npm audit: offline"] })), "Scan had problems");
  const findings = [{ severity: "high", job: null }];
  assert.equal(summary(repo({ findings, problems: ["x"] })), "1 on hold (1 vulnerable), scan had problems");
});

test("says what is happening to updates, not just that they exist", () => {
  const f = (state, text = "", severity = null) => ({ severity, job: state && { state, text } });
  const findings = [
    f("running"), f("waiting"), f("waiting", "", "high"), f("failed"), f("passed", "Passed"), f("held"), f(null),
    f("passed", "Pushed abc1234"),
  ];
  const text = "1 updating, 2 queued, 1 failed, 1 tested but not pushed, 2 on hold (1 vulnerable)";
  assert.equal(summary(repo({ findings })), text);
  const waiting = { findings: [f("waiting")] };
  assert.equal(summary(repo({ ...waiting, paused: true })), "1 paused");
  assert.equal(summary(repo(waiting), true), "1 paused");
  assert.equal(progress([repo(waiting), repo({ ...waiting, paused: true })]), "1 queued, 1 paused");
  assert.equal(progress([repo()]), "");
});

test("a time is when Adams looks again, not when an update happens", () => {
  const job = { state: "held", text: "Claude Code couldn't run", until: 1 };
  assert.match(jobText(repo(), job), /^Claude Code couldn't run\. Checking again .*19(69|70)/);
  assert.equal(jobText(repo(), { ...job, until: null }), "Claude Code couldn't run");
  assert.equal(jobText(repo({ paused: true }), { state: "waiting", text: "x" }), "Paused");
  assert.equal(jobText(repo({ stage: "Testing" }), { state: "running", text: "x" }), "Testing");
});

test("says for how many days it has been checking for an update", () => {
  const ago = (days) => ({ state: "held", text: "x", until: 1, since: Date.now() / 1000 - days * 86400 });
  assert.equal(jobText(repo(), ago(0.5)), "Checking for update (less than a day)");
  assert.equal(jobText(repo(), ago(1.2)), "Checking for update (1 day)");
  assert.equal(jobText(repo(), ago(5.9)), "Checking for update (5 days)");
  assert.equal(summary(repo({ findings: [{ severity: null, job: ago(2) }] })), "1 checking for update");
});

test("a coloured circle shows how a repo is doing", () => {
  const f = (state, text = "", more = {}) => ({ package: "vue", severity: null, job: state && { state, text, ...more } });
  const show = (change, allPaused) => {
    const { color, text } = light(repo(change), allPaused);
    return text ? `${color}: ${text}` : color;
  };
  assert.equal(show(), "green");
  assert.equal(show({ findings: [f("waiting")] }), "green");
  const checking = (days) => ({ findings: [f("held", "x", { since: Date.now() / 1000 - days * 86400 })] });
  assert.equal(show(checking(2.9)), "green");
  assert.equal(show(checking(3.1)), "yellow: vue: Checking for update (3 days)");
  assert.equal(show({ findings: [f("running"), f("failed", "no")], stage: "Testing" }), "green: Processing");
  assert.equal(show({ scan: "running" }), "green: Processing");
  assert.equal(light(repo({ findings: [f("running")], stage: "Testing" })).title, "Updating vue (Testing)");
  assert.equal(show({ findings: [f("failed", "no")], paused: true }), "grey");
  assert.equal(show({}, true), "grey");
  assert.equal(show({ scannedAt: null }), "grey: Not scanned yet");
  assert.equal(show({ findings: [f("failed", "Test and build: npm test failed")] }), "red: vue: Test and build: npm test failed");
  assert.equal(show({ findings: [f("passed", "Passed")] }), "yellow: vue: tested but not pushed, because pushing is off");
  assert.equal(show({ findings: [f("held", "Major update"), f("failed", "no"), f("waiting")] }), "red: vue: no (and 1 more)");
  assert.equal(show({ findings: [f("held", "Major update"), f("waiting")] }), "yellow: vue: Major update");
  assert.equal(show({ findings: [f(null)], mainFailure: "npm test failed" }), "red: main itself fails: npm test failed");
  assert.equal(show({ pushes: [{ ...failed, failure: { summary: "CI: test" } }] }), "red: GitHub Actions failed: CI: test");
  assert.equal(show({ problems: ["npm audit: offline"] }), "red: npm audit: offline");
  assert.equal(light(repo({ findings: [f("waiting")] })).title, "1 queued", "the words are still there on hover");
});

test("counts the security fixes, if there are any", () => {
  const f = (severity, text = "") => ({ severity, job: { state: "waiting", text } });
  assert.equal(securityFixes(repo({ findings: [f(null)] })), "");
  assert.equal(securityFixes(repo({ findings: [f("high"), f("low", "Pushed abc1234")] })), "1 security fix");
  assert.equal(securityFixes(repo({ findings: [f("high"), f("low"), f(null)] })), "2 security fixes");
});

test("the badge is only red for high or critical problems", () => {
  const f = (severity, text = "") => ({ severity, job: { state: "waiting", text } });
  assert.equal(urgent(repo({ findings: [f("low"), f("medium"), f("unknown"), f(null)] })), false);
  assert.equal(urgent(repo({ findings: [f("low"), f("high")] })), true);
  assert.equal(urgent(repo({ findings: [f("critical")] })), true);
  assert.equal(urgent(repo({ findings: [f("critical", "Pushed abc1234")] })), false, "already done");
});

test("repairs are not shown as package updates", () => {
  assert.equal(nowText(repo({ stage: "Claude Code is fixing GitHub Actions" })), "Claude Code is fixing GitHub Actions");
  const findings = [{ package: "vue", job: { state: "running" } }];
  assert.equal(nowText(repo({ stage: "Patching", findings })), "updating vue (Patching)");
});

test("says when the owner has to act", () => {
  assert.equal(needsMe(repo()), false);
  assert.equal(needsMe(repo({ pushes: [failed] })), true);
  assert.equal(needsMe(repo({ mainFailure: "npm test failed" })), true);
});
