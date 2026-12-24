/** How a repo is doing, in words. */
import type { Finding, Job, Repo } from "./api";

/** Pushed updates stay in the data until GitHub closes the alert, but are done. */
const isDone = (f: Finding) => /^(Pushed|Already updated)/.test(f.job?.text ?? "");
export const todo = (r: Repo) => r.findings.filter((f) => !isDone(f));

/** How many security fixes a repo still needs, or "" if none. */
export function securityFixes(r: Repo): string {
  const n = todo(r).filter((f) => f.severity).length;
  return n ? `${n} security ${n === 1 ? "fix" : "fixes"}` : "";
}

export const isSerious = (f: Finding) => f.severity === "high" || f.severity === "critical";
/** Whether any of the security fixes a repo still needs is for a serious problem. */
export const urgent = (r: Repo) => todo(r).some(isSerious);

/** What is happening to an update, in the order these are listed. */
const STEPS = ["updating", "queued", "paused", "checking for update", "failed", "tested but not pushed", "on hold"] as const;

function step(f: Finding, paused: boolean): (typeof STEPS)[number] {
  switch (f.job?.state) {
    case "running": return "updating";
    case "waiting": return paused ? "paused" : "queued";
    case "failed": return "failed";
    case "passed": return "tested but not pushed";
    default: return f.job?.since ? "checking for update" : "on hold";
  }
}

/** How the updates of these repos are getting on, or "" if there are none. */
export function progress(repos: Repo[], allPaused = false): string {
  const updates = repos.flatMap((r) => todo(r).map((f) => ({ f, step: step(f, allPaused || r.paused) })));
  const parts = STEPS.map((name) => ({ name, n: updates.filter((u) => u.step === name).length }));
  const text = parts.filter((p) => p.n).map((p) => `${p.n} ${p.name}`).join(", ");
  const vulnerable = updates.filter((u) => u.f.severity).length;
  return vulnerable ? `${text} (${vulnerable} vulnerable)` : text;
}

const daysSince = (seconds: number) => Math.floor((Date.now() / 1000 - seconds) / 86400);

/** What is happening to one update. A time is when Adams looks at it again. */
export function jobText(r: Repo, job: Job, allPaused = false): string {
  if (job.state === "running") return r.stage ?? "Running";
  if (job.state === "waiting" && (r.paused || allPaused)) return "Paused";
  if (job.since) {
    const days = daysSince(job.since);
    return `Checking for update (${days < 1 ? "less than a day" : days === 1 ? "1 day" : `${days} days`})`;
  }
  if (!job.until) return job.text;
  return `${job.text.replace(/\.$/, "")}. Checking again ${new Date(job.until * 1000).toLocaleString()}`;
}

/** The line next to a repo's name. */
export function summary(r: Repo, allPaused = false): string {
  if (r.scan === "running") return "Scanning…";
  const text = [progress([r], allPaused), r.problems.length && "scan had problems"].filter(Boolean).join(", ");
  if (text) return text[0].toUpperCase() + text.slice(1);
  if (!r.scannedAt) return r.scan === "queued" ? "Waiting to scan" : "Not scanned yet";
  return "Up to date";
}

/** What Adams is doing to a repo right now. */
export function nowText(r: Repo): string | undefined {
  if (r.scan === "running") return "looking for updates";
  const last = r.pushes[0];
  if (!r.stage) return last?.ci === "pending" && last.reran ? "running the failed GitHub Actions jobs again" : undefined;
  if (/^(main: |Checking main)/.test(r.stage)) return `checking that ${r.defaultBranch} passes first`;
  const f = r.findings.find((f) => f.job?.state === "running");
  return f ? `updating ${f.package} (${r.stage})` : r.stage;
}

/** Whether a repo stays stuck until the user does something. */
export const needsMe = (r: Repo) => !!r.mainFailure || (r.pushes[0]?.ci === "failed" && !!r.pushes[0].advice);

/** After this many days without a release date, an update is probably stuck. */
const STUCK_DAYS = 3;

/** What went wrong in a repo, and which updates just aren't going ahead, the most pressing first. */
function troubles(r: Repo): { failed: string[]; stuck: string[] } {
  if (r.mainFailure) return { failed: [`${r.defaultBranch} itself fails: ${r.mainFailure}`], stuck: [] };
  const at = (name: string, why: (f: Finding) => string) =>
    todo(r).filter((f) => step(f, false) === name).map((f) => ({ f, text: `${f.package}: ${why(f)}` }));
  const text = (list: { text: string }[]) => list.map((x) => x.text);
  const why = (f: Finding) => (f.job ? jobText(r, f.job) : "on hold");
  return {
    failed: [
      ...(needsMe(r) ? [`GitHub Actions failed: ${r.pushes[0].failure?.summary ?? "no details"}`] : []),
      ...text(at("failed", why)),
      ...r.problems,
    ],
    stuck: [
      ...text(at("on hold", why)),
      ...text(at("tested but not pushed", () => "tested but not pushed, because pushing is off")),
      ...text(at("checking for update", why).filter(({ f }) => daysSince(f.job!.since!) >= STUCK_DAYS)),
    ],
  };
}

/** The circle next to a repo's name, with text only where there is something to say. */
export function light(r: Repo, allPaused = false): { color: "green" | "grey" | "yellow" | "red"; text: string; title: string } {
  const title = summary(r, allPaused);
  if (r.stage || r.scan === "running") {
    const now = nowText(r) ?? title;
    return { color: "green", text: "Processing", title: now[0].toUpperCase() + now.slice(1) };
  }
  if (r.paused || allPaused) return { color: "grey", text: "", title: `Paused. ${title}` };
  const { failed, stuck } = troubles(r);
  const [first, ...more] = [...failed, ...stuck];
  if (first) {
    return { color: failed.length ? "red" : "yellow", text: more.length ? `${first} (and ${more.length} more)` : first, title: [first, ...more].join("\n") };
  }
  if (!r.scannedAt && r.scan !== "queued") return { color: "grey", text: title, title };
  return { color: "green", text: "", title };
}
