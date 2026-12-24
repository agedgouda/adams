import { invoke } from "@tauri-apps/api/core";

export interface Defaults {
  pollMinutes: number;
  nightlyHour: number;
  cooldownDays: number;
  maxJobs: number;
  summaryHour: number;
}

export type CloneStatus =
  | { state: "none" | "working" | "ready" }
  | { state: "failed"; message: string };

export interface Advisory {
  id: string;
  title: string;
  severity: Severity;
  url: string | null;
  fixed: string | null;
}

export type Severity = "unknown" | "low" | "medium" | "high" | "critical";

export interface Finding {
  ecosystem: "composer" | "npm" | "cargo";
  dir: string;
  package: string;
  current: string[];
  target: string | null;
  latest: string | null;
  major: boolean;
  severity: Severity | null;
  advisories: Advisory[];
  sources: string[];
  key: string;
  job: Job | null;
}

export interface Job {
  state: "waiting" | "running" | "passed" | "failed" | "held";
  text: string;
  until: number | null;
  since: number | null;
  details: boolean;
}

export interface JobDetails {
  text: string;
  finishedAt: number | null;
}

export interface Push {
  title: string;
  commit: string;
  at: number;
  ci: "pending" | "passed" | "failed" | "unknown";
  accepted: boolean;
  kind: "update" | "repair" | "revert";
  handled: boolean;
  reran: boolean;
  advice: string | null;
  failure: { summary: string; url: string | null; log: string } | null;
}

export interface Repo {
  fullName: string;
  defaultBranch: string;
  private: boolean;
  blocked: string | null;
  enabled: boolean;
  paused: boolean;
  push: boolean;
  pushes: Push[];
  clone: CloneStatus;
  findings: Finding[];
  scan: "queued" | "running" | null;
  scannedAt: number | null;
  problems: string[];
  stage: string | null;
  folder: string | null;
  folderSet: boolean;
  mainFailure: string | null;
  removed: number;
}

export interface AppState {
  paused: boolean;
  startAtLogin: boolean;
  searchFolders: string[];
  defaults: Defaults;
  repos: Repo[];
  syncedAt: number | null;
  polledAt: number | null;
  syncing: boolean;
  hasGithub: boolean;
  hasSlack: boolean;
  clonesDir: string;
  error: string | null;
}

/** Undoes a checkbox click, so the box only changes once the new state is saved. */
export function revert(e: Event) {
  const box = e.target as HTMLInputElement;
  box.checked = !box.checked;
}

export const api = {
  getState: () => invoke<AppState>("get_state"),
  sync: () => invoke<void>("sync"),
  setPaused: (paused: boolean) => invoke<void>("set_paused", { paused }),
  testSlack: () => invoke<void>("test_slack"),
  setFolder: (fullName: string, folder: string | null) => invoke<void>("set_folder", { fullName, folder }),
  setSearchFolders: (folders: string[]) => invoke<void>("set_search_folders", { folders }),
  setStartAtLogin: (enabled: boolean) => invoke<void>("set_start_at_login", { enabled }),
  setDefaults: (defaults: Defaults) => invoke<void>("set_defaults", { defaults }),
  setRepo: ({ fullName, enabled, paused, push }: Repo) =>
    invoke<void>("set_repo", { fullName, enabled, paused, push }),
  acceptFailure: (fullName: string) => invoke<void>("accept_failure", { fullName }),
  scanNow: (fullName: string | null) => invoke<void>("scan_now", { fullName }),
  tryUpdate: (fullName: string, key: string) => invoke<void>("try_update", { fullName, key }),
  removeUpdate: (fullName: string, key: string) => invoke<void>("remove_update", { fullName, key }),
  restoreUpdates: (fullName: string) => invoke<void>("restore_updates", { fullName }),
  recheckMain: (fullName: string) => invoke<void>("recheck_main", { fullName }),
  jobDetails: (fullName: string, key: string | null) =>
    invoke<JobDetails | null>("job_details", { fullName, key }),
  addRepo: (fullName: string) => invoke<void>("add_repo", { fullName }),
  saveGithubToken: (token: string) => invoke<string>("save_github_token", { token }),
  removeGithubToken: () => invoke<void>("remove_github_token"),
  saveSlackWebhook: (url: string) => invoke<void>("save_slack_webhook", { url }),
  removeSlackWebhook: () => invoke<void>("remove_slack_webhook"),
};
