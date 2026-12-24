<script setup lang="ts">
import { computed, ref } from "vue";
import { openUrl } from "@tauri-apps/plugin-opener";
import { api, revert, type AppState, type Finding, type Repo } from "./api";
import { isSerious, jobText, light, securityFixes, todo, urgent } from "./status";

const props = defineProps<{
  state: AppState;
  run: (action: () => Promise<unknown>) => Promise<void>;
}>();
defineEmits<{ repos: [] }>();

const managed = computed(() => props.state.repos.filter((r) => r.enabled));
const rows = computed(() => managed.value.map((r) => ({ r, look: light(r, props.state.paused) })));

/** The one repo that is open. */
const expanded = ref<string>();
const isExpanded = (r: Repo) => expanded.value === r.fullName || managed.value.length === 1;

function expand(r: Repo) {
  expanded.value = expanded.value === r.fullName ? undefined : r.fullName;
}

/** The open log or diff: a finding, or main's own check when `key` is null. */
const open = ref<{ repo: string; key: string | null; text: string }>();

const isOpen = (r: Repo, key: string | null) =>
  open.value?.repo === r.fullName && open.value.key === key;

function toggle(r: Repo, key: string | null) {
  if (isOpen(r, key)) {
    open.value = undefined;
    return;
  }
  props.run(async () => {
    const details = await api.jobDetails(r.fullName, key);
    open.value = { repo: r.fullName, key, text: details?.text ?? "No details are kept for this." };
  });
}

const failedPushes = (r: Repo) => r.pushes.slice(0, 1).filter((p) => p.ci === "failed" && p.advice);

const canTry = (r: Repo, f: Finding) =>
  f.target && !r.mainFailure && !["running", "waiting"].includes(f.job?.state ?? "");

function when(seconds: number | null) {
  return seconds ? new Date(seconds * 1000).toLocaleString() : "never";
}

function scanStatus(r: Repo) {
  if (r.scan === "running") return "Scanning…";
  if (r.scan === "queued") return "Waiting to scan";
  return r.scannedAt ? "" : "Not scanned yet";
}

function change(f: Finding) {
  return `${f.current.join(", ") || "?"} → ${f.target}`;
}
</script>

<template>
  <div v-if="!managed.length" class="empty">
    <p>Choose which repos to manage first.</p>
    <button @click="$emit('repos')">Open Repos</button>
  </div>
  <template v-else>
    <section v-for="{ r, look } in rows" :key="r.fullName">
      <button class="repo-head" :aria-expanded="isExpanded(r)" @click="expand(r)">
        <span aria-hidden="true">{{ isExpanded(r) ? "▾" : "▸" }}</span>
        <strong>{{ r.fullName }}</strong>
        <span v-if="securityFixes(r)" class="badge" :class="{ urgent: urgent(r) }">{{ securityFixes(r) }}</span>
        <span class="look" :title="look.title">
          <span v-if="look.text" class="why" :class="look.color === 'red' ? 'error' : 'muted'">{{ look.text }}</span>
          <span class="light" :class="look.color" role="img" :aria-label="look.title"></span>
        </span>
      </button>
      <div v-if="isExpanded(r)" class="repo-body">
      <div class="row repo">
        <span class="muted">{{ [scanStatus(r), r.paused && "Paused"].filter(Boolean).join(" · ") }}</span>
        <button
          class="link"
          :disabled="!!r.scan || !state.hasGithub"
          @click="run(() => api.scanNow(r.fullName))"
        >
          Scan
        </button>
      </div>
      <label class="check">
        <input
          type="checkbox"
          :checked="r.push"
          @change="revert($event), run(() => api.setRepo({ ...r, push: !r.push }))"
        />
        Push updates that pass straight to {{ r.defaultBranch }}
      </label>
      <ul v-if="failedPushes(r).length" class="pushes">
        <li v-for="p in failedPushes(r)" :key="p.commit" class="error">
          Pushed
          <button
            class="link"
            @click="run(() => openUrl(`https://github.com/${r.fullName}/commit/${p.commit}`))"
          >
            {{ p.title }}
          </button>
          {{ when(p.at) }} · GitHub Actions failed: {{ p.failure?.summary }}. {{ p.advice }}
          <button v-if="p.failure?.url" class="link" @click="run(() => openUrl(p.failure!.url!))">
            Open on GitHub
          </button>
          <details v-if="p.failure?.log">
            <summary>Log</summary>
            <pre>{{ p.failure.log }}</pre>
          </details>
        </li>
      </ul>
      <p v-if="r.pushes[0]?.ci === 'failed' && !r.pushes[0].accepted" class="error">
        Updates are on hold because GitHub Actions failed on the last one.
        <button @click="run(() => api.acceptFailure(r.fullName))">Carry on</button>
      </p>
      <template v-if="r.mainFailure">
        <p class="error">
          No updates are tried, because main itself doesn't pass: {{ r.mainFailure }}
        </p>
        <div class="row">
          <button @click="toggle(r, null)">
            {{ isOpen(r, null) ? "Hide log" : "Show log" }}
          </button>
          <button @click="run(() => api.recheckMain(r.fullName))">Check again</button>
        </div>
        <pre v-if="isOpen(r, null)">{{ open!.text }}</pre>
      </template>
      <p v-for="p in r.problems" :key="p" class="error">{{ p }}</p>

      <table v-if="todo(r).length" class="findings">
        <thead>
          <tr>
            <th>Package</th>
            <th>Update</th>
            <th>Severity</th>
            <th>{{ r.push ? "Update" : "Dry run" }}</th>
          </tr>
        </thead>
        <tbody>
          <template v-for="f in todo(r)" :key="f.key">
          <tr>
            <td :title="`Found by ${f.sources.join(', ')}`">
              {{ f.package }}
              <span class="muted">{{ f.ecosystem }}{{ f.dir ? ` · ${f.dir}` : "" }}</span>
              <ul v-if="f.advisories.length">
                <li v-for="a in f.advisories" :key="a.id">
                  <button v-if="a.url" class="link" @click="run(() => openUrl(a.url!))">
                    {{ a.title || a.id }}
                  </button>
                  <template v-else>{{ a.title || a.id }}</template>
                </li>
              </ul>
            </td>
            <td>{{ change(f) }}<span v-if="f.major" class="muted"> major</span></td>
            <td :class="{ error: isSerious(f) }">
              {{ f.severity ?? "—" }}
            </td>
            <td>
              <span v-if="f.job" :class="{ error: f.job.state === 'failed' }">
                {{ jobText(r, f.job, state.paused) }}
              </span>
              <div class="row">
                <button v-if="f.job?.details" class="link" @click="toggle(r, f.key)">
                  {{ isOpen(r, f.key) ? "Hide" : "Details" }}
                </button>
                <button
                  v-if="canTry(r, f)"
                  class="link"
                  @click="run(() => api.tryUpdate(r.fullName, f.key))"
                >
                  {{ r.push ? "Update now" : f.job?.details ? "Retry" : "Try now" }}
                </button>
                <button
                  v-if="f.job?.state !== 'running'"
                  class="link"
                  title="Takes this update off the list until there is another version"
                  @click="run(() => api.removeUpdate(r.fullName, f.key))"
                >
                  Remove
                </button>
              </div>
            </td>
          </tr>
          <tr v-if="isOpen(r, f.key)">
            <td colspan="4"><pre>{{ open!.text }}</pre></td>
          </tr>
          </template>
        </tbody>
      </table>
      <p v-else-if="r.scannedAt && !r.problems.length" class="muted">
        Everything is up to date.
      </p>
      <p v-if="r.removed" class="muted">
        {{ r.removed }} removed by you.
        <button class="link" @click="run(() => api.restoreUpdates(r.fullName))">Put back</button>
      </p>
      </div>
    </section>
  </template>
</template>
