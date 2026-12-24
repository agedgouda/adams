<script setup lang="ts">
import { computed, ref } from "vue";
import { api, revert, type AppState, type Repo } from "./api";

const props = defineProps<{
  state: AppState;
  run: (action: () => Promise<unknown>) => Promise<void>;
}>();
defineEmits<{ settings: [] }>();

const filter = ref("");
const repos = computed(() => {
  const q = filter.value.trim().toLowerCase();
  return props.state.repos
    .filter((r) => r.fullName.toLowerCase().includes(q))
    .sort((a, b) => Number(b.enabled) - Number(a.enabled));
});
const privateCount = computed(() => props.state.repos.filter((r) => r.private).length);
/** A full owner/name that isn't listed can be looked up directly. */
const addable = computed(() => {
  const name = filter.value.trim();
  const listed = props.state.repos.some((r) => r.fullName.toLowerCase() === name.toLowerCase());
  return /^[^/\s]+\/[^/\s]+$/.test(name) && !listed ? name : "";
});
const syncedAt = computed(() =>
  props.state.syncedAt ? new Date(props.state.syncedAt * 1000).toLocaleString() : "never",
);

function status(r: Repo): string {
  if (r.blocked) return r.blocked;
  switch (r.clone.state) {
    case "working":
      return "Syncing…";
    case "failed":
      return r.clone.message;
    case "ready":
      return r.enabled ? (r.folder ? "Ready" : "Using Adams' own copy") : "";
    default:
      return r.enabled ? "Not set up yet" : "";
  }
}

const editing = ref<string | null>(null);
const folderText = ref("");
function editFolder(r: Repo) {
  editing.value = r.fullName;
  folderText.value = r.folder ?? "";
}
const saveFolder = (r: Repo, folder: string | null) =>
  props.run(async () => {
    await api.setFolder(r.fullName, folder);
    editing.value = null;
  });

const update = (r: Repo, change: Partial<Pick<Repo, "enabled" | "paused">>) =>
  props.run(() => api.setRepo({ ...r, ...change }));
</script>

<template>
  <div v-if="!state.hasGithub && !state.repos.length" class="empty">
    <p>Add a GitHub token to load your repos.</p>
    <button @click="$emit('settings')">Open Settings</button>
  </div>
  <template v-else>
    <div class="toolbar">
      <input v-model="filter" type="search" placeholder="Filter, or owner/name to add" aria-label="Filter repos" />
      <button v-if="addable" :disabled="!state.hasGithub" @click="run(() => api.addRepo(addable))">
        Add
      </button>
      <span class="muted">
        {{ state.repos.length }} repos, {{ privateCount }} private · synced {{ syncedAt }}
      </span>
      <button :disabled="state.syncing || !state.hasGithub" @click="run(api.sync)">
        {{ state.syncing ? "Syncing…" : "Sync now" }}
      </button>
    </div>

    <p v-if="!repos.length" class="empty muted">
      {{ state.repos.length ? "No repos match." : "No repos loaded yet." }}
    </p>
    <table v-else>
      <thead>
        <tr>
          <th>Manage</th>
          <th>Repo</th>
          <th>Your folder</th>
          <th>Status</th>
          <th>Pause</th>
        </tr>
      </thead>
      <tbody>
        <tr v-for="r in repos" :key="r.fullName" :class="{ muted: r.blocked }">
          <td>
            <input
              type="checkbox"
              :aria-label="`Manage ${r.fullName}`"
              :checked="r.enabled"
              :disabled="!!r.blocked && !r.enabled"
              @change="revert($event), update(r, { enabled: !r.enabled })"
            />
          </td>
          <td>
            {{ r.fullName }}
            <span class="muted">{{ r.defaultBranch }}{{ r.private ? " · private" : "" }}</span>
          </td>
          <td>
            <form v-if="editing === r.fullName" class="inline" @submit.prevent="saveFolder(r, folderText)">
              <input v-model="folderText" placeholder="~/Herd/name" :aria-label="`Folder for ${r.fullName}`" />
              <button>Save</button>
              <button v-if="r.folderSet" type="button" @click="saveFolder(r, null)">Find it for me</button>
              <button type="button" class="link" @click="editing = null">Cancel</button>
            </form>
            <template v-else-if="r.enabled">
              <code v-if="r.folder">{{ r.folder }}</code>
              <span v-else class="muted">not found</span>
              <button class="link" @click="editFolder(r)">{{ r.folder ? "Change" : "Set" }}</button>
            </template>
          </td>
          <td :class="{ error: r.clone.state === 'failed' }">{{ status(r) }}</td>
          <td>
            <input
              v-if="r.enabled"
              type="checkbox"
              :aria-label="`Pause ${r.fullName}`"
              :checked="r.paused"
              @change="revert($event), update(r, { paused: !r.paused })"
            />
          </td>
        </tr>
      </tbody>
    </table>
  </template>
</template>
