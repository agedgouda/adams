<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref } from "vue";
import { listen, type UnlistenFn } from "@tauri-apps/api/event";
import { api, revert, type AppState } from "./api";
import FindingsList from "./FindingsList.vue";
import RepoList from "./RepoList.vue";
import StatusBar from "./StatusBar.vue";
import SettingsPanel from "./SettingsPanel.vue";

const state = ref<AppState>();
const tab = ref<"findings" | "repos" | "settings">("findings");
const actionError = ref("");
const managed = computed(() => state.value?.repos.filter((r) => r.enabled) ?? []);
const scanning = computed(() => managed.value.some((r) => r.scan));
let unlisten: UnlistenFn | undefined;

async function refresh() {
  state.value = await api.getState();
}

/** Runs an action and shows its error, then reloads the state. */
async function run(action: () => Promise<unknown>) {
  actionError.value = "";
  try {
    await action();
  } catch (e) {
    actionError.value = String(e);
  }
  await refresh();
}

onMounted(async () => {
  unlisten = await listen("state-changed", refresh);
  await refresh();
  if (!state.value?.repos.length) tab.value = "settings";
  else if (!state.value.repos.some((r) => r.enabled)) tab.value = "repos";
});
onUnmounted(() => unlisten?.());
</script>

<template>
  <div v-if="state" class="app">
    <header>
      <nav>
        <button :aria-pressed="tab === 'findings'" @click="tab = 'findings'">Findings</button>
        <button :aria-pressed="tab === 'repos'" @click="tab = 'repos'">Repos</button>
        <button :aria-pressed="tab === 'settings'" @click="tab = 'settings'">Settings</button>
      </nav>
      <div class="row">
        <button
          :disabled="scanning || !state.hasGithub || !managed.length"
          @click="run(() => api.scanNow(null))"
        >
          {{ scanning ? "Scanning…" : "Scan now" }}
        </button>
        <label class="check">
          <input
            type="checkbox"
            :checked="state.paused"
            @change="revert($event), run(() => api.setPaused(!state!.paused))"
          />
          Pause all
        </label>
      </div>
    </header>

    <p v-if="actionError || state.error" class="error banner" role="alert">
      {{ actionError || state.error }}
    </p>

    <StatusBar :state="state" />

    <main>
      <FindingsList
        v-if="tab === 'findings'"
        :state="state"
        :run="run"
        @repos="tab = 'repos'"
      />
      <RepoList v-else-if="tab === 'repos'" :state="state" :run="run" @settings="tab = 'settings'" />
      <SettingsPanel v-else :state="state" />
    </main>
  </div>
</template>
