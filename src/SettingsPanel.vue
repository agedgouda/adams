<script setup lang="ts">
import { reactive, ref } from "vue";
import { openUrl } from "@tauri-apps/plugin-opener";
import { api, type AppState } from "./api";

const props = defineProps<{ state: AppState }>();

const token = ref("");
const webhook = ref("");
const defaults = reactive({ ...props.state.defaults });
const folders = ref(props.state.searchFolders.join("\n"));
const busy = ref(false);
type Section = "github" | "slack" | "defaults" | "folders";
const note = ref<{ section: Section; text: string; error: boolean }>();

async function act(section: Section, action: () => Promise<string>) {
  busy.value = true;
  note.value = undefined;
  try {
    note.value = { section, text: await action(), error: false };
  } catch (e) {
    note.value = { section, text: String(e), error: true };
  } finally {
    busy.value = false;
  }
}

const saveToken = () =>
  act("github", async () => {
    const login = await api.saveGithubToken(token.value);
    token.value = "";
    return `Connected as ${login}`;
  });
const removeToken = () =>
  act("github", async () => {
    await api.removeGithubToken();
    return "Token removed";
  });
const saveWebhook = () =>
  act("slack", async () => {
    await api.saveSlackWebhook(webhook.value);
    webhook.value = "";
    return "Saved. A test message was sent to Slack.";
  });
const testSlack = () =>
  act("slack", async () => {
    await api.testSlack();
    return "Test message sent";
  });
const removeWebhook = () =>
  act("slack", async () => {
    await api.removeSlackWebhook();
    return "Webhook removed";
  });
const saveFolders = () =>
  act("folders", async () => {
    await api.setSearchFolders(folders.value.split("\n"));
    return "Saved. Adams looked for your repos again.";
  });
const saveDefaults = () =>
  act("defaults", async () => {
    await api.setDefaults({ ...defaults });
    return "Saved";
  });
const createToken = () =>
  act("github", async () => {
    await openUrl("https://github.com/settings/personal-access-tokens/new");
    return "";
  });

const fields = [
  { key: "pollMinutes", label: "Check Dependabot every (minutes)", min: 1, max: 1440 },
  { key: "nightlyHour", label: "Nightly scan hour (0–23)", min: 0, max: 23 },
  { key: "cooldownDays", label: "Wait after a non-security release (days)", min: 0, max: 90 },
  { key: "maxJobs", label: "Jobs at once", min: 1, max: 8 },
  { key: "summaryHour", label: "Daily Slack reminder of open problems, hour (0–23)", min: 0, max: 23 },
] as const;
</script>

<template>
  <form @submit.prevent="saveToken">
    <h2>GitHub</h2>
    <p class="muted">
      Classic token with repo and workflow ticked, or a fine-grained one with Contents, Actions and
      Dependabot alerts read/write, Metadata read-only, and Workflows read/write to let Adams fix
      workflow files too. Stored in the macOS Keychain.
      <button type="button" class="link" @click="createToken">Create a token</button>
    </p>
    <div class="row">
      <input
        v-model="token"
        type="password"
        autocomplete="off"
        aria-label="GitHub token"
        :placeholder="state.hasGithub ? 'Saved. Paste a new one to replace it' : 'Paste token'"
      />
      <button :disabled="busy || !token.trim()">Save</button>
      <button v-if="state.hasGithub" type="button" :disabled="busy" @click="removeToken">
        Remove
      </button>
    </div>
    <p v-if="note?.section === 'github'" :class="{ error: note.error }" role="status">
      {{ note.text }}
    </p>
  </form>

  <form @submit.prevent="saveWebhook">
    <h2>Slack</h2>
    <p class="muted">Adams only sends a message when something goes wrong. Incoming webhook URL, stored in the macOS Keychain.</p>
    <div class="row">
      <input
        v-model="webhook"
        type="password"
        autocomplete="off"
        aria-label="Slack webhook URL"
        :placeholder="
          state.hasSlack ? 'Saved. Paste a new one to replace it' : 'https://hooks.slack.com/…'
        "
      />
      <button :disabled="busy || !webhook.trim()">Save</button>
      <button v-if="state.hasSlack" type="button" :disabled="busy" @click="testSlack">Send test</button>
      <button v-if="state.hasSlack" type="button" :disabled="busy" @click="removeWebhook">
        Remove
      </button>
    </div>
    <p v-if="note?.section === 'slack'" :class="{ error: note.error }" role="status">
      {{ note.text }}
    </p>
  </form>

  <form @submit.prevent="saveDefaults">
    <h2>Defaults</h2>
    <label v-for="f in fields" :key="f.key" class="field">
      {{ f.label }}
      <input v-model.number="defaults[f.key]" type="number" required :min="f.min" :max="f.max" />
    </label>
    <button :disabled="busy">Save defaults</button>
    <p v-if="note?.section === 'defaults'" :class="{ error: note.error }" role="status">
      {{ note.text }}
    </p>
  </form>

  <form @submit.prevent="saveFolders">
    <h2>Your repos</h2>
    <p class="muted">
      Adams works in your own checkouts, so its updates land in the folders you use. It looks for them in
      these folders, two levels down. One per line.
    </p>
    <textarea v-model="folders" rows="6" aria-label="Folders to look in" />
    <button :disabled="busy">Save and look again</button>
    <p v-if="note?.section === 'folders'" :class="{ error: note.error }">{{ note.text }}</p>
  </form>

  <form @submit.prevent>
    <h2>Startup</h2>
    <label class="check">
      <input
        type="checkbox"
        :checked="state.startAtLogin"
        @change="act('defaults', async () => (await api.setStartAtLogin(!state.startAtLogin), 'Saved'))"
      />
      Start Adams when I log in (once it is installed in Applications)
    </label>
  </form>

  <p class="muted">Repos with no checkout of yours are cloned into <code>{{ state.clonesDir }}</code></p>
</template>
