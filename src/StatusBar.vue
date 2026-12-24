<script setup lang="ts">
import { computed } from "vue";
import type { AppState, Repo } from "./api";

const props = defineProps<{ state: AppState }>();
const managed = computed(() => props.state.repos.filter((r) => r.enabled));

/** Things that stay stuck until the user does something. */
function stuck(r: Repo): string | undefined {
  if (r.mainFailure) return `no updates, because ${r.defaultBranch} itself fails: ${r.mainFailure}`;
  const last = r.pushes[0];
  if (last?.ci === "failed" && last.advice) return `GitHub Actions fails and Adams couldn't fix it. ${last.advice}`;
}

const blocked = computed(() =>
  managed.value.flatMap((r) => {
    const text = stuck(r);
    return text ? [{ repo: r.fullName, text }] : [];
  }),
);
</script>

<template>
  <div v-if="!state.hasGithub || blocked.length" class="status" role="status">
    <p v-if="!state.hasGithub" class="error">
      <strong>Needs you:</strong> Allow Keychain access, or add a GitHub token in Settings.
    </p>
    <p v-for="b in blocked" :key="b.repo" class="error">
      <strong>Needs you:</strong> {{ b.repo }}: {{ b.text }}
    </p>
  </div>
</template>
