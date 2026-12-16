<script setup>
import { onMounted, ref } from 'vue'
import { api, formatDate } from '../lib/api'

const props = defineProps({ projectId: { type: String, required: true }, clusterId: { type: String, required: true } })

const cluster = ref(null)
const error = ref('')
const cursor = ref('')
const loading = ref(false)

async function load(reset = true) {
  loading.value = true
  error.value = ''
  try {
    const page = await api.cluster(props.projectId, props.clusterId, {
      limit: 50,
      cursor: reset ? '' : cursor.value,
    })
    if (reset) cluster.value = page
    else cluster.value = { ...page, members: [...cluster.value.members, ...page.members] }
    cursor.value = page.next_cursor || ''
  } catch (err) {
    error.value = err.message
  } finally {
    loading.value = false
  }
}

onMounted(() => load(true))
</script>

<template>
  <div class="crumbs">
    <router-link to="/projects">Проекты</router-link> /
    <router-link :to="`/projects/${projectId}/findings`">{{ projectId }}</router-link> /
    кластер {{ clusterId }}
  </div>

  <p v-if="error" class="alert">{{ error }}</p>

  <section class="card" v-if="cluster">
    <h2>Кластер</h2>
    <div class="kv">
      <dt>ID</dt><dd class="mono">{{ cluster.id }}</dd>
      <dt>Версия алгоритма</dt><dd>{{ cluster.algo_version }}</dd>
      <dt>Создан</dt><dd>{{ formatDate(cluster.created_at) }}</dd>
      <dt>Участников на странице</dt><dd>{{ cluster.members.length }}</dd>
    </div>

    <h3 style="margin-top: 18px">Связанные находки</h3>
    <p class="muted small">
      Уверенность и причины объединения — то, на основании чего система решила, что находки дубликаты.
    </p>
    <table v-if="cluster.members.length">
      <thead><tr><th>Находка</th><th>Уверенность</th><th>Причины</th><th>Решил</th><th>Когда</th><th>Алгоритм</th></tr></thead>
      <tbody>
        <tr class="plain" v-for="member in cluster.members" :key="member.finding_id">
          <td>
            <router-link class="mono small" :to="`/projects/${projectId}/findings/${member.finding_id}`">
              {{ member.finding_id }}
            </router-link>
          </td>
          <td>
            <div>{{ member.confidence.toFixed(3) }}</div>
            <div class="bar"><span :style="{ width: `${Math.round(member.confidence * 100)}%` }"></span></div>
          </td>
          <td class="mono small">{{ JSON.stringify(member.reasons) }}</td>
          <td>{{ member.decided_by }}</td>
          <td class="small">{{ formatDate(member.decided_at) }}</td>
          <td class="small">{{ member.algo_version }}</td>
        </tr>
      </tbody>
    </table>
    <p v-else class="muted">Участников нет.</p>

    <div class="row" v-if="cursor">
      <button class="ghost" :disabled="loading" @click="load(false)">Загрузить ещё</button>
    </div>
  </section>
</template>
