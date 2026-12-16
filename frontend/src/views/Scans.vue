<script setup>
import { onMounted, ref } from 'vue'
import { useRouter } from 'vue-router'
import { api, formatDate } from '../lib/api'

const props = defineProps({ projectId: { type: String, required: true } })
const router = useRouter()

const scans = ref([])
const cursor = ref('')
const loading = ref(false)
const error = ref('')
const filters = ref({ tool: '', context: '', status: '', limit: 20 })

function statusClass(status) {
  return {
    completed: 'pill-ok',
    running: 'pill-low',
    partial: 'pill-medium',
    failed: 'pill-high',
  }[status] || 'pill-muted'
}

async function load(reset = true) {
  loading.value = true
  error.value = ''
  try {
    const page = await api.scans(props.projectId, {
      tool: filters.value.tool,
      context: filters.value.context,
      status: filters.value.status,
      limit: filters.value.limit,
      cursor: reset ? '' : cursor.value,
    })
    scans.value = reset ? page.items : [...scans.value, ...page.items]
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
  <section class="card">
    <h3>Сканы проекта</h3>
    <p class="muted small">
      История импортов: состояние импорта и обработки, полнота, диагностика и число находок.
      У идущего прогона нет времени завершения и числа находок.
    </p>

    <div class="row" style="margin-bottom: 12px">
      <div class="field">
        <label>Инструмент</label>
        <input v-model="filters.tool" placeholder="trivy" @keyup.enter="load(true)" />
      </div>
      <div class="field">
        <label>Контекст</label>
        <input v-model="filters.context" placeholder="main" @keyup.enter="load(true)" />
      </div>
      <div class="field">
        <label>Состояние</label>
        <select v-model="filters.status">
          <option value="">любое</option>
          <option>running</option>
          <option>completed</option>
          <option>failed</option>
          <option>partial</option>
        </select>
      </div>
      <button :disabled="loading" @click="load(true)">Применить</button>
    </div>

    <p v-if="error" class="alert">{{ error }}</p>

    <table v-if="scans.length">
      <thead>
        <tr>
          <th>Скан</th><th>Инструмент</th><th>Контекст</th><th>Импорт</th>
          <th>Обработка</th><th>Полнота</th><th>Находок</th><th>Начат</th><th>Завершён</th>
        </tr>
      </thead>
      <tbody>
        <tr v-for="scan in scans" :key="scan.id"
          @click="router.push(`/projects/${projectId}/scans/${scan.id}`)">
          <td class="mono">{{ scan.scanner_scan_id }}</td>
          <td>{{ scan.tool }}</td>
          <td>{{ scan.context }}</td>
          <td><span class="pill" :class="statusClass(scan.status)">{{ scan.status }}</span></td>
          <td><span class="pill" :class="scan.processing_status === 'completed' ? 'pill-ok' : 'pill-muted'">{{ scan.processing_status }}</span></td>
          <td>{{ scan.completeness }}</td>
          <td>{{ scan.finding_count ?? '—' }}</td>
          <td class="small">{{ formatDate(scan.started_at) }}</td>
          <td class="small">{{ formatDate(scan.finished_at) }}</td>
          <td>
            <router-link :to="`/projects/${projectId}/scans/${scan.id}/findings`" @click.stop
              class="small">находки</router-link>
          </td>
        </tr>
      </tbody>
    </table>
    <p v-else-if="!loading" class="muted">Сканов нет.</p>

    <div class="row" v-if="cursor">
      <button class="ghost" :disabled="loading" @click="load(false)">Загрузить ещё</button>
    </div>
  </section>
</template>
