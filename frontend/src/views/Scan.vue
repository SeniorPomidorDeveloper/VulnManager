<script setup>
import { onMounted, ref } from 'vue'
import { api, formatDate, saveBlob } from '../lib/api'

const props = defineProps({ projectId: { type: String, required: true }, scanId: { type: String, required: true } })

const scan = ref(null)
const error = ref('')
const downloading = ref(false)
const downloaded = ref('')

async function load() {
  error.value = ''
  try {
    scan.value = await api.scan(props.projectId, props.scanId)
  } catch (err) {
    error.value = err.message
  }
}

async function download() {
  downloading.value = true
  error.value = ''
  downloaded.value = ''
  try {
    const response = await api.scanReport(props.projectId, props.scanId)
    downloaded.value = await saveBlob(response, `scan-${props.scanId}.json`)
  } catch (err) {
    error.value = err.status === 503 ? 'Хранилище отчётов недоступно (503)' : err.message
  } finally {
    downloading.value = false
  }
}

onMounted(load)
</script>

<template>
  <div class="crumbs">
    <router-link to="/projects">Проекты</router-link> /
    <router-link :to="`/projects/${projectId}/scans`">{{ projectId }}</router-link> /
    скан {{ scanId }}
  </div>

  <p v-if="error" class="alert">{{ error }}</p>

  <section class="card" v-if="scan">
    <h2>Скан {{ scan.scanner_scan_id }}</h2>
    <div class="kv">
      <template v-for="row in [
        ['ID записи импорта', scan.id],
        ['Инструмент', scan.tool],
        ['Контекст', scan.context],
        ['Состояние импорта', scan.status],
        ['Полнота', scan.completeness],
        ['Состояние обработки', scan.processing_status],
        ['Начало', formatDate(scan.started_at)],
        ['Завершение', formatDate(scan.finished_at)],
        ['Число находок', scan.finding_count ?? 'неизвестно (импорт идёт)'],
      ]" :key="row[0]">
        <dt>{{ row[0] }}</dt><dd>{{ row[1] }}</dd>
      </template>
    </div>

    <h3 style="margin-top: 18px">Диагностика</h3>
    <table v-if="scan.diagnostics && scan.diagnostics.length">
      <thead><tr><th>Уровень</th><th>Код</th><th>Сообщение</th><th>Находок</th></tr></thead>
      <tbody>
        <tr class="plain" v-for="(item, index) in scan.diagnostics" :key="index">
          <td><span class="pill" :class="item.level === 'error' ? 'pill-high' : 'pill-medium'">{{ item.level }}</span></td>
          <td class="mono">{{ item.code }}</td>
          <td>{{ item.message }}</td>
          <td>{{ item.count }}</td>
        </tr>
      </tbody>
    </table>
    <p v-else class="muted small">Замечаний нет.</p>

    <h3 style="margin-top: 18px">Исходные данные прогона</h3>
    <pre class="mono">{{ JSON.stringify(scan.stats || {}, null, 2) }}</pre>

    <div class="row" style="margin-top: 12px">
      <router-link :to="`/projects/${projectId}/scans/${scanId}/findings`">
        <button>Все находки скана</button>
      </router-link>
      <button class="ghost" :disabled="downloading" @click="download">
        {{ downloading ? 'Скачивание…' : 'Скачать отчёт из S3' }}
      </button>
      <span v-if="downloaded" class="muted small">Сохранён файл {{ downloaded }}</span>
      <span class="muted small">Отчёт отдаётся потоково, без загрузки в память портала.</span>
    </div>
  </section>
</template>
