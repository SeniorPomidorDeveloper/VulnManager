<script setup>
import { computed, ref } from 'vue'
import { getCSRFToken } from '../lib/api'

const props = defineProps({ projectId: { type: String, required: true } })

const tool = ref('trivy')
const context = ref('main')
const scanId = ref('')
const file = ref(null)
const sending = ref(false)
const result = ref(null)
const problem = ref(null)

const canSend = computed(() => !!file.value && !!tool.value && !sending.value)

function pick(event) {
  file.value = event.target.files?.[0] || null
  result.value = null
  problem.value = null
}

async function send() {
  sending.value = true
  result.value = null
  problem.value = null

  const search = new URLSearchParams({ tool: tool.value })
  if (context.value) search.set('context', context.value)
  if (scanId.value) search.set('scan_id', scanId.value)

  try {
    const response = await fetch(`/api/v1/projects/${encodeURIComponent(props.projectId)}/reports?${search}`, {
      method: 'POST',
      credentials: 'same-origin',
      headers: {
        'Content-Type': 'application/octet-stream',
        'X-CSRF-Token': getCSRFToken(),
      },
      body: file.value,
    })
    const text = await response.text()
    let body = null
    try {
      body = text ? JSON.parse(text) : null
    } catch {
      body = { raw: text }
    }
    if (response.ok) {
      result.value = { status: response.status, body }
      file.value = null
    } else {
      problem.value = { status: response.status, body }
    }
  } catch (err) {
    problem.value = { status: 0, body: { title: 'Сеть недоступна', detail: String(err) } }
  } finally {
    sending.value = false
  }
}

function problemTitle(status) {
  if (status === 403) return 'Нет права загружать отчёты в этом проекте'
  if (status === 401) return 'Сессия недействительна'
  if (status === 413) return 'Отчёт слишком большой'
  if (status === 503) return 'Ingest недоступен'
  return 'Отчёт не принят'
}
</script>

<template>
  <section class="card">
    <h3>Отправить отчёт сканера</h3>
    <p class="muted small">
      Файл уходит в портал, а портал отправляет его в ingest своим сервисным токеном. Пользователю
      токен ingest не нужен: портал проверяет сессию и право на загрузку в проекте. Владелец может
      всегда, участнику право выдаёт владелец на вкладке «Участники»; без права — 403.
    </p>

    <div class="row" style="margin-bottom: 12px">
      <div class="field">
        <label>Инструмент</label>
        <input v-model="tool" placeholder="trivy" />
      </div>
      <div class="field">
        <label>Контекст</label>
        <input v-model="context" placeholder="main" />
      </div>
      <div class="field">
        <label>Идентификатор скана</label>
        <input v-model="scanId" placeholder="необязательно" />
      </div>
    </div>

    <p class="muted small">
      Область в ingest: <span class="mono">{{ projectId }}{{ context ? '/' + context : '' }}</span>
      · сервисный токен знает только портал
    </p>

    <div class="row">
      <div class="field grow">
        <label>Файл отчёта</label>
        <input type="file" @change="pick" />
      </div>
      <button :disabled="!canSend" @click="send">{{ sending ? 'Отправка…' : 'Отправить' }}</button>
    </div>

    <div v-if="result" class="card" style="margin-top: 16px; border-color: var(--ok)">
      <h3 style="margin-top: 0">Отчёт принят ({{ result.status }})</h3>
      <div class="kv">
        <dt>scan_id</dt><dd class="mono">{{ result.body?.scan_id }}</dd>
        <dt>sha256</dt><dd class="mono">{{ result.body?.sha256 }}</dd>
      </div>
      <p class="muted small" style="margin-bottom: 0">
        Повторная отправка того же файла вернёт тот же ответ и не создаст новое задание.
      </p>
      <div class="row" style="margin-top: 12px">
        <router-link :to="`/projects/${projectId}/scans`"><button class="ghost">К списку сканов</button></router-link>
      </div>
    </div>

    <div v-if="problem" class="card" style="margin-top: 16px; border-color: var(--bad)">
      <h3 style="margin-top: 0">{{ problemTitle(problem.status) }} ({{ problem.status }})</h3>
      <p class="muted" style="margin-bottom: 0">{{ problem.body?.detail || problem.body?.title }}</p>
    </div>
  </section>
</template>
