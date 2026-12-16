<script setup>
import { onMounted, ref } from 'vue'
import { api, formatDate } from '../lib/api'

const props = defineProps({ projectId: { type: String, required: true }, findingId: { type: String, required: true } })

const finding = ref(null)
const error = ref('')
const raw = ref('')
const rawOpen = ref(false)
const rawLoading = ref(false)

async function load() {
  error.value = ''
  try {
    finding.value = await api.finding(props.projectId, props.findingId)
  } catch (err) {
    error.value = err.message
  }
}

async function toggleRaw() {
  if (rawOpen.value) {
    rawOpen.value = false
    return
  }
  rawLoading.value = true
  error.value = ''
  try {
    raw.value = await api.findingRaw(props.projectId, props.findingId)
    rawOpen.value = true
  } catch (err) {
    error.value = err.message
  } finally {
    rawLoading.value = false
  }
}

onMounted(load)
</script>

<template>
  <div class="crumbs">
    <router-link to="/projects">Проекты</router-link> /
    <router-link :to="`/projects/${projectId}/findings`">{{ projectId }}</router-link> /
    находка {{ findingId }}
  </div>

  <p v-if="error" class="alert">{{ error }}</p>

  <section class="card" v-if="finding">
    <h2>{{ finding.title }}</h2>
    <p class="muted">{{ finding.description }}</p>

    <div class="kv">
      <template v-for="row in [
        ['Серьёзность', `${finding.severity} (${finding.severity_raw || 'без исходной'})`],
        ['Тип анализа', finding.kind],
        ['Инструмент', `${finding.tool} ${finding.tool_version || ''}`],
        ['Версия алгоритма', finding.algo_version || '—'],
        ['Скан', finding.scan_id],
        ['Идентификатор у инструмента', finding.tool_finding_id || '—'],
        ['Правило', finding.rule_id || '—'],
        ['CWE', (finding.cwe || []).join(', ') || '—'],
        ['CVE', finding.vulnerability ? `${finding.vulnerability.source}: ${finding.vulnerability.value}` : '—'],
        ['Компонент', finding.component
          ? `${finding.component.purl} (${finding.component.type}/${finding.component.namespace}${finding.component.name}@${finding.component.version})`
          : '—'],
        ['Обнаружена', formatDate(finding.detected_at)],
      ]" :key="row[0]">
        <dt>{{ row[0] }}</dt><dd>{{ row[1] }}</dd>
      </template>
    </div>

    <h3 style="margin-top: 18px">Оценки CVSS</h3>
    <table v-if="finding.ratings && finding.ratings.length">
      <thead><tr><th>Источник</th><th>Схема</th><th>Версия</th><th>Оценка</th><th>Вектор</th></tr></thead>
      <tbody>
        <tr class="plain" v-for="(rating, index) in finding.ratings" :key="index">
          <td>{{ rating.source }}</td><td>{{ rating.scheme }}</td><td>{{ rating.version }}</td>
          <td><strong>{{ rating.score }}</strong></td>
          <td class="mono small">{{ rating.vector || '—' }}</td>
        </tr>
      </tbody>
    </table>
    <p v-else class="muted small">Оценок нет.</p>

    <h3 style="margin-top: 18px">Расположение</h3>
    <pre class="mono">{{ JSON.stringify(finding.location || {}, null, 2) }}</pre>

    <h3 style="margin-top: 18px">Обогащение</h3>
    <p class="muted small">
      Записи каталогов, сопоставленные с находкой. Показана последняя версия на источник —
      та же, что видит конвейер при расчёте риска.
    </p>
    <div v-if="finding.enrichments && finding.enrichments.length">
      <div v-for="enrichment in finding.enrichments" :key="enrichment.source" class="enrichment">
        <div class="row" style="align-items: baseline; margin-bottom: 8px">
          <span class="pill pill-ok">{{ enrichment.source }}</span>
          <span class="muted small">версия каталога {{ enrichment.source_version }}</span>
          <span class="muted small">· искали по <span class="mono">{{ enrichment.lookup_id }}</span></span>
          <span class="muted small">· {{ formatDate(enrichment.observed_at) }}</span>
        </div>
        <table v-if="enrichment.matches.length">
          <thead><tr><th>Запись</th><th>Название</th><th>Серьёзность</th><th>CVE</th><th>CVSS</th></tr></thead>
          <tbody>
            <tr class="plain" v-for="match in enrichment.matches" :key="match.id">
              <td class="mono small">{{ match.id }}</td>
              <td>{{ match.title || '—' }}</td>
              <td>
                <span v-if="match.severity" class="pill" :class="`pill-${match.severity}`">{{ match.severity }}</span>
                <span v-else class="muted">—</span>
              </td>
              <td class="mono small">{{ (match.cves || []).join(', ') || '—' }}</td>
              <td class="small">
                <span v-for="(vector, index) in match.cvss || []" :key="index">
                  <strong>{{ vector.score || '—' }}</strong>
                  <span class="mono small muted"> {{ vector.vector || '' }}</span>
                </span>
                <span v-if="!match.cvss || !match.cvss.length" class="muted">—</span>
              </td>
            </tr>
          </tbody>
        </table>
        <p v-else class="muted small">Совпадений в каталоге нет.</p>
      </div>
    </div>
    <p v-else class="muted small">Обогащения ещё нет.</p>

    <h3 style="margin-top: 18px">Диагностика обработки</h3>
    <pre class="mono">{{ JSON.stringify(finding.diagnostics || [], null, 2) }}</pre>

    <div class="row" style="margin-top: 12px">
      <button class="ghost" :disabled="rawLoading" @click="toggleRaw">
        {{ rawOpen ? 'Скрыть исходный JSON' : (rawLoading ? 'Загрузка…' : 'Показать исходный JSON сканера') }}
      </button>
      <router-link :to="`/projects/${projectId}/scans/${finding.scan_id}/findings`">
        <button class="ghost">Все находки этого скана</button>
      </router-link>
      <router-link v-if="finding.vulnerability"
        :to="`/projects/${projectId}/vulnerabilities/${encodeURIComponent(finding.vulnerability.value)}`">
        <button>Все находки с {{ finding.vulnerability.value }}</button>
      </router-link>
      <router-link v-if="finding.cluster_id" :to="`/projects/${projectId}/clusters/${finding.cluster_id}`">
        <button>Кластер и связанные находки</button>
      </router-link>
    </div>

    <template v-if="rawOpen">
      <h3 style="margin-top: 18px">Исходная запись находки</h3>
      <p class="muted small">То, что сохранил normalize — как есть, без преобразований.</p>
      <pre class="mono">{{ JSON.stringify(raw, null, 2) }}</pre>
    </template>
  </section>
</template>
