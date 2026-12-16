<script setup>
import { onMounted, ref, watch } from 'vue'
import { useRouter } from 'vue-router'
import { api, formatDate } from '../lib/api'

const props = defineProps({
  projectId: { type: String, required: true },
  scanId: { type: String, default: '' },
})
const router = useRouter()

const findings = ref([])
const cursor = ref('')
const loading = ref(false)
const error = ref('')

const empty = () => ({
  scan_id: '', context: '', tool: '', kind: '', severity: '', cwe: '',
  vulnerability_id: '', rule_id: '', path: '', package_name: '', package_version: '',
  q: '', sort: 'detected_at_desc', limit: 20,
})
const filters = ref(empty())

const sorts = [
  ['detected_at_desc', 'обнаружены: сначала новые'],
  ['detected_at_asc', 'обнаружены: сначала старые'],
  ['severity_desc', 'серьёзность: сначала критичные'],
  ['severity_asc', 'серьёзность: сначала низкие'],
]

function severityClass(severity) {
  return `pill-${severity || 'unknown'}`
}

async function load(reset = true) {
  loading.value = true
  error.value = ''
  try {
    const page = await api.findings(props.projectId, {
      ...filters.value,
      scan_id: props.scanId,
      cursor: reset ? '' : cursor.value,
    })
    findings.value = reset ? page.items : [...findings.value, ...page.items]
    cursor.value = page.next_cursor || ''
  } catch (err) {
    error.value = err.message
  } finally {
    loading.value = false
  }
}

function reset() {
  filters.value = empty()
  load(true)
}

onMounted(() => load(true))
watch(() => props.scanId, () => load(true))
</script>

<template>
  <section class="card">
    <h3>{{ scanId ? 'Находки скана' : 'Находки' }}</h3>
    <div v-if="scanId" class="crumbs" style="margin-bottom: 8px">
      скан <router-link :to="`/projects/${projectId}/scans/${scanId}`" class="mono">{{ scanId }}</router-link>
      · <router-link :to="`/projects/${projectId}/findings`">все находки проекта</router-link>
    </div>
    <p class="muted small">
      Серверная фильтрация, сортировка и пагинация: браузер получает только выбранную страницу,
      а не весь проект. При открытии из скана выборка ограничена этим прогоном.
    </p>

    <div class="row" style="margin-bottom: 12px">
      <div class="field">
        <label>Серьёзность</label>
        <select v-model="filters.severity">
          <option value="">любая</option>
          <option>critical</option><option>high</option><option>medium</option>
          <option>low</option><option>info</option><option>unknown</option>
        </select>
      </div>
      <div class="field">
        <label>Тип анализа</label>
        <select v-model="filters.kind">
          <option value="">любой</option>
          <option>sca</option><option>sast</option><option>dast</option>
          <option>secret</option><option>iac</option><option>container</option><option>unknown</option>
        </select>
      </div>
      <div class="field">
        <label>Инструмент</label>
        <input v-model="filters.tool" placeholder="trivy" />
      </div>
      <div class="field">
        <label>Контекст</label>
        <input v-model="filters.context" placeholder="main" />
      </div>
      <div class="field">
        <label>Сортировка</label>
        <select v-model="filters.sort">
          <option v-for="[value, label] in sorts" :key="value" :value="value">{{ label }}</option>
        </select>
      </div>
    </div>

    <div class="row" style="margin-bottom: 12px">
      <div class="field">
        <label>CWE</label>
        <input v-model="filters.cwe" placeholder="CWE-89" />
      </div>
      <div class="field">
        <label>CVE</label>
        <input v-model="filters.vulnerability_id" placeholder="CVE-2020-8203" />
      </div>
      <div class="field">
        <label>Правило</label>
        <input v-model="filters.rule_id" placeholder="rule-7" />
      </div>
      <div class="field">
        <label>Путь к файлу</label>
        <input v-model="filters.path" placeholder="src/app.go" />
      </div>
      <div class="field">
        <label>Пакет</label>
        <input v-model="filters.package_name" placeholder="lodash" />
      </div>
      <div class="field">
        <label>Версия пакета</label>
        <input v-model="filters.package_version" placeholder="4.17.20" />
      </div>
      <div class="field grow">
        <label>Поиск по названию и описанию</label>
        <input v-model="filters.q" placeholder="injection" @keyup.enter="load(true)" />
      </div>
      <div class="field" style="max-width: 110px">
        <label>На странице</label>
        <input v-model.number="filters.limit" type="number" min="1" max="100" />
      </div>
      <button :disabled="loading" @click="load(true)">Применить</button>
      <button class="ghost" :disabled="loading" @click="reset">Сбросить</button>
    </div>

    <p v-if="error" class="alert">{{ error }}</p>

    <table v-if="findings.length">
      <thead>
        <tr><th>Серьёзность</th><th>Название</th><th>Тип</th><th>Инструмент</th>
          <th>CWE</th><th>CVE</th><th>Компонент</th><th>Обнаружена</th><th>Кластер</th></tr>
      </thead>
      <tbody>
        <tr v-for="finding in findings" :key="finding.id"
          @click="router.push(`/projects/${projectId}/findings/${finding.id}`)">
          <td><span class="pill" :class="severityClass(finding.severity)">{{ finding.severity }}</span></td>
          <td>{{ finding.title }}<div class="muted small">{{ finding.description }}</div></td>
          <td>{{ finding.kind }}</td>
          <td>{{ finding.tool }}<div class="muted small">{{ finding.tool_version }}</div></td>
          <td class="mono small">{{ (finding.cwe || []).join(', ') || '—' }}</td>
          <td class="mono small">
            <router-link v-if="finding.vulnerability"
              :to="`/projects/${projectId}/vulnerabilities/${encodeURIComponent(finding.vulnerability.value)}`"
              @click.stop>{{ finding.vulnerability.value }}</router-link>
            <span v-else>—</span>
          </td>
          <td class="small">{{ finding.component ? `${finding.component.name}@${finding.component.version}` : '—' }}</td>
          <td class="small">{{ formatDate(finding.detected_at) }}</td>
          <td>
            <router-link v-if="finding.cluster_id" :to="`/projects/${projectId}/clusters/${finding.cluster_id}`"
              @click.stop class="mono small">кластер</router-link>
            <span v-else class="muted small">—</span>
          </td>
        </tr>
      </tbody>
    </table>
    <p v-else-if="!loading" class="muted">Ничего не найдено под этими фильтрами.</p>

    <div class="row" v-if="cursor">
      <button class="ghost" :disabled="loading" @click="load(false)">Загрузить ещё</button>
    </div>
  </section>
</template>
