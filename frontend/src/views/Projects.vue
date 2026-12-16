<script setup>
import { onMounted, ref } from 'vue'
import { useRouter } from 'vue-router'
import { api } from '../lib/api'

const props = defineProps({ user: { type: Object, required: true } })
const router = useRouter()

const projects = ref([])
const cursor = ref('')
const limit = ref(20)
const loading = ref(false)
const error = ref('')
const creating = ref(false)
const form = ref({ id: '', name: '', description: '' })

async function load(reset = false) {
  loading.value = true
  error.value = ''
  try {
    const page = await api.projects({ limit: limit.value, cursor: reset ? '' : cursor.value })
    projects.value = reset ? page.items : [...projects.value, ...page.items]
    cursor.value = page.next_cursor || ''
  } catch (err) {
    error.value = err.message
  } finally {
    loading.value = false
  }
}

async function create() {
  error.value = ''
  creating.value = true
  try {
    const project = await api.createProject({
      id: form.value.id.trim(),
      name: form.value.name.trim(),
      description: form.value.description.trim() || undefined,
    })
    form.value = { id: '', name: '', description: '' }
    await load(true)
    router.push(`/projects/${project.id}/members`)
  } catch (err) {
    error.value = err.message
  } finally {
    creating.value = false
  }
}

onMounted(() => load(true))
</script>

<template>
  <section class="card">
    <h2>Проекты</h2>
    <p class="muted small">
      Список доступных проектов. Владелец видит свои проекты, участник — проекты, куда его добавили.
    </p>

    <p v-if="error" class="alert">{{ error }}</p>

    <table v-if="projects.length">
      <thead>
        <tr><th>ID</th><th>Название</th><th>Владелец</th><th>Роль</th><th>Создан</th></tr>
      </thead>
      <tbody>
        <tr v-for="project in projects" :key="project.id" @click="router.push(`/projects/${project.id}/scans`)">
          <td class="mono">{{ project.id }}</td>
          <td>{{ project.name }}<div class="muted small">{{ project.description }}</div></td>
          <td>{{ project.owner.name }}<div class="muted small">{{ project.owner.email }}</div></td>
          <td><span class="pill" :class="project.role === 'owner' ? 'pill-ok' : 'pill-muted'">{{ project.role }}</span></td>
          <td class="small">{{ new Date(project.created_at).toLocaleDateString('ru-RU') }}</td>
        </tr>
      </tbody>
    </table>
    <p v-else-if="!loading" class="muted">Проектов пока нет.</p>

    <div class="row" v-if="cursor">
      <button class="ghost" :disabled="loading" @click="load(false)">Загрузить ещё</button>
    </div>
  </section>

  <section class="card" v-if="props.user.can_create_projects">
    <h3>Создать проект</h3>
    <p class="muted small">
      Создание доступно пользователю с полномочием. Проект регистрируется в модели <span class="mono">product</span>,
      поэтому отчёты попадают в его область.
    </p>
    <div class="row">
      <div class="field">
        <label>ID проекта</label>
        <input v-model="form.id" placeholder="shop" />
      </div>
      <div class="field">
        <label>Название</label>
        <input v-model="form.name" placeholder="Магазин" />
      </div>
      <div class="field grow">
        <label>Описание</label>
        <input v-model="form.description" placeholder="необязательно" />
      </div>
      <button :disabled="creating || !form.id || !form.name" @click="create">Создать</button>
    </div>
  </section>
  <p v-else class="muted small">
    Создание проектов недоступно: у пользователя нет полномочия <span class="mono">can_create_projects</span>.
  </p>
</template>
