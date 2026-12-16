<script setup>
import { onMounted, ref, watch } from 'vue'
import { useRoute } from 'vue-router'
import { api } from '../lib/api'

const props = defineProps({ projectId: { type: String, required: true } })
const route = useRoute()

const project = ref(null)
const error = ref('')

async function load() {
  error.value = ''
  try {
    project.value = await api.project(props.projectId)
  } catch (err) {
    error.value = err.message
  }
}

onMounted(load)
watch(() => route.params.projectId, load)
</script>

<template>
  <div class="crumbs">
    <router-link to="/projects">Проекты</router-link> / {{ projectId }}
  </div>

  <p v-if="error" class="alert">{{ error }}</p>

  <section class="card" v-if="project">
    <h2>{{ project.name }}</h2>
    <div class="kv">
      <template v-for="row in [
        ['ID', project.id],
        ['Описание', project.description || '—'],
        ['Владелец', `${project.owner.name} <${project.owner.email}>`],
        ['Ваша роль', project.role],
        ['Создан', new Date(project.created_at).toLocaleString('ru-RU')],
      ]" :key="row[0]">
        <dt>{{ row[0] }}</dt><dd>{{ row[1] }}</dd>
      </template>
    </div>
  </section>

  <div class="tabs">
    <router-link class="tab" :class="{ active: route.path.endsWith('/scans') }"
      :to="`/projects/${projectId}/scans`">Сканы</router-link>
    <router-link class="tab" :class="{ active: route.path.endsWith('/findings') }"
      :to="`/projects/${projectId}/findings`">Находки</router-link>
    <router-link class="tab" :class="{ active: route.path.endsWith('/members') }"
      :to="`/projects/${projectId}/members`">Участники</router-link>
    <router-link class="tab" :class="{ active: route.path.endsWith('/upload') }"
      :to="`/projects/${projectId}/upload`">Отправить отчёт</router-link>
  </div>

  <router-view v-if="project" :project-id="projectId" :project="project" />
</template>
