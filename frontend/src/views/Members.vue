<script setup>
import { onMounted, ref } from 'vue'
import { api, formatDate } from '../lib/api'

const props = defineProps({ projectId: { type: String, required: true }, project: { type: Object, required: true } })

const members = ref([])
const cursor = ref('')
const loading = ref(false)
const error = ref('')
const email = ref('')
const adding = ref(false)

async function load(reset = true) {
  loading.value = true
  error.value = ''
  try {
    const page = await api.members(props.projectId, { limit: 50, cursor: reset ? '' : cursor.value })
    members.value = reset ? page.items : [...members.value, ...page.items]
    cursor.value = page.next_cursor || ''
  } catch (err) {
    error.value = err.message
  } finally {
    loading.value = false
  }
}

async function add() {
  adding.value = true
  error.value = ''
  try {
    await api.addMember(props.projectId, email.value.trim())
    email.value = ''
    await load(true)
  } catch (err) {
    error.value = err.message
  } finally {
    adding.value = false
  }
}

async function toggleUpload(member) {
  error.value = ''
  try {
    await api.setMemberUpload(props.projectId, member.user.id, !member.can_upload_reports)
    await load(true)
  } catch (err) {
    error.value = err.message
  }
}

async function remove(member) {
  if (!window.confirm(`Удалить ${member.user.email} из проекта?`)) return
  error.value = ''
  try {
    await api.removeMember(props.projectId, member.user.id)
    await load(true)
  } catch (err) {
    error.value = err.message
  }
}

onMounted(() => load(true))
</script>

<template>
  <section class="card">
    <h3>Участники</h3>
    <p class="muted small">
      Владелец добавляет в проект уже существующих пользователей по точному email и выдаёт
      право загрузки отчётов. Владелец может загружать всегда; участнику право выдаётся отдельно.
      Владельца удалить нельзя.
    </p>

    <p v-if="error" class="alert">{{ error }}</p>

    <table v-if="members.length">
      <thead><tr><th>Пользователь</th><th>Email</th><th>Роль</th><th>Загрузка отчётов</th><th>Добавлен</th><th v-if="project.role === 'owner'"></th></tr></thead>
      <tbody>
        <tr class="plain" v-for="member in members" :key="member.user.id">
          <td>{{ member.user.name }}</td>
          <td class="mono small">{{ member.user.email }}</td>
          <td><span class="pill" :class="member.role === 'owner' ? 'pill-ok' : 'pill-muted'">{{ member.role }}</span></td>
          <td>
            <span class="pill" :class="member.can_upload_reports ? 'pill-ok' : 'pill-muted'">
              {{ member.can_upload_reports ? 'разрешена' : 'запрещена' }}
            </span>
            <button v-if="project.role === 'owner' && member.role !== 'owner'" class="ghost"
              style="margin-left: 8px; padding: 2px 8px; font-size: 12px" @click="toggleUpload(member)">
              {{ member.can_upload_reports ? 'запретить' : 'разрешить' }}
            </button>
          </td>
          <td class="small">{{ formatDate(member.added_at) }}</td>
          <td v-if="project.role === 'owner'">
            <button v-if="member.role !== 'owner'" class="danger" @click="remove(member)">Удалить</button>
          </td>
        </tr>
      </tbody>
    </table>
    <p v-else-if="!loading" class="muted">Участников нет.</p>

    <div class="row" v-if="cursor">
      <button class="ghost" :disabled="loading" @click="load(false)">Загрузить ещё</button>
    </div>

    <div class="row" v-if="project.role === 'owner'" style="margin-top: 16px">
      <div class="field grow">
        <label>Email существующего пользователя</label>
        <input v-model="email" placeholder="member@example.test" @keyup.enter="add" />
      </div>
      <button :disabled="adding || !email" @click="add">Добавить участника</button>
    </div>
  </section>
</template>
