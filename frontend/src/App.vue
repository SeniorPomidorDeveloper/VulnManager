<script setup>
import { onMounted, ref } from 'vue'
import { useRouter } from 'vue-router'
import { api, setCSRFToken } from './lib/api'

const router = useRouter()
const user = ref(null)
const loading = ref(true)
const error = ref('')

async function loadUser() {
  loading.value = true
  error.value = ''
  try {
    user.value = await api.me()
    setCSRFToken(user.value.csrf_token)
  } catch (err) {
    if (err.status === 401) {
      user.value = null
    } else {
      error.value = err.message
    }
  } finally {
    loading.value = false
  }
}

function login() {
  window.location.href = api.loginUrl
}

async function logout() {
  try {
    await api.logout()
  } catch (err) {
    error.value = err.message
  }
  user.value = null
  setCSRFToken('')
  router.push('/projects')
  loadUser()
}

onMounted(loadUser)

defineExpose({ loadUser })
</script>

<template>
  <header class="topbar">
    <div class="brand" @click="router.push('/projects')">
      <span class="logo">VM</span>
      <div>
        <div class="brand-title">VulnManager portal</div>
      </div>
    </div>
    <div class="user" v-if="user">
      <div class="user-name">{{ user.name }}</div>
      <div class="user-email">{{ user.email }}</div>
      <span class="pill" :class="user.can_create_projects ? 'pill-ok' : 'pill-muted'">
        {{ user.can_create_projects ? 'может создавать проекты' : 'без права создания' }}
      </span>
      <button class="ghost" @click="logout">Выйти</button>
    </div>
  </header>

  <p v-if="error" class="alert">{{ error }}</p>

  <main class="page">
    <div v-if="loading" class="muted">Загрузка…</div>
    <div v-else-if="!user" class="card login-card">
      <h2>Требуется вход</h2>
      <button @click="login">Войти через Keycloak</button>

    </div>
    <router-view v-else :user="user" />
  </main>
</template>
