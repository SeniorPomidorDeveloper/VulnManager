let csrfToken = ''

export function setCSRFToken(token) {
  csrfToken = token || ''
}

export function getCSRFToken() {
  return csrfToken
}

export class ApiError extends Error {
  constructor(status, problem) {
    super(problem?.detail || problem?.title || `HTTP ${status}`)
    this.status = status
    this.problem = problem || {}
  }
}

async function parseProblem(response) {
  const type = response.headers.get('content-type') || ''
  if (!type.includes('json')) return { title: response.statusText }
  try {
    return await response.json()
  } catch {
    return { title: response.statusText }
  }
}

export async function request(path, { method = 'GET', body, raw = false } = {}) {
  const headers = {}
  if (body !== undefined) headers['Content-Type'] = 'application/json'
  if (csrfToken && method !== 'GET') headers['X-CSRF-Token'] = csrfToken

  const response = await fetch(`/api/v1${path}`, {
    method,
    headers,
    credentials: 'same-origin',
    body: body === undefined ? undefined : JSON.stringify(body),
  })

  if (!response.ok) throw new ApiError(response.status, await parseProblem(response))
  if (raw) return response
  if (response.status === 204) return null
  return response.json()
}

export const api = {
  me: () => request('/me'),
  loginUrl: '/api/v1/session/login',
  logout: () => request('/session/logout', { method: 'POST' }),

  projects: (params) => request(`/projects${query(params)}`),
  project: (id) => request(`/projects/${encodeURIComponent(id)}`),
  createProject: (payload) => request('/projects', { method: 'POST', body: payload }),

  members: (id, params) => request(`/projects/${encodeURIComponent(id)}/members${query(params)}`),
  addMember: (id, email) => request(`/projects/${encodeURIComponent(id)}/members`, { method: 'POST', body: { email } }),
  setMemberUpload: (id, userId, allowed) =>
    request(`/projects/${encodeURIComponent(id)}/members/${userId}`, {
      method: 'PATCH',
      body: { can_upload_reports: allowed },
    }),
  removeMember: (id, userId) =>
    request(`/projects/${encodeURIComponent(id)}/members/${userId}`, { method: 'DELETE' }),

  scans: (id, params) => request(`/projects/${encodeURIComponent(id)}/scans${query(params)}`),
  scan: (id, scanId) => request(`/projects/${encodeURIComponent(id)}/scans/${scanId}`),
  scanReport: (id, scanId) =>
    request(`/projects/${encodeURIComponent(id)}/scans/${scanId}/report`, { raw: true }),

  findings: (id, params) => request(`/projects/${encodeURIComponent(id)}/findings${query(params)}`),
  finding: (id, findingId) => request(`/projects/${encodeURIComponent(id)}/findings/${findingId}`),
  findingRaw: (id, findingId) =>
    request(`/projects/${encodeURIComponent(id)}/findings/${findingId}/raw`),

  cluster: (id, clusterId, params) =>
    request(`/projects/${encodeURIComponent(id)}/clusters/${clusterId}${query(params)}`),
}

function query(params) {
  const search = new URLSearchParams()
  for (const [key, value] of Object.entries(params || {})) {
    if (value !== undefined && value !== null && value !== '') search.set(key, value)
  }
  const encoded = search.toString()
  return encoded ? `?${encoded}` : ''
}

export function formatDate(value) {
  if (!value) return '—'
  return new Date(value).toLocaleString('ru-RU', { dateStyle: 'short', timeStyle: 'medium' })
}

export function saveBlob(response, fallbackName) {
  const disposition = response.headers.get('content-disposition') || ''
  const match = disposition.match(/filename="?([^";]+)"?/)
  const name = match ? match[1] : fallbackName
  return response.blob().then((blob) => {
    const url = URL.createObjectURL(blob)
    const link = document.createElement('a')
    link.href = url
    link.download = name
    link.click()
    URL.revokeObjectURL(url)
    return name
  })
}
