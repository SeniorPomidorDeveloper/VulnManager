import { createRouter, createWebHashHistory } from 'vue-router'

import Projects from './views/Projects.vue'
import Project from './views/Project.vue'
import Findings from './views/Findings.vue'
import Finding from './views/Finding.vue'
import Scans from './views/Scans.vue'
import Scan from './views/Scan.vue'
import Members from './views/Members.vue'
import Cluster from './views/Cluster.vue'
import Vulnerability from './views/Vulnerability.vue'
import Upload from './views/Upload.vue'

export default createRouter({
  history: createWebHashHistory(),
  routes: [
    { path: '/', redirect: '/projects' },
    { path: '/projects', component: Projects },
    { path: '/projects/:projectId', component: Project, props: true,
      children: [
        { path: '', redirect: (to) => `/projects/${to.params.projectId}/scans` },
        { path: 'scans', component: Scans, props: true },
        { path: 'findings', component: Findings, props: true },
        { path: 'members', component: Members, props: true },
        { path: 'upload', component: Upload, props: true },
      ] },
    { path: '/projects/:projectId/scans/:scanId', component: Scan, props: true },
    { path: '/projects/:projectId/scans/:scanId/findings', component: Findings, props: true },
    { path: '/projects/:projectId/findings/:findingId', component: Finding, props: true },
    { path: '/projects/:projectId/clusters/:clusterId', component: Cluster, props: true },
    { path: '/projects/:projectId/vulnerabilities/:vulnerabilityId', component: Vulnerability, props: true },
  ],
})
