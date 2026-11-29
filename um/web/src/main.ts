import { createApp } from 'vue'
import { createPinia } from 'pinia'
import App from './App.vue'
import router from './router'
import { setAuthFailureHandler } from './api/http'
import { queryClient } from './api/query'
import { useAuthStore } from './stores/auth'
import { useUiStore } from './stores/ui'
import './assets/main.css'

const app = createApp(App)
const pinia = createPinia()
app.use(pinia)

const auth = useAuthStore(pinia)
const ui = useUiStore(pinia)
ui.initTheme()

// Any authenticated request that hits 401/419/edge redirect clears memory state
// and lands on the expired page instead of leaving a stale UI behind. The
// monitoring query cache is hard-reset too: no cross-session/event data may
// survive an authentication failure.
setAuthFailureHandler((error) => {
  auth.markSessionExpired(error)
  queryClient.resetScope()
  ui.resetSessionContext()
  if (router.currentRoute.value.name !== 'session-expired') {
    void router.replace({ name: 'session-expired' })
  }
})

app.use(router)
app.mount('#app')
