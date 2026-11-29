/**
 * UM-D unified monitoring console — real-browser acceptance.
 *
 * Drives the real built Vue bundle against the real center Web handler, real
 * SQLite store and the lab's contract-shaped monitoring fixtures. It covers the
 * operator flows that unit tests cannot: global event/time scope, linked uPlot
 * charts, the Windows wall, logical A/B topology, the derived timeline, the
 * management read/write surfaces and server-side RBAC on monitoring routes.
 *
 * Determinism: the harness clock is global, so this file shares the single
 * Playwright worker with `auth.spec.ts` and advances the clock only through the
 * lab helpers. This file creates its own viewer account and never assumes the
 * previous spec's accounts.
 */

import { expect, test, type Browser, type Page } from '@playwright/test'
import {
  BASE_URL,
  E2E_ADMIN_PASSWORD,
  E2E_ADMIN_USER,
  b4Call,
  browserFetch,
  closeLabSession,
  completeFirstTimeTotpSetup,
  csrfToken,
  expectDashboard,
  labState,
  logoutUi,
  newLabSession,
  passwordLogin,
  screenshot,
  webUsersCall,
  type LabSession,
  type LabState,
} from './lab'

let state: LabState
let adminSession: LabSession
let adminPage: Page

test.describe.configure({ mode: 'serial' })

test.beforeAll(async ({ browser }) => {
  if (!BASE_URL || !E2E_ADMIN_USER || !E2E_ADMIN_PASSWORD) {
    throw new Error('UM_C_E2E_* environment is required for the monitoring lab')
  }
  adminSession = await newLabSession(browser)
  adminPage = adminSession.page
  state = await labState(adminPage)
  // auth.spec enrols both the e2e-admin and the owner authenticator. The harness
  // seeds a third platform_admin reserved for this suite, so the first login here
  // is always the deterministic forced-TOTP-setup flow.
  await closeLabSession(adminSession)
  adminSession = await newLabSession(browser)
  adminPage = adminSession.page
  const monitorAccount = state.monitor_platform_admin
  expect(await passwordLogin(adminPage, monitorAccount.username, monitorAccount.password)).toBe('setup')
  await completeFirstTimeTotpSetup(adminPage)
  await expectDashboard(adminPage)
})

test.afterAll(async () => {
  if (adminSession) await closeLabSession(adminSession)
})

test('overview renders honest monitoring aggregates from the frozen contracts', async () => {
  await expect(adminPage.getByRole('heading', { name: '事件总览' })).toBeVisible()
  const totalKpi = adminPage.locator('.kpi').filter({ hasText: '节点总数' })
  await expect(totalKpi.locator('.kpi__value')).toHaveText('6', { timeout: 20_000 })
  await expect(totalKpi.locator('.kpi__hint')).toContainText('Linux 3')
  await expect(totalKpi.locator('.kpi__hint')).toContainText('Windows 3')

  const servicesPanel = adminPage.locator('.panel').filter({ hasText: '服务与协议观测' })
  await expect(servicesPanel.getByText('sing-box').first()).toBeVisible()
  await expect(servicesPanel.getByText('reality', { exact: true })).toBeVisible()

  const sourcesPanel = adminPage.locator('.panel').filter({ hasText: '数据来源可用性' })
  const systemRow = sourcesPanel.locator('tbody tr').filter({ hasText: 'system' }).first()
  await expect(systemRow).toContainText('4')

  const windowsPanel = adminPage.locator('.panel').filter({ hasText: 'Windows 终端路由' })
  await expect(windowsPanel.getByText('选中路由（selection）')).toBeVisible()
  await expect(windowsPanel.getByText('活动连接（active_connections，独立来源）')).toBeVisible()
  await expect(
    windowsPanel.locator('.chip').filter({ hasText: '选择/活动不一致' }).first(),
  ).toContainText('1')

  await expect(adminPage.locator('.panel').filter({ hasText: '最近事件' }).first()).toContainText('协议中断')
  await screenshot(adminPage, 'um-d-overview')
})

test('global event switch changes scope and shows the empty state honestly', async () => {
  const switcher = adminPage.locator('.event-switcher select')
  await switcher.selectOption(state.events.b.id)
  await expect(adminPage.locator('.kpi').filter({ hasText: '节点总数' }).locator('.kpi__value')).toHaveText('0')
  await expect(adminPage.locator('.panel').filter({ hasText: '事件信息' })).toContainText(state.events.b.id)
  await switcher.selectOption(state.events.a.id)
  await expect(adminPage.locator('.kpi').filter({ hasText: '节点总数' }).locator('.kpi__value')).toHaveText('6')
})

test('time preset, custom range, UTC toggle and manual refresh work', async () => {
  await expect(adminPage.locator('.time-range__presets .chip')).toHaveCount(7)
  await adminPage.getByRole('button', { name: '最近 24 小时' }).click()
  await expect(
    adminPage.getByRole('button', { name: '最近 24 小时' }),
  ).toHaveClass(/chip--active/)

  await adminPage.getByRole('button', { name: '自定义' }).click()
  await expect(adminPage.locator('.time-range__custom')).toBeVisible()
  await adminPage.locator('.time-range__custom input').first().fill('2026-01-01T00:00')
  await adminPage.locator('.time-range__custom input').nth(1).fill('2026-01-02T00:00')
  await adminPage.getByRole('button', { name: '应用' }).click()
  await expect(adminPage.locator('.time-range__meta .mono')).toContainText('2026')

  await adminPage.getByRole('button', { name: '本地' }).click()
  await expect(adminPage.getByRole('button', { name: 'UTC' })).toBeVisible()
  await adminPage.getByRole('button', { name: 'UTC' }).click()

  await adminPage.getByRole('button', { name: '最近 6 小时' }).click()
  const refreshed = adminPage.waitForResponse(
    (response) => new URL(response.url()).pathname === '/web/api/monitoring/overview',
    { timeout: 20_000 },
  )
  await adminPage.getByRole('button', { name: /刷新/ }).click()
  expect((await refreshed).status()).toBe(200)
})

test('VPS node inventory and detail charts render bounded data', async () => {
  await adminPage.getByRole('navigation', { name: '主导航' }).getByRole('link', { name: 'VPS 节点' }).click()
  await expect(adminPage).toHaveURL(/\/vps(\?.*)?$/)
  await expect(adminPage.getByRole('heading', { name: 'VPS 节点' })).toBeVisible()
  await expect(adminPage.locator('tbody tr').filter({ hasText: state.monitoring.linux_online })).toHaveCount(1)
  await expect(adminPage.locator('tbody tr').filter({ hasText: state.monitoring.linux_stale })).toHaveCount(1)

  const metricsResponse = adminPage.waitForResponse(
    (response) =>
      new URL(response.url()).pathname === `/web/api/monitoring/nodes/${state.monitoring.linux_online}/metrics`,
    { timeout: 20_000 },
  )
  await adminPage.locator('tbody tr').filter({ hasText: state.monitoring.linux_online }).click()
  await expect(adminPage).toHaveURL(new RegExp(`/vps/${state.monitoring.linux_online}(\\?.*)?$`))
  expect((await metricsResponse).status()).toBe(200)

  await expect(adminPage.getByText('指标历史')).toBeVisible()
  await expect(adminPage.getByText('CPU 使用率（%）')).toBeVisible()
  await expect(adminPage.getByText('网卡吞吐（节点 metrics 采样；字节/秒）')).toBeVisible()
  await expect(adminPage.getByText('已用内存（字节）')).toBeVisible()
  await expect(adminPage.locator('.uplot canvas').first()).toBeVisible()
  expect(await adminPage.locator('.uplot canvas').count()).toBeGreaterThanOrEqual(3)
  const configPanel = adminPage.locator('.panel').filter({ hasText: '配置历史' })
  await expect(configPanel.locator('tbody')).toContainText('v2')
  await screenshot(adminPage, 'um-d-node-detail')
})

test('Windows wall shows the selection/active mismatch and fullscreen mode', async () => {
  await adminPage.getByRole('navigation', { name: '主导航' }).getByRole('link', { name: 'Windows 终端' }).click()
  await expect(adminPage).toHaveURL(/\/windows(\?.*)?$/)
  await expect(adminPage.locator('.wall-tile')).toHaveCount(3)
  await expect(adminPage.locator('.wall-tile.is-mismatch')).toHaveCount(1)

  await adminPage.locator('.wall-tile.is-mismatch').click()
  await expect(adminPage.locator('.drawer')).toBeVisible()
  await expect(adminPage.locator('.drawer')).toContainText('活动连接（六个冻结 token）')
  await adminPage.locator('.drawer').getByRole('button', { name: '关闭' }).first().click()

  await adminPage.getByRole('button', { name: '全屏墙' }).click()
  await expect(adminPage.locator('.fullscreen-wall')).toBeVisible()
  await adminPage.getByRole('button', { name: '退出全屏' }).click()
  await screenshot(adminPage, 'um-d-windows-wall')
})

test('logical A/B topology resolves the mapping version and reports unmapped tokens', async () => {
  await adminPage.getByRole('navigation', { name: '主导航' }).getByRole('link', { name: 'A/B 关联' }).click()
  await expect(adminPage).toHaveURL(/\/topology(\?.*)?$/)
  await expect(adminPage.getByRole('heading', { name: 'A/B 关联' })).toBeVisible()
  const windowsSide = adminPage.locator('.panel').filter({ hasText: '终端侧（Windows）' })
  await expect(windowsSide).toContainText('映射 v2')
  await expect(windowsSide).toContainText('未映射')
  const edgesPanel = adminPage.locator('.panel').filter({ hasText: '逻辑关联边' })
  await expect(edgesPanel.locator('tbody tr')).toHaveCount(2)
  await expect(edgesPanel).toContainText('B · Reality')
  await screenshot(adminPage, 'um-d-topology')
})

test('timeline separates recorded events from derived observation gaps', async () => {
  await adminPage.getByRole('navigation', { name: '主导航' }).getByRole('link', { name: '事件时间线' }).click()
  await expect(adminPage).toHaveURL(/\/timeline(\?.*)?$/)
  await expect(adminPage.getByRole('heading', { name: '事件时间线' })).toBeVisible()
  await adminPage.locator('select[aria-label="按记录/派生过滤"]').selectOption('derived')
  await expect(adminPage.locator('.timeline-item').first()).toBeVisible()
  for (const text of await adminPage.locator('.timeline-item').allInnerTexts()) {
    expect(text).toContain('派生')
  }
  await adminPage.locator('select[aria-label="按记录/派生过滤"]').selectOption('all')
  await expect(adminPage.locator('.timeline-item').filter({ hasText: 'Agent 事件' }).first()).toBeVisible()
  await screenshot(adminPage, 'um-d-timeline')
})

test('management creates a one-time enrollment token and updates node config', async () => {

  await adminPage.getByRole('navigation', { name: '主导航' }).getByRole('link', { name: '事件管理' }).click()
  await expect(adminPage).toHaveURL(/\/manage\/events(\?.*)?$/)
  await expect(adminPage.locator('tbody')).toContainText('E2E Event A')
  await adminPage.getByRole('link', { name: '当前事件的节点与映射' }).click()
  await expect(adminPage).toHaveURL(/\/manage\/events\/.+/)

  await adminPage.getByRole('button', { name: '注册令牌', exact: true }).click()
  await adminPage.getByRole('button', { name: '创建令牌' }).click()
  const tokenDialog = adminPage.getByRole('dialog', { name: '注册令牌（仅显示一次）' })
  await expect(tokenDialog).toBeVisible({ timeout: 20_000 })
  expect((await tokenDialog.locator('textarea').inputValue()).length).toBeGreaterThan(10)
  await tokenDialog.locator('.dialog__footer').getByRole('button', { name: '关闭' }).click()

  await adminPage.getByRole('button', { name: '节点配置', exact: true }).click()
  await adminPage.locator('.filter-bar select').first().selectOption(state.monitoring.linux_online)
  await expect(adminPage.getByText('配置历史')).toBeVisible()
  await adminPage.getByRole('button', { name: /保存配置/ }).click()
  await expect(adminPage.locator('.toast--ok').filter({ hasText: '节点配置已更新' })).toBeVisible()
  await screenshot(adminPage, 'um-d-management')
})

test('alias content renders as inert text (no HTML execution)', async () => {
  let dialogFired = false
  adminPage.on('dialog', async (dialog) => {
    dialogFired = true
    await dialog.dismiss()
  })
  await adminPage.getByRole('navigation', { name: '主导航' }).getByRole('link', { name: '节点与映射' }).click()
  await expect(adminPage).toHaveURL(/\/manage\/events\/.+/)
  await adminPage.getByRole('button', { name: '节点', exact: true }).click()
  const nodeRow = adminPage.locator('tbody tr').filter({ hasText: state.monitoring.linux_online })
  await nodeRow.getByRole('button', { name: '别名' }).click()
  const dialog = adminPage.getByRole('dialog', { name: '设置显示别名' })
  await dialog.locator('input').nth(1).fill('<img src=x onerror=alert(1)>')
  await dialog.getByRole('button', { name: '保存' }).click()
  await expect(adminPage.locator('.toast--ok').filter({ hasText: '别名已保存' })).toBeVisible()
  await adminPage.getByRole('navigation', { name: '主导航' }).getByRole('link', { name: 'VPS 节点' }).click()
  // Manual refresh bypasses the 10s query cache so the new alias is fetched.
  await adminPage.getByRole('button', { name: /刷新/ }).click()
  await expect(
    adminPage.locator('tbody tr').filter({ hasText: '<img src=x onerror=alert(1)>' }),
  ).toHaveCount(1, { timeout: 20_000 })
  expect(dialogFired).toBe(false)
})

test('system status reads health/capacity/audit and verifies the ledger', async () => {
  await adminPage.getByRole('navigation', { name: '主导航' }).getByRole('link', { name: '系统状态' }).click()
  await expect(adminPage).toHaveURL(/\/manage\/system(\?.*)?$/)
  await expect(adminPage.getByText('容量计数').first()).toBeVisible()
  await expect(adminPage.getByText('安全审计').first()).toBeVisible()
  await expect(adminPage.getByText('保留时间线').first()).toBeVisible()
  await adminPage.getByRole('button', { name: '校验账本哈希链' }).click()
  await expect(adminPage.getByText('账本一致').first()).toBeVisible({ timeout: 20_000 })
  await screenshot(adminPage, 'um-d-system')
})

test('CSP stays strict and only same-origin resources are allowed', async () => {
  const csp = await adminPage.evaluate(() => {
    const meta = document.querySelector('meta[http-equiv="Content-Security-Policy"]')
    return meta?.getAttribute('content') ?? ''
  })
  expect(csp).toContain("default-src 'self'")
  expect(csp).toContain("script-src 'self'")
  expect(csp).toContain("connect-src 'self'")
  expect(csp).not.toContain('unsafe-inline')
})

test('theme switch reaches the light palette (screenshot evidence)', async () => {
  await adminPage.getByRole('button', { name: /切换主题/ }).click()
  await adminPage.getByRole('button', { name: /切换主题/ }).click()
  await expect(adminPage.locator('html')).toHaveAttribute('data-theme', 'light')
  await adminPage.getByRole('navigation', { name: '主导航' }).getByRole('link', { name: '事件总览' }).click()
  await expect(adminPage.getByRole('heading', { name: '事件总览' })).toBeVisible()
  await screenshot(adminPage, 'um-d-overview-light')
  await adminPage.getByRole('button', { name: /切换主题/ }).click()
  await expect(adminPage.locator('html')).toHaveAttribute('data-theme', 'dark')
})

test('viewer role is scoped server-side and cannot mutate or read another event', async ({ browser }) => {
  const csrf = await csrfToken(adminPage)
  const viewerUsername = `e2e-viewer-mon-${Date.now()}`
  const created = await webUsersCall(adminPage, 'POST', '/users', {
    csrf,
    body: { username: viewerUsername, role: 'viewer', event_ids: [state.events.a.id] },
  })
  expect(created.status, JSON.stringify(created.body)).toBe(201)
  const body = created.body as Record<string, unknown>
  const oneTimePassword = String(body.initial_password ?? (body.data as Record<string, unknown> | undefined)?.initial_password ?? '')
  expect(oneTimePassword.length).toBeGreaterThan(8)

  const viewerSession = await newLabSession(browser as Browser)
  const viewerPage = viewerSession.page
  expect(await passwordLogin(viewerPage, viewerUsername, oneTimePassword)).toBe('setup')
  await completeFirstTimeTotpSetup(viewerPage)
  await expectDashboard(viewerPage)

  const switcherOptions = await viewerPage.locator('.event-switcher select option').allInnerTexts()
  expect(switcherOptions.some((text) => text.includes('E2E Event A'))).toBe(true)
  expect(switcherOptions.some((text) => text.includes('E2E Event B'))).toBe(false)

  const denied = await browserFetch(viewerPage, `/web/api/monitoring/overview?event_id=${state.events.b.id}`)
  expect(denied.status).toBe(403)
  const allowed = await browserFetch(viewerPage, `/web/api/monitoring/overview?event_id=${state.events.a.id}`)
  expect(allowed.status).toBe(200)

  await viewerPage.goto(`${BASE_URL}/manage/events/${state.events.a.id}`)
  await expect(viewerPage.getByRole('heading', { name: '无权访问' })).toBeVisible({ timeout: 20_000 })
  const viewerCsrf = await csrfToken(viewerPage)
  const forbidden = await webUsersCall(viewerPage, 'POST', '/users', {
    csrf: viewerCsrf,
    body: { username: 'should-not-exist', role: 'viewer', event_ids: [state.events.a.id] },
  })
  expect(forbidden.status).toBe(403)
  await screenshot(viewerPage, 'um-d-viewer-scoped')
  await closeLabSession(viewerSession)
})

test('the lab B4 bearer cannot bypass the browser monitoring plane', async ({ browser }) => {
  // Use an anonymous browser session: with a valid UM-C session the cookie is the
  // authenticated identity, so the bearer-only rejection must be tested without one.
  const anon = await newLabSession(browser as Browser)
  await anon.page.goto(`${BASE_URL}/login`)
  const withoutBearer = await b4Call(anon.page, 'GET', '/events')
  expect(withoutBearer.status).toBe(401)
  const withBearer = await b4Call(anon.page, 'GET', '/events', { bearer: state.b4_local_bearer })
  expect(withBearer.status).toBe(401)
  const monitoring = await browserFetch(anon.page, `/web/api/monitoring/overview?event_id=${state.events.a.id}`)
  expect(monitoring.status).toBe(401)
  await closeLabSession(anon)
})

test('logout clears the monitoring scope and returns to the login page', async () => {
  await logoutUi(adminPage)
  await expect(adminPage).toHaveURL(/\/login$/)
  const anonymous = await browserFetch(adminPage, '/web/api/monitoring/overview?event_id=' + state.events.a.id)
  expect(anonymous.status).toBe(401)
})
