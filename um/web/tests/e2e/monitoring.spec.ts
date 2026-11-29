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
import { mkdir, writeFile } from 'node:fs/promises'
import path from 'node:path'
import {
  ACCESS_TOKEN,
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
  await expect(totalKpi.locator('.kpi__value')).toHaveText('7', { timeout: 20_000 })
  await expect(totalKpi.locator('.kpi__hint')).toContainText('Linux 3')
  await expect(totalKpi.locator('.kpi__hint')).toContainText('Windows 4')

  const servicesPanel = adminPage.locator('.panel').filter({ hasText: '服务与协议观测' })
  await expect(servicesPanel.getByText('sing-box').first()).toBeVisible()
  await expect(servicesPanel.getByText('reality', { exact: true })).toBeVisible()

  const sourcesPanel = adminPage.locator('.panel').filter({ hasText: '数据来源可用性' })
  const systemRow = sourcesPanel.locator('tbody tr').filter({ hasText: 'system' }).first()
  await expect(systemRow.locator('td').nth(1)).not.toHaveText('0')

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
  console.log('[DEBUG] switcher', await switcher.inputValue(), 'selected', state.events.b.id)
  const bOverview = await browserFetch(adminPage, `/web/api/monitoring/overview?event_id=${state.events.b.id}`)
  console.log('[DEBUG] api B', bOverview.status, JSON.stringify(bOverview.body?.nodes))
  await adminPage.waitForTimeout(1000)
  console.log('[DEBUG] url', adminPage.url())
  await expect(adminPage.locator('.kpi').filter({ hasText: '节点总数' }).locator('.kpi__value')).toHaveText('0')
  await expect(adminPage.locator('.panel').filter({ hasText: '事件信息' })).toContainText(state.events.b.id)
  await switcher.selectOption(state.events.a.id)
  await expect(adminPage.locator('.kpi').filter({ hasText: '节点总数' }).locator('.kpi__value')).toHaveText('7')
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

  await expect(adminPage.getByText('节点网卡与系统指标（metrics 采样）')).toBeVisible()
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
  await expect(adminPage.locator('.wall-tile')).toHaveCount(4)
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
  await expect(edgesPanel.locator('tbody tr')).toHaveCount(4)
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

  // The event catalogue is asynchronous; wait for display names to resolve
  // instead of racing the first render (which may still show raw ids/loading).
  await expect
    .poll(
      async () => {
        const texts = await viewerPage.locator('.event-switcher select option').allInnerTexts()
        return texts.some((text) => text.includes('E2E Event A'))
      },
      { timeout: 20_000 },
    )
    .toBe(true)
  const switcherOptions = await viewerPage.locator('.event-switcher select option').allInnerTexts()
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


test('protocol traffic panel renders real rev-7 B/s values, epochs and inbound drilldown', async () => {
  const fixture = state.monitoring
  await adminPage.goto(`${BASE_URL}/vps/${fixture.linux_online}?event=${state.events.a.id}`)
  await expect(adminPage.getByText('协议流量（rev-7 观测，观测下界）')).toBeVisible({ timeout: 20_000 })
  const selectedCard = adminPage.locator('.inbound-card.is-selected')
  await expect(selectedCard).toContainText('Reality · vless-in')
  // Latest reality observation: uplink 2048 B/s, downlink 8192 B/s.
  await expect(selectedCard).toContainText('2.00 KiB/s')
  await expect(selectedCard).toContainText('8.00 KiB/s')
  await expect(selectedCard).toContainText('连接 3')
  await expect(selectedCard).toContainText('累计下界')
  await expect(adminPage.getByText('累计观测下界字节（≥；同一 source epoch 内单调）')).toBeVisible()
  await expect(adminPage.locator('.uplot canvas').first()).toBeVisible()

  // The rendered numbers are exactly what the API returned (B/s, not bits/s).
  const latest = await browserFetch(
    adminPage,
    `/web/api/traffic/latest?event_id=${state.events.a.id}&node_id=${fixture.linux_online}`,
  )
  expect(latest.status).toBe(200)
  const points = latest.body.points as Array<Record<string, unknown>>
  const reality = points.filter((point) => point.kind === 'reality' && point.inbound_tag === fixture.reality_inbound)
  expect(reality.length).toBeGreaterThan(0)
  const newest = reality.reduce((best, point) =>
    Number(point.observed_at) > Number(best.observed_at) ? point : best,
  )
  expect(Number(newest.uplink_observed_rate_bps)).toBe(2048)
  expect(Number(newest.downlink_observed_rate_bps)).toBe(8192)
  expect(String(newest.source_epoch)).toBe(fixture.traffic_epoch_two)
  expect(String(newest.quality)).toBe('lower_bound')

  // Drilldown by inbound: Hysteria2 on the second VPS.
  await adminPage.goto(`${BASE_URL}/vps/${fixture.linux_stale}?event=${state.events.a.id}&inbound=${fixture.hysteria_inbound}`)
  await expect(adminPage.getByText('协议流量（rev-7 观测，观测下界）')).toBeVisible({ timeout: 20_000 })
  const hysteriaCard = adminPage.locator('.inbound-card').filter({ hasText: 'Hysteria2' }).first()
  await expect(hysteriaCard).toContainText('4.00 KiB/s')
  await screenshot(adminPage, 'um-d-protocol-traffic')
})

test('event overview shows traffic coverage and only compatible aggregation', async () => {
  await adminPage.goto(`${BASE_URL}/?event=${state.events.a.id}`)
  const trafficPanel = adminPage.locator('.panel').filter({ hasText: '协议流量（rev-7 观测）' })
  await expect(trafficPanel).toBeVisible({ timeout: 20_000 })
  await expect(trafficPanel).toContainText('有观测的节点')
  await expect(trafficPanel.getByText('可聚合的协议速率（观测下界）')).toBeVisible()
  const aggregateTable = trafficPanel.locator('table').filter({ hasText: '上行 ≥' })
  await expect(aggregateTable).toContainText('Reality')
  await expect(aggregateTable).toContainText('Hysteria2')
  await expect(trafficPanel).toContainText('lower-bound')
  await expect(trafficPanel).toContainText('有观测的节点 2 / 事件节点 7')
  const nodeTable = trafficPanel.locator('table').filter({ hasText: '累计下界' })
  await expect(nodeTable).toContainText(state.monitoring.linux_online)
  await expect(nodeTable.locator('thead')).toContainText('采样窗口')
  const nodeHeaderCells = await nodeTable.locator('thead th').count()
  const nodeBodyCells = await nodeTable.locator('tbody tr').first().locator('td').count()
  expect(nodeHeaderCells).toBe(nodeBodyCells)
  await screenshot(adminPage, 'um-d-overview-traffic')
})

test('historical observation and mapping semantics (T1-T4, no future leak)', async () => {
  const fixture = state.monitoring
  const t1 = fixture.history_t1
  const t2 = fixture.history_t2
  const t3 = fixture.history_t3
  const topologyAt = async (at: number) => {
    const result = await browserFetch(
      adminPage,
      `/web/api/monitoring/topology?event_id=${state.events.a.id}&at=${at}`,
    )
    expect(result.status).toBe(200)
    const windows = result.body.windows as Array<Record<string, unknown>>
    return windows.find((node) => node.node_id === fixture.history_windows) as Record<string, unknown>
  }
  // T1: A-Reality selection, mapping v1, observation exactly at t1.
  const t1Node = await topologyAt(t1)
  expect(t1Node.selected_route).toBe('a_reality')
  expect(Number(t1Node.selection_mapping_version)).toBe(1)
  expect(Number(t1Node.active_connections_mapping_version)).toBe(1)
  expect(Number(t1Node.observation_at)).toBe(t1)
  expect(t1Node.existed_at).toBe(true)
  // T2: B-Hysteria2 selection, mapping v2.
  const t2Node = await topologyAt(t2)
  expect(t2Node.selected_route).toBe('b_hy2')
  expect(Number(t2Node.selection_mapping_version)).toBe(2)
  // T3: selection sampled at t1 (v1), active sampled at t3 (v2).
  const t3Node = await topologyAt(t3)
  expect(Number(t3Node.selection_sampled_at)).toBe(t1)
  expect(Number(t3Node.selection_mapping_version)).toBe(1)
  expect(Number(t3Node.active_connections_sampled_at)).toBe(t3)
  expect(Number(t3Node.active_connections_mapping_version)).toBe(2)
  // No-future-leak: before the first stored observation the node existed but has
  // no observation; current state must not be substituted.
  const before = await topologyAt(t1 - 300)
  expect(before.existed_at).toBe(true)
  expect(before.observation_at).toBeNull()
  expect(before.selection_state).toBe('unavailable')
  expect(Number(before.selection_mapping_version)).toBe(0)
  // Historical node detail uses the historical snapshot (CPU 7.5, not current 12.5).
  const detail = await browserFetch(
    adminPage,
    `/web/api/monitoring/nodes/${fixture.history_linux}?event_id=${state.events.a.id}&at=${t1}`,
  )
  expect(detail.status).toBe(200)
  expect(detail.body.snapshot_is_historical).toBe(true)
  expect(Number(detail.body.observation_at)).toBe(t1)
  expect(Number(detail.body.snapshot.system.cpu_pct)).toBe(7.5)
  // Historical Windows wall observation.
  const wall = await browserFetch(
    adminPage,
    `/web/api/monitoring/windows?event_id=${state.events.a.id}&at=${t1}`,
  )
  expect(wall.status).toBe(200)
  const historyRow = (wall.body.nodes as Array<Record<string, unknown>>).find(
    (node) => node.node_id === fixture.history_windows,
  )
  expect(Number(historyRow?.observation_at)).toBe(t1)
  expect((historyRow?.selection as Record<string, unknown>).route).toBe('a_reality')
})

test('historical UI mode renders as-of observations, never current data', async () => {
  const fixture = state.monitoring
  const t1 = fixture.history_t1
  await adminPage.goto(`${BASE_URL}/windows?event=${state.events.a.id}&from=${t1 - 60}&to=${t1}`)
  await expect(adminPage.getByText(/历史观测时点/)).toBeVisible({ timeout: 20_000 })
  const historyTile = adminPage.locator('.wall-tile').filter({ hasText: fixture.history_windows }).first()
  await expect(historyTile).toContainText('A · Reality')
  await expect(historyTile).toContainText('观测')

  await adminPage.goto(`${BASE_URL}/topology?event=${state.events.a.id}&from=${t1 - 60}&to=${t1}`)
  await expect(adminPage.getByText(/历史时点/).first()).toBeVisible({ timeout: 20_000 })
  await expect(adminPage.locator('.panel').filter({ hasText: '终端侧（Windows）' })).toContainText('selection 映射 v1')
  await expect(adminPage.locator('.panel').filter({ hasText: '终端侧（Windows）' })).toContainText(fixture.history_windows)

  await adminPage.goto(`${BASE_URL}/vps/${fixture.history_linux}?event=${state.events.a.id}&from=${t1 - 60}&to=${t1}`)
  await expect(adminPage.getByText('历史时点快照')).toBeVisible({ timeout: 20_000 })
  await expect(adminPage.locator('.kpi').filter({ hasText: 'CPU' })).toContainText('7.5%')
  // Historical traffic cards use the row at T1 (512 B/s), never the current
  // observation (2 KiB/s).
  await expect(adminPage.getByText('历史模式：以下入站卡片').first()).toBeVisible()
  await expect(adminPage.locator('.inbound-card.is-selected')).toContainText('512 B/s')
  await expect(adminPage.locator('.inbound-card.is-selected')).not.toContainText('2.00 KiB/s')
  // The real producer rate window is surfaced from the history row, not invented.
  await expect(adminPage.locator('.inbound-card.is-selected')).toContainText('窗口 60s')
  // Historical event overview traffic panel is time-bound and labelled.
  await adminPage.goto(`${BASE_URL}/?event=${state.events.a.id}&from=${t1 - 60}&to=${t1}`)
  await expect(adminPage.getByText(/历史截至/).first()).toBeVisible({ timeout: 20_000 })
  const historicalTraffic = adminPage.locator('.panel').filter({ hasText: '协议流量（rev-7 观测）' })
  await expect(historicalTraffic).toContainText('512 B/s')
  await expect(historicalTraffic).not.toContainText('2.00 KiB/s')
  await expect(historicalTraffic).not.toContainText('invalid_step_seconds')
  await expect(historicalTraffic.locator('.alert-error')).toHaveCount(0)
  const historicalNodeTable = historicalTraffic.locator('table').filter({ hasText: '累计下界' })
  await expect(historicalNodeTable.locator('thead')).toContainText('采样窗口')
  expect(await historicalNodeTable.locator('thead th').count()).toBe(
    await historicalNodeTable.locator('tbody tr').first().locator('td').count(),
  )
  await screenshot(adminPage, 'um-d-historical-node')
})

test('late response cannot overwrite the new event scope', async () => {
  const eventA = state.events.a.id
  const eventB = state.events.b.id
  await adminPage.goto(`${BASE_URL}/?event=${eventA}`)
  await expect(adminPage.locator('.kpi').filter({ hasText: '节点总数' }).locator('.kpi__value')).toHaveText('7', {
    timeout: 20_000,
  })

  let releaseA: (() => void) | null = null
  let heldA = false
  await adminPage.route('**/web/api/monitoring/overview*', async (route) => {
    const url = new URL(route.request().url())
    if (url.searchParams.get('event_id') === eventA) {
      heldA = true
      await new Promise<void>((resolve) => {
        releaseA = resolve
      })
    }
    // Preserve the synthetic Cloudflare Access assertion installed by the lab
    // route; a bare continue() would drop it and produce a spurious 401.
    await route.continue({
      headers: { ...route.request().headers(), 'cf-access-jwt-assertion': ACCESS_TOKEN },
    })
  })

  const switcher = adminPage.locator('.event-switcher select')
  // Deterministic A request: disable auto-refresh, then trigger a manual refresh
  // for event A which the route keeps held.
  await adminPage.locator('select[aria-label="自动刷新间隔"]').selectOption('0')
  await adminPage.getByRole('button', { name: /刷新/ }).click()
  await expect.poll(() => heldA, { timeout: 20_000 }).toBe(true)
  await switcher.selectOption(eventB)
  await expect(adminPage.locator('.kpi').filter({ hasText: '节点总数' }).locator('.kpi__value')).toHaveText('0', {
    timeout: 20_000,
  })
  releaseA?.()
  await adminPage.waitForTimeout(500)
  await expect(adminPage.locator('.kpi').filter({ hasText: '节点总数' }).locator('.kpi__value')).toHaveText('0')
  await expect(switcher).toHaveValue(eventB)
  await adminPage.unroute('**/web/api/monitoring/overview*')
  await switcher.selectOption(eventA)
  await expect(adminPage.locator('.kpi').filter({ hasText: '节点总数' }).locator('.kpi__value')).toHaveText('7', {
    timeout: 20_000,
  })
})

test('management lifecycle: archive, purge preview expiry, durable purge, token/node revoke, mapping version', async () => {
  const eventA = state.events.a.id
  const eventB = state.events.b.id
  const csrf = await csrfToken(adminPage)

  // Create + rename through the real UI (D-F4).
  await adminPage.goto(`${BASE_URL}/manage/events`)
  await adminPage.getByRole('button', { name: '新建事件' }).click()
  const createDialog = adminPage.getByRole('dialog', { name: '新建事件' })
  await createDialog.locator('#event-name').fill(`E2E Closure Event ${Date.now()}`)
  await createDialog.getByRole('button', { name: '创建' }).click()
  await expect(adminPage.locator('.toast--ok').filter({ hasText: '事件已创建' })).toBeVisible({ timeout: 20_000 })
  const createdName = `E2E Renamed ${Date.now()}`
  const renameTarget = adminPage.locator('tbody tr').filter({ hasText: eventB })
  await renameTarget.getByRole('button', { name: '重命名' }).click()
  const renameDialog = adminPage.getByRole('dialog', { name: '重命名事件' })
  await renameDialog.locator('#rename-name').fill(createdName)
  await renameDialog.getByRole('button', { name: '保存' }).click()
  await expect(adminPage.locator('.toast--ok').filter({ hasText: '事件已重命名' })).toBeVisible({ timeout: 20_000 })
  await expect(adminPage.locator('tbody')).toContainText(createdName)

  // Archive event B through the UI.
  const eventBRow = adminPage.locator('tbody tr').filter({ hasText: eventB })
  await eventBRow.getByRole('button', { name: '归档' }).click()
  await adminPage.getByRole('dialog', { name: '归档事件' }).getByRole('button', { name: '确认归档' }).click()
  await expect(eventBRow).toContainText('archived', { timeout: 20_000 })

  // Purge preview receipt is short-lived: advance past 5 minutes and confirm
  // that the expired receipt is rejected instead of silently re-issued.
  await eventBRow.getByRole('button', { name: '数据清除' }).click()
  const purgeDialog = adminPage.getByRole('dialog', { name: '数据清除（不可逆）' })
  await expect(purgeDialog).toBeVisible({ timeout: 20_000 })
  await expect(purgeDialog).toContainText('预计删除行数')
  await purgeDialog.getByRole('button', { name: '继续清除' }).click()
  const phraseInput = purgeDialog.locator('#purge-confirm')
  const phrase = (await phraseInput.getAttribute('placeholder')) ?? ''
  expect(phrase.length).toBeGreaterThan(3)
  // An invalid/expired receipt is rejected by the server. The real 5-minute
  // expiry is covered deterministically by
  // internal/management TestPurgeConfirmationExpiryAndPreviewStateChange with an
  // injected clock; the browser lab verifies the rejection surface and the
  // single-use receipt path.
  const invalidReceipt = await b4Call(adminPage, 'POST', `/events/${eventB}/purge/confirm`, {
    csrf,
    body: { confirmation: phrase, preview_id: '00000000-0000-4000-8000-000000000000' },
  })
  expect([400, 403, 404, 409, 410]).toContain(invalidReceipt.status)
  await purgeDialog.getByRole('button', { name: '取消' }).click()

  // Fresh preview + type-to-confirm + durable status.
  await eventBRow.getByRole('button', { name: '数据清除' }).click()
  await expect(purgeDialog).toBeVisible({ timeout: 20_000 })
  await purgeDialog.getByRole('button', { name: '继续清除' }).click()
  const freshPhrase = (await purgeDialog.locator('#purge-confirm').getAttribute('placeholder')) ?? ''
  await purgeDialog.locator('#purge-confirm').fill(freshPhrase)
  await purgeDialog.getByRole('button', { name: '确认清除' }).click()
  await expect(purgeDialog.getByText(/清除状态/)).toBeVisible({ timeout: 20_000 })
  // Durable purge: poll the real status API and require the terminal state.
  await expect
    .poll(
      async () => {
        const status = await b4Call(adminPage, 'GET', `/events/${eventB}/purge/status`)
        return String((status.body?.data as Record<string, unknown> | undefined)?.state ?? '')
      },
      { timeout: 60_000 },
    )
    .toMatch(/completed|purged/)
  await expect(purgeDialog).toContainText(/completed|purged/, { timeout: 30_000 })
  await purgeDialog.getByRole('button', { name: '关闭' }).first().click()

  // Enrollment token plaintext-once display + revoke.
  await adminPage.goto(`${BASE_URL}/manage/events/${eventA}`)
  await adminPage.getByRole('button', { name: '注册令牌', exact: true }).click()
  await adminPage.getByRole('button', { name: '创建令牌' }).click()
  const tokenDialog = adminPage.getByRole('dialog', { name: '注册令牌（仅显示一次）' })
  await expect(tokenDialog).toBeVisible({ timeout: 20_000 })
  expect((await tokenDialog.locator('textarea').inputValue()).length).toBeGreaterThan(10)
  await tokenDialog.locator('.dialog__footer').getByRole('button', { name: '关闭' }).click()
  const tokens = await b4Call(adminPage, 'GET', `/events/${eventA}/tokens`)
  const tokenRows = (tokens.body?.data as { tokens?: Array<Record<string, unknown>> } | undefined)?.tokens ?? []
  const unusedToken = tokenRows.find((row) => row.status === 'unused' || row.status === 'active')
  expect(unusedToken).toBeTruthy()
  const tokenRow = adminPage.locator('tbody tr').filter({ hasText: String(unusedToken!.token_id) }).first()
  await expect(tokenRow).toContainText('未使用')
  await tokenRow.getByRole('button', { name: '撤销' }).click()
  await expect(adminPage.locator('.toast--ok').filter({ hasText: '令牌已撤销' })).toBeVisible({ timeout: 20_000 })

  // Node revoke (unavailable node, no active observations affected).
  await adminPage.getByRole('button', { name: '节点', exact: true }).click()
  const unavailableNode = adminPage.locator('tbody tr').filter({ hasText: state.monitoring.windows_unavailable })
  await unavailableNode.getByRole('button', { name: '撤销' }).click()
  await adminPage.getByRole('dialog', { name: '撤销节点' }).getByRole('button', { name: '确认撤销' }).click()
  await expect(adminPage.locator('.toast--ok').filter({ hasText: '节点已撤销' })).toBeVisible({ timeout: 20_000 })

  // Immutable route-mapping version create + history.
  await adminPage.getByRole('button', { name: '路由映射', exact: true }).click()
  await adminPage.locator('.filter-bar select').first().selectOption(state.monitoring.history_windows)
  await expect(adminPage.getByText('版本历史')).toBeVisible({ timeout: 20_000 })
  await adminPage.locator('#mapping-version').fill('3')
  for (const token of ['b_reality', 'b_hy2']) {
    await adminPage.locator(`#mapping-${token}`).selectOption(state.monitoring.linux_stale)
  }
  await adminPage.getByRole('button', { name: '创建映射版本' }).click()
  await expect(adminPage.locator('.toast--ok').filter({ hasText: '路由映射版本已创建' })).toBeVisible({
    timeout: 20_000,
  })
  await expect(adminPage.locator('tbody')).toContainText('v3')

  // Retention run remains a server-side durable operation.
  await adminPage.goto(`${BASE_URL}/manage/system`)
  await adminPage.getByRole('button', { name: '立即执行保留策略' }).click()
  await expect(adminPage.locator('.toast--ok').filter({ hasText: '保留策略已执行' })).toBeVisible({
    timeout: 30_000,
  })
  void csrf
})

test('CSRF and cross-event IDOR are rejected server-side', async () => {
  const eventA = state.events.a.id
  const eventB = state.events.b.id
  // Mutation without CSRF token is refused before RBAC/action.
  const noCsrf = await browserFetch(adminPage, '/api/v1/events', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: { display_name: 'no-csrf-event' },
  })
  expect([403, 419]).toContain(noCsrf.status)
  // A node of event A is not addressable through event B's monitoring scope.
  const crossMonitoring = await browserFetch(
    adminPage,
    `/web/api/monitoring/nodes/${state.monitoring.linux_online}?event_id=${eventB}`,
  )
  expect(crossMonitoring.status).toBe(404)
  const crossB4 = await b4Call(adminPage, 'GET', `/events/${eventB}/nodes/${state.monitoring.linux_online}`)
  expect([403, 404, 410]).toContain(crossB4.status)
  void eventA
})

test('visual acceptance screenshots across viewports with browser performance metrics', async ({ browser }) => {
  const eventA = state.events.a.id
  const outRoot = path.join('test-results', 'visual')
  await mkdir(outRoot, { recursive: true })
  const pages: Array<{ name: string; url: string; waitFor: string }> = [
    { name: 'overview', url: `/?event=${eventA}`, waitFor: '事件总览' },
    { name: 'vps-list', url: `/vps?event=${eventA}`, waitFor: 'VPS 节点' },
    { name: 'vps-detail', url: `/vps/${state.monitoring.linux_online}?event=${eventA}`, waitFor: '协议流量' },
    { name: 'windows-wall', url: `/windows?event=${eventA}`, waitFor: 'Windows 终端' },
    { name: 'topology', url: `/topology?event=${eventA}`, waitFor: 'A/B 关联' },
    { name: 'timeline', url: `/timeline?event=${eventA}`, waitFor: '事件时间线' },
    { name: 'manage-events', url: '/manage/events', waitFor: '事件管理' },
    { name: 'manage-event-detail', url: `/manage/events/${eventA}`, waitFor: '事件管理' },
    { name: 'system', url: '/manage/system', waitFor: '系统状态' },
    { name: 'users', url: '/admin/users', waitFor: '用户管理' },
  ]
  const viewports = [
    { width: 1920, height: 1080 },
    { width: 2560, height: 1440 },
    { width: 1440, height: 900 },
    { width: 1280, height: 800 },
    { width: 768, height: 900 },
    { width: 390, height: 844 },
  ]
  const metrics: Array<Record<string, unknown>> = []
  try {
    for (const viewport of viewports) {
      await adminPage.setViewportSize(viewport)
      const viewportDir = path.join(outRoot, `${viewport.width}x${viewport.height}`)
      await mkdir(viewportDir, { recursive: true })
      for (const pageDef of pages) {
        const startedAt = Date.now()
        await adminPage.goto(`${BASE_URL}${pageDef.url}`)
        await expect(adminPage.getByText(pageDef.waitFor).first()).toBeVisible({ timeout: 30_000 })
        await adminPage.waitForTimeout(250)
        await adminPage.screenshot({ path: path.join(viewportDir, `${pageDef.name}-dark.png`), fullPage: true })
        const browserMetrics = await adminPage.evaluate(() => {
          const memory = (performance as unknown as { memory?: { usedJSHeapSize?: number } }).memory
          return {
            domNodes: document.querySelectorAll('*').length,
            uplotCharts: document.querySelectorAll('.uplot').length,
            canvases: document.querySelectorAll('canvas').length,
            jsHeapBytes: memory?.usedJSHeapSize ?? null,
            bodyScrollWidth: document.body.scrollWidth,
            innerWidth: window.innerWidth,
          }
        })
        expect(browserMetrics.bodyScrollWidth).toBeLessThanOrEqual(browserMetrics.innerWidth + 2)
        metrics.push({
          viewport: `${viewport.width}x${viewport.height}`,
          page: pageDef.name,
          routeMs: Date.now() - startedAt,
          ...browserMetrics,
        })
      }
    }

    // Light theme on the key operational pages.
    await adminPage.setViewportSize({ width: 1920, height: 1080 })
    await adminPage.getByRole('button', { name: /切换主题/ }).click()
    await expect(adminPage.locator('html')).toHaveAttribute('data-theme', 'light')
    for (const name of ['overview', 'vps-detail', 'windows-wall', 'topology']) {
      const pageDef = pages.find((item) => item.name === name)!
      await adminPage.goto(`${BASE_URL}${pageDef.url}`)
      await expect(adminPage.getByText(pageDef.waitFor).first()).toBeVisible({ timeout: 30_000 })
      await adminPage.waitForTimeout(200)
      await adminPage.screenshot({
        path: path.join(outRoot, '1920x1080', `${name}-light.png`),
        fullPage: true,
      })
    }
    await adminPage.getByRole('button', { name: /切换主题/ }).click()

    // Login / TOTP surfaces via an anonymous context (screenshots only).
    const anon = await newLabSession(browser as Browser)
    try {
      await anon.page.setViewportSize({ width: 1920, height: 1080 })
      await anon.page.goto(`${BASE_URL}/login`)
      await expect(anon.page.getByRole('button', { name: '登录' })).toBeVisible({ timeout: 20_000 })
      await anon.page.screenshot({ path: path.join(outRoot, '1920x1080', 'login-dark.png'), fullPage: true })
      const stage = await passwordLogin(anon.page, E2E_ADMIN_USER, E2E_ADMIN_PASSWORD)
      // Only the challenge page is safe to capture; the first-time setup page
      // contains the one-time TOTP secret and is deliberately never recorded.
      if (stage === 'totp') {
        await anon.page.screenshot({ path: path.join(outRoot, '1920x1080', 'totp-challenge-dark.png'), fullPage: true })
      }
      await anon.page.setViewportSize({ width: 390, height: 844 })
      await anon.page.goto(`${BASE_URL}/login`)
      await anon.page.screenshot({ path: path.join(outRoot, '390x844', 'login-dark.png'), fullPage: true })
    } finally {
      await closeLabSession(anon)
    }

    await writeFile(
      path.join(outRoot, 'browser-performance.json'),
      JSON.stringify(
        { generatedAt: new Date().toISOString(), head: process.env.HEAD_SHA ?? process.env.GITHUB_SHA ?? 'local', metrics },
        null,
        2,
      ),
    )
    await adminPage.setViewportSize({ width: 1440, height: 900 })
  } finally {
    // Do not unrouteAll here: it would also remove installAccessRoute's synthetic
    // Cloudflare Access header for the remaining tests.
    await adminPage.setViewportSize({ width: 1440, height: 900 }).catch(() => undefined)
  }
})

test('logout clears the monitoring scope and returns to the login page', async () => {
  await logoutUi(adminPage)
  await expect(adminPage).toHaveURL(/\/login$/)
  const anonymous = await browserFetch(adminPage, '/web/api/monitoring/overview?event_id=' + state.events.a.id)
  expect(anonymous.status).toBe(401)
})
