import type { RouteRecordRaw } from 'vue-router'
import AppShell from '@/components/AppShell.vue'

declare module 'vue-router' {
  interface RouteMeta {
    /** Public pages do not require an authenticated session. */
    public?: boolean
    /** Redirect authenticated users away (login page). */
    guestOnly?: boolean
    /** Requires an authenticated session (checked against /auth/context). */
    requiresAuth?: boolean
    /** Requires the platform_admin role (backend still enforces RBAC). */
    requiresPlatformAdmin?: boolean
    /** Requires platform_admin or event_admin (UX gate only). */
    requiresManage?: boolean
    title?: string
  }
}

export const routes: RouteRecordRaw[] = [
  {
    path: '/login',
    name: 'login',
    component: () => import('@/views/LoginView.vue'),
    meta: { public: true, guestOnly: true, title: '登录' },
  },
  {
    path: '/totp',
    name: 'totp',
    component: () => import('@/views/TotpVerifyView.vue'),
    meta: { public: true, title: '两步验证' },
  },
  {
    path: '/setup-totp',
    name: 'totp-setup',
    component: () => import('@/views/TotpSetupView.vue'),
    meta: { public: true, title: '绑定身份验证器' },
  },
  {
    path: '/recovery',
    name: 'recovery',
    component: () => import('@/views/RecoveryView.vue'),
    meta: { public: true, title: '恢复代码登录' },
  },
  {
    path: '/expired',
    name: 'session-expired',
    component: () => import('@/views/SessionExpiredView.vue'),
    meta: { public: true, title: '会话已过期' },
  },
  {
    path: '/403',
    name: 'forbidden',
    component: () => import('@/views/ForbiddenView.vue'),
    meta: { public: true, title: '无权访问' },
  },
  {
    path: '/',
    component: AppShell,
    meta: { requiresAuth: true },
    children: [
      {
        path: '',
        name: 'dashboard',
        component: () => import('@/views/EventOverviewView.vue'),
        meta: { title: '事件总览' },
      },
      {
        path: 'vps',
        name: 'vps-nodes',
        component: () => import('@/views/VpsNodesView.vue'),
        meta: { title: 'VPS 节点' },
      },
      {
        path: 'vps/:nodeId',
        name: 'node-detail',
        component: () => import('@/views/NodeDetailView.vue'),
        meta: { title: '节点详情' },
      },
      {
        path: 'windows',
        name: 'windows-wall',
        component: () => import('@/views/WindowsWallView.vue'),
        meta: { title: 'Windows 终端' },
      },
      {
        path: 'topology',
        name: 'topology',
        component: () => import('@/views/TopologyView.vue'),
        meta: { title: 'A/B 关联' },
      },
      {
        path: 'timeline',
        name: 'timeline',
        component: () => import('@/views/TimelineView.vue'),
        meta: { title: '事件时间线' },
      },
      {
        path: 'manage/events',
        name: 'manage-events',
        component: () => import('@/views/ManageEventsView.vue'),
        meta: { title: '事件管理' },
      },
      {
        path: 'manage/events/:eventId',
        name: 'manage-event-detail',
        component: () => import('@/views/ManageEventDetailView.vue'),
        meta: { title: '节点与映射', requiresManage: true },
      },
      {
        path: 'manage/system',
        name: 'system',
        component: () => import('@/views/SystemView.vue'),
        meta: { title: '系统状态', requiresPlatformAdmin: true },
      },
      {
        path: 'account/sessions',
        name: 'account-sessions',
        component: () => import('@/views/AccountSessionsView.vue'),
        meta: { title: '登录会话' },
      },
      {
        path: 'account/security',
        name: 'account-security',
        component: () => import('@/views/AccountSecurityView.vue'),
        meta: { title: '账户安全' },
      },
      {
        path: 'account/password',
        name: 'account-password',
        component: () => import('@/views/AccountPasswordView.vue'),
        meta: { title: '修改密码' },
      },
      {
        path: 'admin/users',
        name: 'admin-users',
        component: () => import('@/views/AdminUsersView.vue'),
        meta: { title: '用户管理', requiresPlatformAdmin: true },
      },
    ],
  },
  {
    path: '/:pathMatch(.*)*',
    name: 'not-found',
    component: () => import('@/views/NotFoundView.vue'),
    meta: { public: true, title: '页面不存在' },
  },
]
