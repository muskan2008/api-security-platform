/**
 * Backend API client.
 *
 * The base URL is relative (`/api/v1`) so requests go through the nginx reverse proxy in
 * containers and through the CRA dev-server proxy (`proxy` in package.json) locally.
 * Override with REACT_APP_API_BASE when the backend is hosted elsewhere.
 */
import axios from 'axios';

export const API_BASE = process.env.REACT_APP_API_BASE || '/api/v1';
const TOKEN_KEY = 'asp_token';

const client = axios.create({ baseURL: API_BASE, timeout: 120000 });

let onUnauthorized = () => {};

export const setUnauthorizedHandler = (fn) => {
  onUnauthorized = fn;
};

export const getToken = () => sessionStorage.getItem(TOKEN_KEY);
export const setToken = (token) =>
  token ? sessionStorage.setItem(TOKEN_KEY, token) : sessionStorage.removeItem(TOKEN_KEY);

client.interceptors.request.use((config) => {
  const token = getToken();
  if (token) {
    config.headers.Authorization = `Bearer ${token}`;
  }
  return config;
});

client.interceptors.response.use(
  (response) => response,
  (error) => {
    if (error.response?.status === 401 && !error.config?.url?.startsWith('/auth/login')) {
      setToken(null);
      onUnauthorized();
    }
    return Promise.reject(error);
  }
);

export const errorMessage = (err, fallback = 'Request failed') => {
  const detail = err?.response?.data?.detail;
  if (Array.isArray(detail)) {
    return detail.map((d) => d.msg).join('; ');
  }
  return detail || err?.message || fallback;
};

export const auth = {
  config: async () => (await client.get('/auth/config')).data,
  login: async (email, password) => {
    const { data } = await client.post('/auth/login/json', { email, password });
    setToken(data.access_token);
    return data.user;
  },
  register: async (payload) => {
    const { data } = await client.post('/auth/register', payload);
    setToken(data.access_token);
    return data.user;
  },
  me: async () => (await client.get('/auth/me')).data,
  changePassword: async (oldPassword, newPassword) => {
    const { data } = await client.post('/auth/password', { old_password: oldPassword, new_password: newPassword });
    setToken(data.access_token);
    return data.user;
  },
  logout: async () => {
    await client.post('/auth/logout');
    setToken(null);
  },
};

export const scans = {
  list: async () => (await client.get('/scans')).data,
  get: async (scanId) => (await client.get(`/scans/${scanId}`)).data,
  remove: async (scanId) => (await client.delete(`/scans/${scanId}`)).data,
  setFalsePositive: async (scanId, vulnId, isFalsePositive) =>
    (await client.patch(`/scans/${scanId}/vulnerabilities/${vulnId}`, { is_false_positive: isFalsePositive })).data,
  create: async ({ specFile, targetUrl, authToken, authTokenSecondary, detectors, customHeaders, maxConcurrent, timeout }) => {
    const form = new FormData();
    form.append('spec_file', specFile);
    form.append('target_url', targetUrl);
    if (authToken) form.append('auth_token', authToken);
    if (authTokenSecondary) form.append('auth_token_secondary', authTokenSecondary);
    form.append('enabled_detectors', detectors.join(','));
    if (customHeaders) form.append('custom_headers', customHeaders);
    if (maxConcurrent) form.append('max_concurrent', String(maxConcurrent));
    if (timeout) form.append('timeout', String(timeout));
    return (await client.post('/scans', form)).data;
  },
  downloadReport: async (scanId, format) => {
    const response = await client.get(`/scans/${scanId}/report/${format}`, { responseType: 'blob' });
    const url = window.URL.createObjectURL(new Blob([response.data]));
    const link = document.createElement('a');
    link.href = url;
    link.setAttribute('download', `security_report_${scanId}.${format}`);
    document.body.appendChild(link);
    link.click();
    link.remove();
    window.URL.revokeObjectURL(url);
  },
};

export const history = {
  list: async (params = {}) => (await client.get('/history', { params })).data,
  trends: async (days = 30) => (await client.get('/history/trends', { params: { days } })).data,
  stats: async () => (await client.get('/history/stats')).data,
  compare: async (a, b) => (await client.get(`/history/compare/${a}/${b}`)).data,
};

export const orgs = {
  list: async () => (await client.get('/orgs')).data,
  create: async (name) => (await client.post('/orgs', { name })).data,
  usage: async (orgId) => (await client.get(`/orgs/${orgId}/usage`)).data,
  members: async (orgId) => (await client.get(`/orgs/${orgId}/members`)).data,
  addMember: async (orgId, email, role) => (await client.post(`/orgs/${orgId}/members`, { email, role })).data,
  removeMember: async (orgId, userId) => (await client.delete(`/orgs/${orgId}/members/${userId}`)).data,
};

export const projects = {
  list: async (orgId) => (await client.get(`/orgs/${orgId}/projects`)).data,
  create: async (orgId, payload) => (await client.post(`/orgs/${orgId}/projects`, payload)).data,
  update: async (projectId, payload) => (await client.patch(`/projects/${projectId}`, payload)).data,
  scans: async (projectId, limit = 50) => (await client.get(`/projects/${projectId}/scans`, { params: { limit } })).data,
  keys: async (projectId) => (await client.get(`/projects/${projectId}/keys`)).data,
  createKey: async (projectId, name) => (await client.post(`/projects/${projectId}/keys`, { name })).data,
  revokeKey: async (projectId, keyId) => (await client.delete(`/projects/${projectId}/keys/${keyId}`)).data,
};

export const targets = {
  list: async (orgId) => (await client.get(`/orgs/${orgId}/targets`)).data,
  create: async (orgId, host) => (await client.post(`/orgs/${orgId}/targets`, { host })).data,
  verify: async (targetId) => (await client.post(`/targets/${targetId}/verify`)).data,
  approve: async (targetId) => (await client.post(`/targets/${targetId}/approve`)).data,
  remove: async (targetId) => (await client.delete(`/targets/${targetId}`)).data,
};

export default client;
