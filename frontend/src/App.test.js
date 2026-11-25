import React from 'react';
import { render, screen, waitFor, fireEvent } from '@testing-library/react';
import App from './App';
import { auth, history, orgs, projects, scans, setToken, targets } from './services/api';

jest.mock('@mui/icons-material', () => Object.fromEntries([
  'Assessment', 'BugReport', 'CloudUpload', 'History', 'Logout', 'Security',
  'CheckCircle', 'Error', 'Info', 'Warning', 'CompareArrows', 'Refresh',
  'ExpandMore', 'PlayArrow', 'Download', 'Delete', 'Business', 'Add', 'ContentCopy',
].map((name) => [name, () => null])));

jest.mock('./services/api', () => {
  const actual = jest.requireActual('./services/api');
  return {
    ...actual,
    auth: { config: jest.fn(), login: jest.fn(), register: jest.fn(), me: jest.fn(), logout: jest.fn(), changePassword: jest.fn() },
    scans: { list: jest.fn(), get: jest.fn(), create: jest.fn(), remove: jest.fn(), downloadReport: jest.fn(), setFalsePositive: jest.fn() },
    history: { list: jest.fn(), trends: jest.fn(), stats: jest.fn(), compare: jest.fn() },
    orgs: { list: jest.fn(), create: jest.fn(), usage: jest.fn(), members: jest.fn(), addMember: jest.fn(), removeMember: jest.fn() },
    projects: {
      list: jest.fn(), create: jest.fn(), update: jest.fn(), scans: jest.fn(), keys: jest.fn(), createKey: jest.fn(), revokeKey: jest.fn(),
    },
    targets: { list: jest.fn(), create: jest.fn(), verify: jest.fn(), approve: jest.fn(), remove: jest.fn() },
  };
});

const USER = { id: 1, email: 'tester@example.com' };
const SCAN = {
  scan_id: 'abc123',
  status: 'completed',
  target_url: 'http://localhost:8001',
  source: 'web',
  created_at: '2026-10-21T10:00:00',
  total_endpoints: 9,
  total_tests: 290,
  total_vulnerabilities: 1,
  critical_count: 1,
  high_count: 0,
};

const ORG = { id: 5, name: 'Acme', slug: 'acme', role: 'owner', monthly_scan_limit: 100, created_at: '2026-10-01T00:00:00' };
const PROJECT = {
  id: 7, org_id: 5, name: 'Payments API', slug: 'payments-api', fail_on_severity: 'high',
  created_at: '2026-10-01T00:00:00', scan_count: 4, last_scan_at: '2026-10-21T10:00:00',
};

// CRA enables `resetMocks`, so implementations are (re)defined before every test
beforeEach(() => {
  auth.config.mockResolvedValue({ registration_enabled: true });
  auth.login.mockResolvedValue(USER);
  auth.register.mockResolvedValue(USER);
  auth.logout.mockResolvedValue(undefined);
  auth.changePassword.mockResolvedValue(USER);
  auth.me.mockResolvedValue(USER);
  scans.list.mockResolvedValue([SCAN]);
  scans.get.mockResolvedValue({
    ...SCAN,
    results: {
      summary: { critical: 1, high: 0, medium: 0, low: 0 },
      errors: [],
      vulnerabilities: [
        {
          id: 11,
          is_false_positive: false,
          severity: 'critical',
          title: "SQL Injection in 'query'",
          endpoint: 'POST /api/search',
          owasp_category: 'API8:2023 Security Misconfiguration',
          confidence: 'high',
          remediation: 'Use parameterized queries',
          description: 'desc',
          evidence: { payload: "' OR '1'='1" },
        },
      ],
    },
  });
  scans.downloadReport.mockResolvedValue(undefined);
  history.list.mockResolvedValue([]);
  history.trends.mockResolvedValue({ trends: [] });
  history.stats.mockResolvedValue(null);
  orgs.list.mockResolvedValue([ORG]);
  orgs.usage.mockResolvedValue({ month: '2026-10', scans_used: 3, monthly_scan_limit: 100 });
  orgs.members.mockResolvedValue([{ user_id: 1, email: 'tester@example.com', full_name: 'Tester', role: 'owner' }]);
  projects.list.mockResolvedValue([PROJECT]);
  projects.scans.mockResolvedValue([{ ...SCAN, project_id: 7 }]);
  projects.keys.mockResolvedValue([]);
  projects.createKey.mockResolvedValue({ id: 1, name: 'jenkins', prefix: 'asp_abcd', key: 'asp_abcd_full_secret', created_at: '2026-10-21T10:00:00' });
  targets.list.mockResolvedValue([{ id: 2, host: 'api.example.com', token: 't', verified_at: null }]);
});

afterEach(() => setToken(null));

test('shows login when unauthenticated and signs in', async () => {
  render(<App />);
  fireEvent.change(screen.getByLabelText(/email/i), { target: { value: 'tester@example.com' } });
  fireEvent.change(screen.getByLabelText(/password/i), { target: { value: 'Passw0rd!' } });
  fireEvent.click(screen.getByRole('button', { name: /sign in/i }));
  await waitFor(() => expect(screen.getByText('tester@example.com')).toBeInTheDocument());
  expect(auth.login).toHaveBeenCalledWith('tester@example.com', 'Passw0rd!');
  expect(screen.getByText(/start new security scan/i)).toBeInTheDocument();
  expect(screen.getByLabelText(/identity b/i)).toBeInTheDocument();
});

test('lists scans, downloads PDF and renders results', async () => {
  setToken('token');
  render(<App />);
  const scansTab = await screen.findByText(/scans \(1\)/i);
  fireEvent.click(scansTab);
  expect(await screen.findByText('Scan #abc123')).toBeInTheDocument();
  fireEvent.click(screen.getByRole('button', { name: 'PDF' }));
  expect(scans.downloadReport).toHaveBeenCalledWith('abc123', 'pdf');
  fireEvent.click(screen.getByRole('button', { name: /view details/i }));
  expect(await screen.findByText("SQL Injection in 'query'")).toBeInTheDocument();
});

test('marks a finding as a false positive and reloads the scan', async () => {
  setToken('token');
  const loaded = await scans.get();
  const vuln = loaded.results.vulnerabilities[0];
  scans.setFalsePositive.mockResolvedValue({ ...vuln, is_false_positive: true });
  render(<App />);
  fireEvent.click(await screen.findByText(/scans \(1\)/i));
  fireEvent.click(await screen.findByRole('button', { name: /view details/i }));
  scans.get.mockResolvedValue({
    ...loaded,
    results: { ...loaded.results, vulnerabilities: [{ ...vuln, is_false_positive: true }] },
  });
  fireEvent.click(await screen.findByRole('button', { name: /mark as false positive/i }));
  expect(await screen.findByRole('button', { name: /undo false positive/i })).toBeInTheDocument();
  expect(screen.getByText('False positive')).toBeInTheDocument();
  expect(scans.setFalsePositive).toHaveBeenCalledWith('abc123', 11, true);
});

test('dashboard link from Jenkins (?scan=<id>) opens that scan after login and cleans the URL', async () => {
  window.history.pushState(null, '', '/?scan=8c5fe58fc07a');
  render(<App />);
  fireEvent.change(screen.getByLabelText(/email/i), { target: { value: 'tester@example.com' } });
  fireEvent.change(screen.getByLabelText(/password/i), { target: { value: 'Passw0rd!' } });
  fireEvent.click(screen.getByRole('button', { name: /sign in/i }));
  expect(await screen.findByText("SQL Injection in 'query'")).toBeInTheDocument();
  expect(scans.get).toHaveBeenCalledWith('8c5fe58fc07a');
  expect(window.location.search).toBe('');
});

test('malformed scan deep links are ignored', async () => {
  window.history.pushState(null, '', '/?scan=../../admin');
  setToken('token');
  render(<App />);
  expect(await screen.findByText(/start new security scan/i)).toBeInTheDocument();
  expect(scans.get).not.toHaveBeenCalled();
  window.history.pushState(null, '', '/');
});

test('hides registration when public registration is disabled', async () => {
  auth.config.mockResolvedValue({ registration_enabled: false });
  render(<App />);
  await waitFor(() => expect(auth.config).toHaveBeenCalled());
  expect(screen.queryByRole('tab', { name: 'Register' })).not.toBeInTheDocument();
  expect(screen.getByText(/contact your administrator/i)).toBeInTheDocument();
});

test('registration follows the server capability', async () => {
  render(<App />);
  fireEvent.click(await screen.findByRole('tab', { name: 'Register' }));
  fireEvent.change(screen.getByLabelText(/full name/i), { target: { value: 'New User' } });
  fireEvent.change(screen.getByLabelText(/email/i), { target: { value: 'new@example.com' } });
  fireEvent.change(screen.getByLabelText(/password/i), { target: { value: 'Passw0rd!' } });
  fireEvent.click(screen.getByRole('button', { name: /create account/i }));
  await waitFor(() => expect(auth.register).toHaveBeenCalledWith({
    email: 'new@example.com', password: 'Passw0rd!', full_name: 'New User',
  }));
});

test('logout waits for server revocation before leaving the authenticated screen', async () => {
  let revoke;
  auth.logout.mockImplementation(() => new Promise((resolve) => { revoke = resolve; }));
  setToken('token');
  render(<App />);
  fireEvent.click(await screen.findByRole('button', { name: /logout/i }));
  expect(screen.getByText(USER.email)).toBeInTheDocument();
  expect(screen.getByRole('button', { name: /logout/i })).toBeDisabled();
  revoke();
  expect(await screen.findByRole('button', { name: /sign in/i })).toBeInTheDocument();
});

test('failed logout reports the error and preserves the authenticated screen', async () => {
  auth.logout.mockRejectedValue(new Error('Revocation unavailable'));
  setToken('token');
  render(<App />);
  fireEvent.click(await screen.findByRole('button', { name: /logout/i }));
  expect(await screen.findByText('Revocation unavailable')).toBeInTheDocument();
  expect(screen.getByText(USER.email)).toBeInTheDocument();
});

const fillPasswordDialog = async () => {
  fireEvent.click(await screen.findByRole('button', { name: /change password/i }));
  fireEvent.change(screen.getByLabelText(/^current password/i), { target: { value: 'Old-password123' } });
  fireEvent.change(screen.getByLabelText(/^new password/i), { target: { value: 'New-password123' } });
  fireEvent.change(screen.getByLabelText(/^confirm new password/i), { target: { value: 'New-password123' } });
};

test('password dialog changes the password and preserves the signed-in screen', async () => {
  setToken('token');
  render(<App />);
  await fillPasswordDialog();
  fireEvent.click(screen.getByRole('button', { name: /save password/i }));
  await waitFor(() => expect(auth.changePassword).toHaveBeenCalledWith('Old-password123', 'New-password123'));
  expect(await screen.findByText(/password changed.*other sessions/i)).toBeInTheDocument();
  await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
  expect(screen.getByText(USER.email)).toBeInTheDocument();
});

test('password dialog shows rejected password errors without signing out', async () => {
  auth.changePassword.mockRejectedValue(new Error('Current password is incorrect'));
  setToken('token');
  render(<App />);
  await fillPasswordDialog();
  fireEvent.click(screen.getByRole('button', { name: /save password/i }));
  expect(await screen.findByText('Current password is incorrect')).toBeInTheDocument();
  expect(screen.getByRole('dialog')).toBeInTheDocument();
  expect(screen.getByText(USER.email)).toBeInTheDocument();
});

test('password dialog prevents mismatched password submission', async () => {
  setToken('token');
  render(<App />);
  await fillPasswordDialog();
  fireEvent.change(screen.getByLabelText(/^confirm new password/i), { target: { value: 'Different-password123' } });
  fireEvent.click(screen.getByRole('button', { name: /save password/i }));
  expect(await screen.findByText('New passwords do not match')).toBeInTheDocument();
  expect(auth.changePassword).not.toHaveBeenCalled();
});

const openProjectsTab = async () => {
  setToken('token');
  render(<App />);
  fireEvent.click(await screen.findByRole('tab', { name: /projects/i }));
  return screen.findByText('Payments API');
};

test('Projects tab lists orgs, usage and projects; clicking a project scan opens results', async () => {
  fireEvent.click(await openProjectsTab());
  expect(screen.getByText('Acme (owner)')).toBeInTheDocument();
  expect(screen.getByText(/scans this month: 3 \/ 100/i)).toBeInTheDocument();
  expect(screen.getByText('api.example.com')).toBeInTheDocument();
  expect(projects.scans).toHaveBeenCalledWith(7);
  fireEvent.click(await screen.findByText('http://localhost:8001'));
  expect(await screen.findByText("SQL Injection in 'query'")).toBeInTheDocument();
  expect(scans.get).toHaveBeenCalledWith('abc123');
});

test('creating an API key shows the full key once', async () => {
  fireEvent.click(await openProjectsTab());
  fireEvent.click(await screen.findByRole('button', { name: /create key/i }));
  fireEvent.click(screen.getByRole('button', { name: /^create$/i }));
  await waitFor(() => expect(projects.createKey).toHaveBeenCalledWith(7, 'jenkins'));
  expect(await screen.findByDisplayValue('asp_abcd_full_secret')).toBeInTheDocument();
  expect(screen.getByText(/copy it now — it won't be shown again/i)).toBeInTheDocument();
  expect(screen.getByText('asp-ci-api-key')).toBeInTheDocument();
});

test('member role hides management buttons', async () => {
  orgs.list.mockResolvedValue([{ ...ORG, role: 'member' }]);
  fireEvent.click(await openProjectsTab());
  expect(await screen.findByText('API keys')).toBeInTheDocument();
  for (const name of [/new project/i, /create key/i, /add target/i, /add member/i, /^edit$/i, /remove/i, /delete/i]) {
    expect(screen.queryByRole('button', { name })).not.toBeInTheDocument();
  }
  expect(screen.getByRole('button', { name: /new organization/i })).toBeInTheDocument();
});