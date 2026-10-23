import React, { useCallback, useEffect, useState } from 'react';
import {
  Alert,
  Box,
  Button,
  Chip,
  Dialog,
  DialogActions,
  DialogContent,
  DialogTitle,
  MenuItem,
  Paper,
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableRow,
  TextField,
  Typography,
} from '@mui/material';
import { Add, ContentCopy, Delete, Refresh } from '@mui/icons-material';
import { SEVERITIES, SeverityChip, formatDate, statusColor } from './common';
import { errorMessage, orgs as orgsApi, projects as projectsApi, targets as targetsApi } from '../services/api';

const MANAGER_ROLES = ['owner', 'admin'];
const MEMBER_ROLES = ['owner', 'admin', 'member', 'viewer'];

// Sections that a lower-privileged role may not be allowed to read render empty instead of erroring.
const ignoreForbidden = (promise) => promise.catch((err) => (err.response?.status === 403 ? [] : Promise.reject(err)));

const FormDialog = ({ config, onClose }) => {
  const [values, setValues] = useState({});
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState(null);

  useEffect(() => {
    setValues(config ? Object.fromEntries(config.fields.map((f) => [f.name, f.initial ?? ''])) : {});
    setError(null);
  }, [config]);

  const submit = async (event) => {
    event.preventDefault();
    setBusy(true);
    setError(null);
    try {
      await config.onSubmit(values);
      onClose();
    } catch (err) {
      setError(errorMessage(err, 'Request failed'));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Dialog open={Boolean(config)} onClose={busy ? undefined : onClose} fullWidth maxWidth="xs" aria-labelledby="form-dialog-title">
      {config && (
        <form onSubmit={submit}>
          <DialogTitle id="form-dialog-title">{config.title}</DialogTitle>
          <DialogContent>
            {error && <Alert severity="error" sx={{ mb: 2 }}>{error}</Alert>}
            {config.fields.map((field) => (
              <TextField key={field.name} fullWidth required margin="dense" label={field.label} type={field.type || 'text'}
                select={Boolean(field.options)} value={values[field.name] ?? ''} disabled={busy}
                onChange={(e) => setValues((v) => ({ ...v, [field.name]: e.target.value }))}>
                {field.options?.map((opt) => <MenuItem key={opt} value={opt}>{opt}</MenuItem>)}
              </TextField>
            ))}
          </DialogContent>
          <DialogActions>
            <Button onClick={onClose} disabled={busy}>Cancel</Button>
            <Button type="submit" variant="contained" disabled={busy}>{config.submitLabel || 'Save'}</Button>
          </DialogActions>
        </form>
      )}
    </Dialog>
  );
};

const Section = ({ title, action, children }) => (
  <Paper sx={{ p: 2, mb: 3 }}>
    <Box sx={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', mb: 1 }}>
      <Typography variant="h6">{title}</Typography>
      {action}
    </Box>
    {children}
  </Paper>
);

const EmptyRow = ({ colSpan, text }) => (
  <TableRow>
    <TableCell colSpan={colSpan} align="center" sx={{ color: 'text.secondary' }}>{text}</TableCell>
  </TableRow>
);

const Projects = ({ user, onView, onError }) => {
  const [orgList, setOrgList] = useState([]);
  const [orgId, setOrgId] = useState('');
  const [usage, setUsage] = useState(null);
  const [projectList, setProjectList] = useState([]);
  const [members, setMembers] = useState([]);
  const [targetList, setTargetList] = useState([]);
  const [projectId, setProjectId] = useState(null);
  const [projectScans, setProjectScans] = useState([]);
  const [keys, setKeys] = useState([]);
  const [form, setForm] = useState(null);
  const [newKey, setNewKey] = useState(null);
  const [copied, setCopied] = useState(false);
  const [pendingTarget, setPendingTarget] = useState(null);
  const [verifyError, setVerifyError] = useState(null);

  const org = orgList.find((o) => o.id === orgId);
  const project = projectList.find((p) => p.id === projectId);
  const canManage = MANAGER_ROLES.includes(org?.role);

  const loadOrgs = useCallback(async (selectId) => {
    try {
      const list = await orgsApi.list();
      setOrgList(list);
      setOrgId((current) => selectId ?? (list.some((o) => o.id === current) ? current : list[0]?.id ?? ''));
    } catch (err) {
      onError(errorMessage(err, 'Failed to load organizations'));
    }
  }, [onError]);

  const loadOrg = useCallback(async () => {
    if (!orgId) return;
    try {
      const [u, p, m, t] = await Promise.all([
        orgsApi.usage(orgId),
        projectsApi.list(orgId),
        ignoreForbidden(orgsApi.members(orgId)),
        ignoreForbidden(targetsApi.list(orgId)),
      ]);
      setUsage(u);
      setProjectList(p);
      setMembers(m);
      setTargetList(t);
    } catch (err) {
      onError(errorMessage(err, 'Failed to load organization'));
    }
  }, [orgId, onError]);

  const loadProject = useCallback(async () => {
    if (!projectId) return;
    try {
      const [s, k] = await Promise.all([projectsApi.scans(projectId), ignoreForbidden(projectsApi.keys(projectId))]);
      setProjectScans(s);
      setKeys(k);
    } catch (err) {
      onError(errorMessage(err, 'Failed to load project'));
    }
  }, [projectId, onError]);

  useEffect(() => { loadOrgs(); }, [loadOrgs]);
  useEffect(() => {
    setProjectId(null);
    loadOrg();
  }, [loadOrg]);
  useEffect(() => { loadProject(); }, [loadProject]);

  const run = async (action, fallback) => {
    try {
      await action();
    } catch (err) {
      onError(errorMessage(err, fallback));
    }
  };

  const openNewOrg = () => setForm({
    title: 'New organization', submitLabel: 'Create',
    fields: [{ name: 'name', label: 'Name' }],
    onSubmit: async ({ name }) => {
      const created = await orgsApi.create(name);
      await loadOrgs(created.id);
    },
  });

  const projectFields = (p) => [
    { name: 'name', label: 'Name', initial: p?.name },
    { name: 'fail_on_severity', label: 'Fail CI on severity', options: SEVERITIES, initial: p?.fail_on_severity || 'high' },
  ];

  const openNewProject = () => setForm({
    title: 'New project', submitLabel: 'Create', fields: projectFields(),
    onSubmit: async (values) => {
      const created = await projectsApi.create(orgId, values);
      await loadOrg();
      setProjectId(created.id);
    },
  });

  const openEditProject = (p) => setForm({
    title: `Edit ${p.name}`, fields: projectFields(p),
    onSubmit: async (values) => {
      await projectsApi.update(p.id, values);
      await loadOrg();
    },
  });

  const openNewKey = () => setForm({
    title: 'Create API key', submitLabel: 'Create',
    fields: [{ name: 'name', label: 'Key name', initial: 'jenkins' }],
    onSubmit: async ({ name }) => {
      setCopied(false);
      setNewKey(await projectsApi.createKey(projectId, name));
      await loadProject();
    },
  });

  const openNewTarget = () => setForm({
    title: 'Add scan target', submitLabel: 'Add',
    fields: [{ name: 'host', label: 'Host (e.g. api.example.com)' }],
    onSubmit: async ({ host }) => {
      setVerifyError(null);
      setPendingTarget(await targetsApi.create(orgId, host));
      await loadOrg();
    },
  });

  const openAddMember = () => setForm({
    title: 'Add member', submitLabel: 'Add',
    fields: [
      { name: 'email', label: 'Email', type: 'email' },
      { name: 'role', label: 'Role', options: MEMBER_ROLES, initial: 'member' },
    ],
    onSubmit: async ({ email, role }) => {
      await orgsApi.addMember(orgId, email, role);
      await loadOrg();
    },
  });

  const revokeKey = (key) => {
    if (!window.confirm(`Revoke API key "${key.name}"? CI jobs using it will stop working.`)) return;
    run(async () => { await projectsApi.revokeKey(projectId, key.id); await loadProject(); }, 'Failed to revoke key');
  };

  const removeMember = (m) => {
    if (!window.confirm(`Remove ${m.email} from ${org.name}?`)) return;
    run(async () => { await orgsApi.removeMember(orgId, m.user_id); await loadOrg(); }, 'Failed to remove member');
  };

  const removeTarget = (t) => {
    if (!window.confirm(`Delete scan target ${t.host}?`)) return;
    run(async () => { await targetsApi.remove(t.id); await loadOrg(); }, 'Failed to delete target');
  };

  const verifyTarget = async (target) => {
    setVerifyError(null);
    try {
      await targetsApi.verify(target.id);
      setPendingTarget(null);
      await loadOrg();
    } catch (err) {
      const message = errorMessage(err, 'Verification failed');
      if (pendingTarget) setVerifyError(message);
      else onError(message);
    }
  };

  const copyKey = async () => {
    try {
      await navigator.clipboard.writeText(newKey.key);
      setCopied(true);
    } catch {
      onError('Copy failed — select the key and copy it manually');
    }
  };

  return (
    <Box>
      <Box sx={{ display: 'flex', gap: 2, alignItems: 'center', mb: 3, flexWrap: 'wrap' }}>
        <TextField select size="small" label="Organization" value={orgList.length ? orgId : ''} sx={{ minWidth: 240 }}
          onChange={(e) => setOrgId(e.target.value)}>
          {orgList.map((o) => <MenuItem key={o.id} value={o.id}>{o.name} ({o.role})</MenuItem>)}
        </TextField>
        <Button startIcon={<Add />} onClick={openNewOrg}>New organization</Button>
        <Button startIcon={<Refresh />} onClick={() => { loadOrg(); loadProject(); }} disabled={!orgId}>Refresh</Button>
        {usage && (
          <Typography variant="body2" sx={{ ml: 'auto' }}>
            Scans this month: {usage.scans_used} / {usage.monthly_scan_limit ?? 'unlimited'}
          </Typography>
        )}
      </Box>

      {!org ? (
        <Paper sx={{ p: 4, textAlign: 'center' }}>
          <Typography color="text.secondary">No organizations yet. Create one to start organizing projects.</Typography>
        </Paper>
      ) : (
        <>
          <Section title="Projects" action={canManage && <Button startIcon={<Add />} onClick={openNewProject}>New project</Button>}>
            <Table size="small">
              <TableHead>
                <TableRow>
                  <TableCell>Name</TableCell>
                  <TableCell>Gate (fail on)</TableCell>
                  <TableCell>Scans</TableCell>
                  <TableCell>Last scan</TableCell>
                  {canManage && <TableCell />}
                </TableRow>
              </TableHead>
              <TableBody>
                {projectList.length === 0 && <EmptyRow colSpan={5} text="No projects yet" />}
                {projectList.map((p) => (
                  <TableRow key={p.id} hover selected={p.id === projectId} sx={{ cursor: 'pointer' }} onClick={() => setProjectId(p.id)}>
                    <TableCell>{p.name}</TableCell>
                    <TableCell><SeverityChip severity={p.fail_on_severity} /></TableCell>
                    <TableCell>{p.scan_count}</TableCell>
                    <TableCell>{formatDate(p.last_scan_at)}</TableCell>
                    {canManage && (
                      <TableCell align="right">
                        <Button size="small" onClick={(e) => { e.stopPropagation(); openEditProject(p); }}>Edit</Button>
                      </TableCell>
                    )}
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </Section>

          {project && (
            <>
              <Section title={`Recent scans — ${project.name}`}>
                <Table size="small">
                  <TableHead>
                    <TableRow>
                      <TableCell>Scan</TableCell>
                      <TableCell>Status</TableCell>
                      <TableCell>Target</TableCell>
                      <TableCell>Source</TableCell>
                      <TableCell>Created</TableCell>
                      <TableCell>Findings</TableCell>
                    </TableRow>
                  </TableHead>
                  <TableBody>
                    {projectScans.length === 0 && <EmptyRow colSpan={6} text="No scans for this project yet" />}
                    {projectScans.map((s) => (
                      <TableRow key={s.scan_id} hover sx={{ cursor: 'pointer' }} onClick={() => onView(s.scan_id)}>
                        <TableCell>{s.scan_id}</TableCell>
                        <TableCell><Chip label={s.status} color={statusColor(s.status)} size="small" /></TableCell>
                        <TableCell>{s.target_url}</TableCell>
                        <TableCell>{s.source}</TableCell>
                        <TableCell>{formatDate(s.created_at)}</TableCell>
                        <TableCell>{s.total_vulnerabilities} ({s.critical_count} critical, {s.high_count} high)</TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              </Section>

              <Section title="API keys" action={canManage && <Button startIcon={<Add />} onClick={openNewKey}>Create key</Button>}>
                <Table size="small">
                  <TableHead>
                    <TableRow>
                      <TableCell>Name</TableCell>
                      <TableCell>Prefix</TableCell>
                      <TableCell>Created</TableCell>
                      <TableCell>Last used</TableCell>
                      <TableCell>Status</TableCell>
                      {canManage && <TableCell />}
                    </TableRow>
                  </TableHead>
                  <TableBody>
                    {keys.length === 0 && <EmptyRow colSpan={6} text="No API keys" />}
                    {keys.map((k) => (
                      <TableRow key={k.id}>
                        <TableCell>{k.name}</TableCell>
                        <TableCell><code>{k.prefix}</code></TableCell>
                        <TableCell>{formatDate(k.created_at)}</TableCell>
                        <TableCell>{formatDate(k.last_used_at)}</TableCell>
                        <TableCell>
                          <Chip size="small" label={k.revoked_at ? 'revoked' : 'active'} color={k.revoked_at ? 'default' : 'success'} />
                        </TableCell>
                        {canManage && (
                          <TableCell align="right">
                            {!k.revoked_at && <Button size="small" color="error" onClick={() => revokeKey(k)}>Revoke</Button>}
                          </TableCell>
                        )}
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              </Section>
            </>
          )}

          <Section title="Scan targets" action={canManage && <Button startIcon={<Add />} onClick={openNewTarget}>Add target</Button>}>
            <Table size="small">
              <TableHead>
                <TableRow>
                  <TableCell>Host</TableCell>
                  <TableCell>Status</TableCell>
                  <TableCell />
                </TableRow>
              </TableHead>
              <TableBody>
                {targetList.length === 0 && <EmptyRow colSpan={3} text="No scan targets registered" />}
                {targetList.map((t) => (
                  <TableRow key={t.id}>
                    <TableCell>{t.host}</TableCell>
                    <TableCell>
                      <Chip size="small" label={t.verified_at ? 'Verified' : 'Pending'} color={t.verified_at ? 'success' : 'warning'} />
                    </TableCell>
                    <TableCell align="right">
                      {!t.verified_at && canManage && <Button size="small" onClick={() => verifyTarget(t)}>Verify</Button>}
                      {!t.verified_at && user?.is_admin && (
                        <Button size="small" onClick={() => run(async () => { await targetsApi.approve(t.id); await loadOrg(); }, 'Failed to approve target')}>
                          Approve
                        </Button>
                      )}
                      {canManage && (
                        <Button size="small" color="error" startIcon={<Delete />} onClick={() => removeTarget(t)}>Delete</Button>
                      )}
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </Section>

          <Section title="Members" action={canManage && <Button startIcon={<Add />} onClick={openAddMember}>Add member</Button>}>
            <Table size="small">
              <TableHead>
                <TableRow>
                  <TableCell>Email</TableCell>
                  <TableCell>Name</TableCell>
                  <TableCell>Role</TableCell>
                  {canManage && <TableCell />}
                </TableRow>
              </TableHead>
              <TableBody>
                {members.length === 0 && <EmptyRow colSpan={4} text="No members" />}
                {members.map((m) => (
                  <TableRow key={m.user_id}>
                    <TableCell>{m.email}</TableCell>
                    <TableCell>{m.full_name || '-'}</TableCell>
                    <TableCell>{m.role}</TableCell>
                    {canManage && (
                      <TableCell align="right">
                        <Button size="small" color="error" onClick={() => removeMember(m)}>Remove</Button>
                      </TableCell>
                    )}
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </Section>
        </>
      )}

      <FormDialog config={form} onClose={() => setForm(null)} />

      <Dialog open={Boolean(newKey)} onClose={() => setNewKey(null)} fullWidth maxWidth="sm" aria-labelledby="new-key-title">
        <DialogTitle id="new-key-title">API key created</DialogTitle>
        <DialogContent>
          <Alert severity="warning" sx={{ mb: 2 }}>Copy it now — it won&apos;t be shown again.</Alert>
          <Box sx={{ display: 'flex', gap: 1, alignItems: 'center' }}>
            <TextField fullWidth size="small" value={newKey?.key || ''} InputProps={{ readOnly: true }} inputProps={{ 'aria-label': 'API key' }} />
            <Button startIcon={<ContentCopy />} onClick={copyKey}>{copied ? 'Copied' : 'Copy'}</Button>
          </Box>
          <Typography variant="body2" color="text.secondary" sx={{ mt: 2 }}>
            Jenkins: add it as Secret text credential <code>asp-ci-api-key</code>.
          </Typography>
        </DialogContent>
        <DialogActions>
          <Button variant="contained" onClick={() => setNewKey(null)}>Done</Button>
        </DialogActions>
      </Dialog>

      <Dialog open={Boolean(pendingTarget)} onClose={() => setPendingTarget(null)} fullWidth maxWidth="sm" aria-labelledby="target-title">
        <DialogTitle id="target-title">Verify {pendingTarget?.host}</DialogTitle>
        <DialogContent>
          {verifyError && <Alert severity="error" sx={{ mb: 2 }}>{verifyError}</Alert>}
          <Typography variant="body2" sx={{ mb: 1 }}>Prove you control this host using either method, then click Verify.</Typography>
          {pendingTarget?.instructions?.dns_txt && (
            <Box sx={{ mb: 2 }}>
              <Typography variant="subtitle2">DNS TXT record</Typography>
              <Typography variant="body2">Name: <code>{pendingTarget.instructions.dns_txt.name}</code></Typography>
              <Typography variant="body2">Value: <code>{pendingTarget.instructions.dns_txt.value}</code></Typography>
            </Box>
          )}
          {pendingTarget?.instructions?.http_file && (
            <Box>
              <Typography variant="subtitle2">HTTP file</Typography>
              <Typography variant="body2">URL: <code>{pendingTarget.instructions.http_file.url}</code></Typography>
              <Typography variant="body2">Content: <code>{pendingTarget.instructions.http_file.content}</code></Typography>
            </Box>
          )}
        </DialogContent>
        <DialogActions>
          <Button onClick={() => setPendingTarget(null)}>Later</Button>
          <Button variant="contained" onClick={() => verifyTarget(pendingTarget)}>Verify</Button>
        </DialogActions>
      </Dialog>
    </Box>
  );
};

export default Projects;
