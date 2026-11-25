/**
 * API Security Testing Platform - Frontend
 * BITS Pilani MTech Dissertation Project
 * Student: Muskan Sabharwal (2024TM93561)
 */
import React, { useCallback, useEffect, useState } from 'react';
import {
  Alert,
  AppBar,
  Box,
  Button,
  Container,
  CssBaseline,
  Paper,
  Tab,
  Tabs,
  ThemeProvider,
  Toolbar,
  Typography,
  createTheme,
} from '@mui/material';
import { Assessment, BugReport, Business, CloudUpload, History, Logout, Security } from '@mui/icons-material';
import Login from './components/Login';
import PasswordChange from './components/PasswordChange';
import ScanForm from './components/ScanForm';
import ScanList from './components/ScanList';
import ScanResults from './components/ScanResults';
import ScanHistory from './components/ScanHistory';
import Projects from './components/Projects';
import { auth, errorMessage, getToken, scans as scansApi, setUnauthorizedHandler } from './services/api';

const theme = createTheme({
  palette: {
    primary: { main: '#1a237e' },
    secondary: { main: '#0d47a1' },
  },
});

const TABS = { NEW: 0, SCANS: 1, RESULTS: 2, HISTORY: 3, PROJECTS: 4 };

function App() {
  const [user, setUser] = useState(null);
  const [checkingSession, setCheckingSession] = useState(Boolean(getToken()));
  const [tab, setTab] = useState(TABS.NEW);
  const [scanList, setScanList] = useState([]);
  const [selectedScan, setSelectedScan] = useState(null);
  const [error, setError] = useState(null);
  const [success, setSuccess] = useState(null);
  const [loggingOut, setLoggingOut] = useState(false);

  useEffect(() => {
    setUnauthorizedHandler(() => setUser(null));
    if (getToken()) {
      auth
        .me()
        .then(setUser)
        .catch(() => setUser(null))
        .finally(() => setCheckingSession(false));
    }
  }, []);

  const fetchScans = useCallback(async () => {
    try {
      setScanList(await scansApi.list());
    } catch (err) {
      if (err.response?.status !== 401) setError(errorMessage(err, 'Failed to load scans'));
    }
  }, []);

  const hasRunningScans = scanList.some((s) => s.status === 'pending' || s.status === 'running');

  useEffect(() => {
    if (!user) return undefined;
    fetchScans();
    const interval = setInterval(fetchScans, hasRunningScans ? 3000 : 15000);
    return () => clearInterval(interval);
  }, [user, fetchScans, hasRunningScans]);

  const viewScan = useCallback(async (scanId) => {
    try {
      setSelectedScan(await scansApi.get(scanId));
      setTab(TABS.RESULTS);
    } catch (err) {
      setError(errorMessage(err, 'Failed to load scan details'));
    }
  }, []);

  // Deep link from CI (e.g. Jenkins): /?scan=<id> opens that scan's results after login.
  useEffect(() => {
    if (!user) return;
    const params = new URLSearchParams(window.location.search);
    const scanId = params.get('scan');
    if (scanId && /^[a-f0-9]{12,36}$/.test(scanId)) {
      viewScan(scanId);
      params.delete('scan');
      const query = params.toString();
      window.history.replaceState(null, '', window.location.pathname + (query ? `?${query}` : ''));
    }
  }, [user, viewScan]);

  const download = async (scanId, format) => {
    try {
      await scansApi.downloadReport(scanId, format);
    } catch (err) {
      setError(errorMessage(err, 'Failed to download report'));
    }
  };

  const toggleFalsePositive = async (scanId, vuln) => {
    try {
      await scansApi.setFalsePositive(scanId, vuln.id, !vuln.is_false_positive);
      setSelectedScan(await scansApi.get(scanId));
      fetchScans();
    } catch (err) {
      setError(errorMessage(err, 'Failed to update finding'));
    }
  };

  const deleteScan = async (scanId) => {
    if (!window.confirm(`Delete scan ${scanId} and its reports?`)) return;
    try {
      await scansApi.remove(scanId);
      if (selectedScan?.scan_id === scanId) setSelectedScan(null);
      fetchScans();
    } catch (err) {
      setError(errorMessage(err, 'Failed to delete scan'));
    }
  };

  const logout = async () => {
    setLoggingOut(true);
    try {
      await auth.logout();
      setUser(null);
      setScanList([]);
      setSelectedScan(null);
      setError(null);
      setSuccess(null);
    } catch (err) {
      setError(errorMessage(err, 'Logout failed. Please try again to revoke your session.'));
    } finally {
      setLoggingOut(false);
    }
  };

  if (checkingSession) return null;

  return (
    <ThemeProvider theme={theme}>
      <CssBaseline />
      <AppBar position="static">
        <Toolbar>
          <Security sx={{ mr: 2 }} />
          <Typography variant="h6" sx={{ flexGrow: 1 }}>
            API Security Testing Platform
          </Typography>
          {user && (
            <>
              <Typography variant="body2" sx={{ mr: 2 }}>
                {user.email}
              </Typography>
              <PasswordChange disabled={loggingOut} onChanged={(updatedUser) => {
                setUser(updatedUser);
                setSuccess('Password changed. Other sessions have been signed out.');
              }} />
              <Button color="inherit" startIcon={<Logout />} onClick={logout} disabled={loggingOut}>
                Logout
              </Button>
            </>
          )}
        </Toolbar>
      </AppBar>

      {!user ? (
        <Login onAuthenticated={setUser} />
      ) : (
        <Container maxWidth="lg" sx={{ mt: 4, mb: 4 }}>
          {error && (
            <Alert severity="error" sx={{ mb: 2 }} onClose={() => setError(null)}>
              {error}
            </Alert>
          )}
          {success && (
            <Alert severity="success" sx={{ mb: 2 }} onClose={() => setSuccess(null)}>
              {success}
            </Alert>
          )}

          <Paper sx={{ mb: 3 }}>
            <Tabs value={tab} onChange={(_, v) => setTab(v)} variant="scrollable">
              <Tab icon={<CloudUpload />} label="New Scan" />
              <Tab icon={<BugReport />} label={`Scans (${scanList.length})`} />
              <Tab icon={<Assessment />} label="Results" disabled={!selectedScan} />
              <Tab icon={<History />} label="History" />
              <Tab icon={<Business />} label="Projects" />
            </Tabs>
          </Paper>

          {tab === TABS.NEW && (
            <ScanForm
              onError={setError}
              onStarted={(scan) => {
                setSuccess(`Scan started: ${scan.scan_id}`);
                fetchScans();
                setTab(TABS.SCANS);
              }}
            />
          )}
          {tab === TABS.SCANS && (
            <ScanList scans={scanList} onRefresh={fetchScans} onView={viewScan} onDownload={download} onDelete={deleteScan} />
          )}
          {tab === TABS.RESULTS && selectedScan && <ScanResults scan={selectedScan} onDownload={download} onToggleFalsePositive={toggleFalsePositive} />}
          {tab === TABS.HISTORY && <ScanHistory onView={viewScan} />}
          {tab === TABS.PROJECTS && <Projects user={user} onView={viewScan} onError={setError} />}
        </Container>
      )}

      <Box sx={{ py: 3, textAlign: 'center', color: 'text.secondary' }}>
        <Typography variant="body2">API Security Testing Platform | BITS Pilani MTech Dissertation</Typography>
        <Typography variant="caption">Muskan Sabharwal (2024TM93561) | Course: SE ZG628T</Typography>
      </Box>
    </ThemeProvider>
  );
}

export default App;
