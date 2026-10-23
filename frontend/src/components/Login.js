import React, { useEffect, useState } from 'react';
import { Alert, Box, Button, CircularProgress, Paper, Tab, Tabs, TextField, Typography } from '@mui/material';
import { Security } from '@mui/icons-material';
import { auth, errorMessage } from '../services/api';

const Login = ({ onAuthenticated }) => {
  const [mode, setMode] = useState(0);
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [fullName, setFullName] = useState('');
  const [error, setError] = useState(null);
  const [busy, setBusy] = useState(false);
  const [registrationEnabled, setRegistrationEnabled] = useState(false);
  const [configError, setConfigError] = useState(false);

  useEffect(() => {
    let active = true;
    auth.config()
      .then((config) => {
        if (active) setRegistrationEnabled(config.registration_enabled === true);
      })
      .catch(() => {
        if (active) setConfigError(true);
      });
    return () => { active = false; };
  }, []);

  const submit = async (event) => {
    event.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const user =
        mode === 0 ? await auth.login(email, password) : await auth.register({ email, password, full_name: fullName });
      onAuthenticated(user);
    } catch (err) {
      setError(errorMessage(err, 'Authentication failed'));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Box sx={{ display: 'flex', justifyContent: 'center', mt: 8 }}>
      <Paper sx={{ p: 4, width: 420 }} component="form" onSubmit={submit}>
        <Box sx={{ display: 'flex', alignItems: 'center', gap: 1, mb: 2 }}>
          <Security color="primary" />
          <Typography variant="h5">API Security Testing Platform</Typography>
        </Box>
        <Tabs value={mode} onChange={(_, v) => setMode(v)} sx={{ mb: 2 }}>
          <Tab label="Sign in" />
          {registrationEnabled && <Tab label="Register" />}
        </Tabs>
        {configError && <Alert severity="warning" sx={{ mb: 2 }}>Registration availability could not be loaded. You can still sign in.</Alert>}
        {!registrationEnabled && !configError && <Typography variant="body2" sx={{ mb: 2 }}>Need an account? Contact your administrator.</Typography>}
        {error && (
          <Alert severity="error" sx={{ mb: 2 }}>
            {error}
          </Alert>
        )}
        {mode === 1 && (
          <TextField fullWidth required margin="dense" label="Full name" value={fullName} onChange={(e) => setFullName(e.target.value)} />
        )}
        <TextField fullWidth required margin="dense" type="email" label="Email" value={email} onChange={(e) => setEmail(e.target.value)} autoComplete="username" />
        <TextField
          fullWidth
          required
          margin="dense"
          type="password"
          label="Password"
          value={password}
          onChange={(e) => setPassword(e.target.value)}
          autoComplete={mode === 0 ? 'current-password' : 'new-password'}
          helperText={mode === 1 ? 'At least 8 characters, with letters and digits' : ''}
        />
        <Button fullWidth type="submit" variant="contained" sx={{ mt: 2 }} disabled={busy} startIcon={busy ? <CircularProgress size={18} /> : null}>
          {mode === 0 ? 'Sign in' : 'Create account'}
        </Button>
      </Paper>
    </Box>
  );
};

export default Login;
