import React, { useState } from 'react';
import { Alert, Button, Dialog, DialogActions, DialogContent, DialogTitle, TextField } from '@mui/material';
import { auth, errorMessage } from '../services/api';

const PasswordChange = ({ onChanged, disabled }) => {
  const [open, setOpen] = useState(false);
  const [oldPassword, setOldPassword] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [confirmation, setConfirmation] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState(null);

  const close = () => {
    if (busy) return;
    setOpen(false);
    setOldPassword('');
    setNewPassword('');
    setConfirmation('');
    setError(null);
  };

  const submit = async (event) => {
    event.preventDefault();
    if (newPassword !== confirmation) {
      setError('New passwords do not match');
      return;
    }
    setBusy(true);
    setError(null);
    try {
      const user = await auth.changePassword(oldPassword, newPassword);
      setOpen(false);
      setOldPassword('');
      setNewPassword('');
      setConfirmation('');
      onChanged(user);
    } catch (err) {
      setError(errorMessage(err, 'Password change failed'));
    } finally {
      setBusy(false);
    }
  };

  return (
    <>
      <Button color="inherit" disabled={disabled} onClick={() => setOpen(true)}>Change password</Button>
      <Dialog open={open} onClose={close} fullWidth maxWidth="xs" aria-labelledby="password-change-title">
        <form onSubmit={submit}>
          <DialogTitle id="password-change-title">Change password</DialogTitle>
          <DialogContent>
            {error && <Alert severity="error" sx={{ mb: 2 }}>{error}</Alert>}
            <TextField fullWidth required margin="dense" type="password" label="Current password" autoComplete="current-password"
              value={oldPassword} onChange={(event) => setOldPassword(event.target.value)} disabled={busy} />
            <TextField fullWidth required margin="dense" type="password" label="New password" autoComplete="new-password"
              value={newPassword} onChange={(event) => setNewPassword(event.target.value)} disabled={busy}
              helperText="At least 8 characters, with letters and digits. Other sessions will be signed out." />
            <TextField fullWidth required margin="dense" type="password" label="Confirm new password" autoComplete="new-password"
              value={confirmation} onChange={(event) => setConfirmation(event.target.value)} disabled={busy} />
          </DialogContent>
          <DialogActions>
            <Button onClick={close} disabled={busy}>Cancel</Button>
            <Button type="submit" variant="contained" disabled={busy}>Save password</Button>
          </DialogActions>
        </form>
      </Dialog>
    </>
  );
};

export default PasswordChange;
