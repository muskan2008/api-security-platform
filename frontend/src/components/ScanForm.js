import React, { useState } from 'react';
import {
  Accordion,
  AccordionDetails,
  AccordionSummary,
  Box,
  Button,
  Checkbox,
  CircularProgress,
  FormControlLabel,
  Grid,
  Paper,
  TextField,
  Typography,
} from '@mui/material';
import { CloudUpload, ExpandMore, PlayArrow } from '@mui/icons-material';
import { DETECTORS } from './common';
import { errorMessage, scans } from '../services/api';

const ScanForm = ({ onStarted, onError }) => {
  const [specFile, setSpecFile] = useState(null);
  const [targetUrl, setTargetUrl] = useState('http://localhost:8001');
  const [authToken, setAuthToken] = useState('');
  const [authTokenSecondary, setAuthTokenSecondary] = useState('');
  const [customHeaders, setCustomHeaders] = useState('');
  const [maxConcurrent, setMaxConcurrent] = useState(5);
  const [timeout, setTimeoutValue] = useState(30);
  const [detectors, setDetectors] = useState(Object.fromEntries(DETECTORS.map((d) => [d.id, true])));
  const [loading, setLoading] = useState(false);

  const enabled = Object.keys(detectors).filter((k) => detectors[k]);

  const submit = async () => {
    setLoading(true);
    try {
      const scan = await scans.create({
        specFile,
        targetUrl,
        authToken,
        authTokenSecondary,
        detectors: enabled,
        customHeaders: customHeaders.trim() || null,
        maxConcurrent,
        timeout,
      });
      onStarted(scan);
    } catch (err) {
      onError(errorMessage(err, 'Failed to start scan'));
    } finally {
      setLoading(false);
    }
  };

  return (
    <Paper sx={{ p: 3 }}>
      <Typography variant="h5" gutterBottom>
        Start New Security Scan
      </Typography>
      <Typography variant="body2" color="text.secondary" sx={{ mb: 2 }}>
        Only scan APIs you are authorized to test. The target host must be on the server&apos;s allow-list.
      </Typography>
      <Grid container spacing={3}>
        <Grid item xs={12}>
          <Button variant="outlined" component="label" startIcon={<CloudUpload />} fullWidth sx={{ py: 3 }}>
            {specFile ? specFile.name : 'Upload OpenAPI/Swagger Specification (JSON or YAML)'}
            <input type="file" hidden accept=".json,.yaml,.yml" data-testid="spec-input" onChange={(e) => setSpecFile(e.target.files[0])} />
          </Button>
        </Grid>
        <Grid item xs={12}>
          <TextField fullWidth label="Target API URL" value={targetUrl} onChange={(e) => setTargetUrl(e.target.value)} />
        </Grid>
        <Grid item xs={12} md={6}>
          <TextField
            fullWidth
            type="password"
            label="Auth token - identity A (optional)"
            value={authToken}
            onChange={(e) => setAuthToken(e.target.value)}
            helperText="Bearer token of a first test user"
          />
        </Grid>
        <Grid item xs={12} md={6}>
          <TextField
            fullWidth
            type="password"
            label="Auth token - identity B (optional)"
            value={authTokenSecondary}
            onChange={(e) => setAuthTokenSecondary(e.target.value)}
            helperText="Second test user, enables cross-user BOLA tests"
          />
        </Grid>
        <Grid item xs={12}>
          <Typography variant="subtitle1">Enabled detectors</Typography>
          <Box sx={{ display: 'flex', flexWrap: 'wrap', gap: 1 }}>
            {DETECTORS.map((d) => (
              <FormControlLabel
                key={d.id}
                control={<Checkbox checked={detectors[d.id]} onChange={(e) => setDetectors({ ...detectors, [d.id]: e.target.checked })} />}
                label={d.label}
              />
            ))}
          </Box>
        </Grid>
        <Grid item xs={12}>
          <Accordion disableGutters>
            <AccordionSummary expandIcon={<ExpandMore />}>
              <Typography>Advanced options</Typography>
            </AccordionSummary>
            <AccordionDetails>
              <Grid container spacing={2}>
                <Grid item xs={12}>
                  <TextField
                    fullWidth
                    label="Custom headers (JSON)"
                    placeholder='{"X-Tenant": "demo"}'
                    value={customHeaders}
                    onChange={(e) => setCustomHeaders(e.target.value)}
                  />
                </Grid>
                <Grid item xs={6}>
                  <TextField
                    fullWidth
                    type="number"
                    label="Max concurrent endpoints"
                    inputProps={{ min: 1, max: 10 }}
                    value={maxConcurrent}
                    onChange={(e) => setMaxConcurrent(Number(e.target.value))}
                  />
                </Grid>
                <Grid item xs={6}>
                  <TextField
                    fullWidth
                    type="number"
                    label="Request timeout (s)"
                    inputProps={{ min: 1, max: 120 }}
                    value={timeout}
                    onChange={(e) => setTimeoutValue(Number(e.target.value))}
                  />
                </Grid>
              </Grid>
            </AccordionDetails>
          </Accordion>
        </Grid>
        <Grid item xs={12}>
          <Button
            variant="contained"
            size="large"
            fullWidth
            startIcon={loading ? <CircularProgress size={20} /> : <PlayArrow />}
            onClick={submit}
            disabled={loading || !specFile || !targetUrl || enabled.length === 0}
          >
            {loading ? 'Starting Scan...' : 'Start Security Scan'}
          </Button>
        </Grid>
      </Grid>
    </Paper>
  );
};

export default ScanForm;
