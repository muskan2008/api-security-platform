import React, { useState } from 'react';
import {
  Alert,
  Box,
  Button,
  Card,
  CardContent,
  Chip,
  Dialog,
  DialogActions,
  DialogContent,
  DialogTitle,
  Grid,
  Paper,
  Table,
  TableBody,
  TableCell,
  TableContainer,
  TableHead,
  TableRow,
  Typography,
} from '@mui/material';
import { CheckCircle, Download } from '@mui/icons-material';
import { SEVERITIES, SeverityChip, SeverityIcon, formatDate, severityColors } from './common';

const ScanResults = ({ scan, onDownload, onToggleFalsePositive }) => {
  const [selected, setSelected] = useState(null);
  const [busyId, setBusyId] = useState(null);
  const results = scan.results || {};
  const vulns = results.vulnerabilities || [];

  const toggle = async (vuln) => {
    setBusyId(vuln.id);
    try {
      await onToggleFalsePositive(scan.scan_id, vuln);
    } finally {
      setBusyId(null);
    }
  };

  return (
    <Box>
      <Box sx={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', mb: 1 }}>
        <Typography variant="h5">Scan Results: #{scan.scan_id}</Typography>
        <Box>
          {['json', 'html', 'pdf'].map((fmt) => (
            <Button key={fmt} size="small" startIcon={<Download />} onClick={() => onDownload(scan.scan_id, fmt)}>
              {fmt.toUpperCase()}
            </Button>
          ))}
        </Box>
      </Box>
      <Typography variant="body2" color="text.secondary" sx={{ mb: 2 }}>
        {scan.target_url} · {formatDate(scan.completed_at)} · {scan.total_endpoints} endpoints · {scan.total_tests} HTTP requests ·{' '}
        {scan.duration_seconds ?? '-'} s
      </Typography>

      {results.errors?.length > 0 && (
        <Alert severity="warning" sx={{ mb: 2 }}>
          {results.errors.length} scan error(s): {results.errors.slice(0, 3).join(' | ')}
        </Alert>
      )}

      <Grid container spacing={2} sx={{ mb: 3 }}>
        {SEVERITIES.map((severity) => (
          <Grid item xs={6} md={3} key={severity}>
            <Card sx={{ borderLeft: `4px solid ${severityColors[severity]}` }}>
              <CardContent>
                <Typography variant="h4">{results.summary?.[severity] || 0}</Typography>
                <Typography variant="body2" color="text.secondary">
                  {severity.charAt(0).toUpperCase() + severity.slice(1)}
                </Typography>
              </CardContent>
            </Card>
          </Grid>
        ))}
      </Grid>

      <Paper>
        <TableContainer>
          <Table size="small">
            <TableHead>
              <TableRow>
                <TableCell>Severity</TableCell>
                <TableCell>Title</TableCell>
                <TableCell>Endpoint</TableCell>
                <TableCell>OWASP</TableCell>
                <TableCell>Confidence</TableCell>
                <TableCell />
              </TableRow>
            </TableHead>
            <TableBody>
              {vulns.length === 0 ? (
                <TableRow>
                  <TableCell colSpan={6} align="center">
                    <Box sx={{ py: 4 }}>
                      <CheckCircle sx={{ fontSize: 48, color: 'success.main' }} />
                      <Typography sx={{ mt: 1 }}>No vulnerabilities detected</Typography>
                    </Box>
                  </TableCell>
                </TableRow>
              ) : (
                vulns.map((vuln, idx) => (
                  <TableRow key={vuln.id ?? idx} hover sx={vuln.is_false_positive ? { opacity: 0.5 } : undefined}>
                    <TableCell>
                      <SeverityChip severity={vuln.severity} />
                    </TableCell>
                    <TableCell>
                      {vuln.title}
                      {vuln.is_false_positive && <Chip label="False positive" size="small" variant="outlined" sx={{ ml: 1 }} />}
                    </TableCell>
                    <TableCell>
                      <code>{vuln.endpoint}</code>
                    </TableCell>
                    <TableCell>{vuln.owasp_category?.split(' ')[0]}</TableCell>
                    <TableCell>{vuln.confidence}</TableCell>
                    <TableCell sx={{ whiteSpace: 'nowrap' }}>
                      <Button size="small" onClick={() => setSelected(vuln)}>
                        Details
                      </Button>
                      {onToggleFalsePositive && vuln.id != null && (
                        <Button size="small" color="inherit" disabled={busyId === vuln.id} onClick={() => toggle(vuln)}>
                          {vuln.is_false_positive ? 'Undo false positive' : 'Mark as false positive'}
                        </Button>
                      )}
                    </TableCell>
                  </TableRow>
                ))
              )}
            </TableBody>
          </Table>
        </TableContainer>
      </Paper>

      <Dialog open={Boolean(selected)} onClose={() => setSelected(null)} maxWidth="md" fullWidth>
        {selected && (
          <>
            <DialogTitle>
              <Box sx={{ display: 'flex', alignItems: 'center', gap: 1 }}>
                <SeverityIcon severity={selected.severity} />
                {selected.title}
              </Box>
            </DialogTitle>
            <DialogContent>
              <Typography variant="subtitle2" color="text.secondary">
                OWASP Category
              </Typography>
              <Typography paragraph>{selected.owasp_category}</Typography>
              <Typography variant="subtitle2" color="text.secondary">
                Endpoint
              </Typography>
              <Typography paragraph>
                <code>{selected.endpoint}</code>
              </Typography>
              <Typography variant="subtitle2" color="text.secondary">
                Description
              </Typography>
              <Typography paragraph>{selected.description}</Typography>
              <Alert severity="info" sx={{ mt: 2, whiteSpace: 'pre-line' }}>
                <Typography variant="subtitle2">Remediation</Typography>
                <Typography variant="body2">{selected.remediation}</Typography>
              </Alert>
              <Typography sx={{ mt: 2 }} color="text.secondary">
                {selected.cwe_id && `CWE: ${selected.cwe_id} · `}
                {selected.cvss_score && `CVSS: ${selected.cvss_score} · `}
                Confidence: {selected.confidence} · Detector: {selected.detector}
              </Typography>
              {selected.evidence && (
                <>
                  <Typography variant="subtitle2" color="text.secondary" sx={{ mt: 2 }}>
                    Evidence (sensitive values redacted)
                  </Typography>
                  <Box component="pre" sx={{ bgcolor: '#263238', color: '#eceff1', p: 1.5, borderRadius: 1, overflowX: 'auto', fontSize: 12 }}>
                    {JSON.stringify(selected.evidence, null, 2)}
                  </Box>
                </>
              )}
            </DialogContent>
            <DialogActions>
              <Button onClick={() => setSelected(null)}>Close</Button>
            </DialogActions>
          </>
        )}
      </Dialog>
    </Box>
  );
};

export default ScanResults;
