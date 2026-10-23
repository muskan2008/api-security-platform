import React, { useCallback, useEffect, useState } from 'react';
import {
  Alert,
  Box,
  Button,
  Card,
  CardContent,
  Checkbox,
  Grid,
  List,
  ListItem,
  ListItemText,
  MenuItem,
  Paper,
  Select,
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableRow,
  Typography,
} from '@mui/material';
import { CompareArrows, Refresh } from '@mui/icons-material';
import { SEVERITIES, SeverityChip, formatDate, severityColors } from './common';
import { errorMessage, history } from '../services/api';

const TrendChart = ({ trends }) => {
  if (!trends.length) {
    return <Typography color="text.secondary">No finished scans in this period.</Typography>;
  }
  const max = Math.max(1, ...trends.map((t) => t.total_vulnerabilities));
  return (
    <Box sx={{ display: 'flex', alignItems: 'flex-end', gap: 1, height: 180, overflowX: 'auto', pt: 1 }} data-testid="trend-chart">
      {trends.map((t) => (
        <Box key={t.date} sx={{ display: 'flex', flexDirection: 'column', alignItems: 'center', minWidth: 48 }}>
          <Typography variant="caption">{t.total_vulnerabilities}</Typography>
          <Box sx={{ display: 'flex', flexDirection: 'column-reverse', width: 28, height: 140 * (t.total_vulnerabilities / max) || 2 }}>
            {SEVERITIES.map((sev) => (
              <Box
                key={sev}
                title={`${sev}: ${t[sev]}`}
                sx={{ bgcolor: severityColors[sev], height: `${(t[sev] / Math.max(1, t.total_vulnerabilities)) * 100}%` }}
              />
            ))}
          </Box>
          <Typography variant="caption" color="text.secondary">
            {t.date.slice(5)}
          </Typography>
        </Box>
      ))}
    </Box>
  );
};

const FindingList = ({ title, items, color }) => (
  <Grid item xs={12} md={4}>
    <Typography variant="subtitle1" sx={{ color }}>
      {title} ({items.length})
    </Typography>
    <List dense>
      {items.map((v, i) => (
        <ListItem key={i} disableGutters>
          <ListItemText primary={v.title} secondary={`${v.endpoint} · ${v.owasp_category.split(' ')[0]}`} />
          <SeverityChip severity={v.severity} />
        </ListItem>
      ))}
    </List>
  </Grid>
);

const ScanHistory = ({ onView }) => {
  const [entries, setEntries] = useState([]);
  const [trends, setTrends] = useState(null);
  const [stats, setStats] = useState(null);
  const [days, setDays] = useState(30);
  const [picked, setPicked] = useState([]);
  const [comparison, setComparison] = useState(null);
  const [error, setError] = useState(null);

  const load = useCallback(async () => {
    try {
      const [h, t, s] = await Promise.all([history.list({ limit: 100 }), history.trends(days), history.stats()]);
      setEntries(h);
      setTrends(t);
      setStats(s);
      setError(null);
    } catch (err) {
      setError(errorMessage(err, 'Failed to load history'));
    }
  }, [days]);

  useEffect(() => {
    load();
  }, [load]);

  const toggle = (id) =>
    setPicked((prev) => (prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id].slice(-2)));

  const compare = async () => {
    // Baseline = older scan, so "new" means introduced since the baseline
    const [a, b] = [...picked].sort(
      (x, y) => new Date(entries.find((e) => e.scan_id === x).started_at) - new Date(entries.find((e) => e.scan_id === y).started_at)
    );
    try {
      setComparison(await history.compare(a, b));
    } catch (err) {
      setError(errorMessage(err, 'Comparison failed'));
    }
  };

  return (
    <Box>
      <Box sx={{ display: 'flex', justifyContent: 'space-between', mb: 2 }}>
        <Typography variant="h5">History &amp; Trends</Typography>
        <Button startIcon={<Refresh />} onClick={load}>
          Refresh
        </Button>
      </Box>
      {error && (
        <Alert severity="error" sx={{ mb: 2 }}>
          {error}
        </Alert>
      )}

      {stats && (
        <Grid container spacing={2} sx={{ mb: 2 }}>
          {[
            ['Finished scans', stats.total_scans],
            ['Total findings', stats.total_vulnerabilities_found],
            ['Unique targets', stats.unique_targets],
            ['Avg duration (s)', stats.average_scan_duration_seconds],
          ].map(([label, value]) => (
            <Grid item xs={6} md={3} key={label}>
              <Card>
                <CardContent>
                  <Typography variant="h5">{value}</Typography>
                  <Typography variant="body2" color="text.secondary">
                    {label}
                  </Typography>
                </CardContent>
              </Card>
            </Grid>
          ))}
        </Grid>
      )}

      <Paper sx={{ p: 2, mb: 2 }}>
        <Box sx={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
          <Typography variant="h6">Vulnerability trend</Typography>
          <Select size="small" value={days} onChange={(e) => setDays(e.target.value)}>
            {[7, 30, 90, 365].map((d) => (
              <MenuItem key={d} value={d}>
                Last {d} days
              </MenuItem>
            ))}
          </Select>
        </Box>
        {trends && <TrendChart trends={trends.trends} />}
      </Paper>

      <Paper sx={{ p: 2, mb: 2 }}>
        <Box sx={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
          <Typography variant="h6">Scan history</Typography>
          <Button variant="outlined" startIcon={<CompareArrows />} disabled={picked.length !== 2} onClick={compare}>
            Compare selected
          </Button>
        </Box>
        <Table size="small">
          <TableHead>
            <TableRow>
              <TableCell padding="checkbox" />
              <TableCell>Scan</TableCell>
              <TableCell>Target</TableCell>
              <TableCell>Date</TableCell>
              <TableCell>Source</TableCell>
              {SEVERITIES.map((s) => (
                <TableCell key={s} sx={{ color: severityColors[s] }}>
                  {s}
                </TableCell>
              ))}
              <TableCell>Total</TableCell>
            </TableRow>
          </TableHead>
          <TableBody>
            {entries.map((e) => (
              <TableRow key={e.scan_id} hover>
                <TableCell padding="checkbox">
                  <Checkbox checked={picked.includes(e.scan_id)} onChange={() => toggle(e.scan_id)} />
                </TableCell>
                <TableCell>
                  <Button size="small" onClick={() => onView(e.scan_id)}>
                    {e.scan_id}
                  </Button>
                </TableCell>
                <TableCell>{e.target_url}</TableCell>
                <TableCell>{formatDate(e.started_at)}</TableCell>
                <TableCell>{e.source}</TableCell>
                <TableCell>{e.critical_count}</TableCell>
                <TableCell>{e.high_count}</TableCell>
                <TableCell>{e.medium_count}</TableCell>
                <TableCell>{e.low_count}</TableCell>
                <TableCell>{e.total_vulnerabilities}</TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
      </Paper>

      {comparison && (
        <Paper sx={{ p: 2 }} data-testid="comparison">
          <Typography variant="h6">
            Comparison: {comparison.scan1.id} → {comparison.scan2.id}
          </Typography>
          <Alert severity={comparison.changes.total > 0 ? 'warning' : 'success'} sx={{ my: 1 }}>
            {comparison.summary}. {comparison.recommendation}
          </Alert>
          <Grid container spacing={2}>
            <FindingList title="New" items={comparison.new_vulnerabilities} color="error.main" />
            <FindingList title="Fixed" items={comparison.fixed_vulnerabilities} color="success.main" />
            <FindingList title="Unchanged" items={comparison.unchanged_vulnerabilities} color="text.secondary" />
          </Grid>
        </Paper>
      )}
    </Box>
  );
};

export default ScanHistory;
