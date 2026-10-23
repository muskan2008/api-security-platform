import React from 'react';
import { Box, Button, Card, CardActions, CardContent, Chip, Grid, LinearProgress, Paper, Typography } from '@mui/material';
import { Delete, Download, Refresh } from '@mui/icons-material';
import { formatDate, statusColor } from './common';

const ScanList = ({ scans, onRefresh, onView, onDownload, onDelete }) => (
  <Box>
    <Box sx={{ display: 'flex', justifyContent: 'space-between', mb: 2 }}>
      <Typography variant="h5">Security Scans</Typography>
      <Button startIcon={<Refresh />} onClick={onRefresh}>
        Refresh
      </Button>
    </Box>
    <Grid container spacing={2}>
      {scans.length === 0 ? (
        <Grid item xs={12}>
          <Paper sx={{ p: 4, textAlign: 'center' }}>
            <Typography color="text.secondary">No scans yet. Start a new scan to begin testing.</Typography>
          </Paper>
        </Grid>
      ) : (
        scans.map((scan) => {
          const finished = scan.status === 'completed' || scan.status === 'failed';
          return (
            <Grid item xs={12} md={6} key={scan.scan_id}>
              <Card>
                <CardContent>
                  <Box sx={{ display: 'flex', justifyContent: 'space-between' }}>
                    <Typography variant="h6">Scan #{scan.scan_id}</Typography>
                    <Chip label={scan.status} color={statusColor(scan.status)} size="small" />
                  </Box>
                  <Typography color="text.secondary">{scan.target_url}</Typography>
                  <Typography variant="caption" color="text.secondary">
                    {formatDate(scan.created_at)} · source: {scan.source}
                  </Typography>
                  <Box sx={{ display: 'flex', gap: 2, mt: 1, flexWrap: 'wrap' }}>
                    <Typography variant="body2">Endpoints: {scan.total_endpoints}</Typography>
                    <Typography variant="body2">Requests: {scan.total_tests}</Typography>
                    <Typography variant="body2" color={scan.total_vulnerabilities > 0 ? 'error' : 'success.main'}>
                      Findings: {scan.total_vulnerabilities} ({scan.critical_count} critical, {scan.high_count} high)
                    </Typography>
                  </Box>
                  {!finished && <LinearProgress sx={{ mt: 2 }} />}
                </CardContent>
                <CardActions sx={{ flexWrap: 'wrap' }}>
                  <Button size="small" onClick={() => onView(scan.scan_id)} disabled={!finished}>
                    View Details
                  </Button>
                  {finished &&
                    ['json', 'html', 'pdf'].map((fmt) => (
                      <Button key={fmt} size="small" startIcon={<Download />} onClick={() => onDownload(scan.scan_id, fmt)}>
                        {fmt.toUpperCase()}
                      </Button>
                    ))}
                  {finished && (
                    <Button size="small" color="error" startIcon={<Delete />} onClick={() => onDelete(scan.scan_id)}>
                      Delete
                    </Button>
                  )}
                </CardActions>
              </Card>
            </Grid>
          );
        })
      )}
    </Grid>
  </Box>
);

export default ScanList;
