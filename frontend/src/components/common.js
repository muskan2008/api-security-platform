import React from 'react';
import { Chip } from '@mui/material';
import { CheckCircle, Error as ErrorIcon, Info, Warning } from '@mui/icons-material';

export const severityColors = {
  critical: '#d32f2f',
  high: '#f57c00',
  medium: '#fbc02d',
  low: '#388e3c',
  info: '#1976d2',
};

export const SEVERITIES = ['critical', 'high', 'medium', 'low'];

export const DETECTORS = [
  { id: 'bola', label: 'BOLA (API1)' },
  { id: 'auth', label: 'Authentication (API2)' },
  { id: 'data_exposure', label: 'Data Exposure (API3)' },
  { id: 'rate_limit', label: 'Rate Limiting (API4)' },
  { id: 'injection', label: 'Injection (API8)' },
  { id: 'misconfig', label: 'Misconfiguration (API8)' },
];

export const SeverityIcon = ({ severity }) => {
  const style = { color: severityColors[severity] || '#666' };
  switch (severity) {
    case 'critical':
      return <ErrorIcon style={style} />;
    case 'high':
      return <Warning style={style} />;
    case 'medium':
      return <Info style={style} />;
    default:
      return <CheckCircle style={style} />;
  }
};

export const SeverityChip = ({ severity }) => (
  <Chip
    icon={<SeverityIcon severity={severity} />}
    label={severity}
    size="small"
    sx={{ backgroundColor: `${severityColors[severity] || '#999'}20`, color: severityColors[severity] }}
  />
);

export const statusColor = (status) =>
  ({ completed: 'success', running: 'primary', failed: 'error', pending: 'default' }[status] || 'default');

export const formatDate = (value) => (value ? new Date(value.endsWith('Z') ? value : `${value}Z`).toLocaleString() : '-');
