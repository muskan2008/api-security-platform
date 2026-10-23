"""
PDF Report Generator using ReportLab
Generates professional PDF security reports
"""
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4, letter
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import inch
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, PageBreak
from reportlab.platypus.flowables import HRFlowable
from datetime import datetime
from typing import Optional
from xml.sax.saxutils import escape
import json
import os

from ..core.config import settings
from .report_generator import ReportGenerator

class PDFReportGenerator:
    """Generates PDF security scan reports"""

    def __init__(self, output_dir: str = "./reports"):
        self.output_dir = output_dir
        os.makedirs(output_dir, exist_ok=True)
        self.styles = getSampleStyleSheet()
        self._setup_custom_styles()

    def _setup_custom_styles(self):
        """Setup custom paragraph styles"""
        self.styles.add(ParagraphStyle(
            name='ReportTitle',
            parent=self.styles['Heading1'],
            fontSize=24,
            spaceAfter=30,
            textColor=colors.HexColor('#1a237e')
        ))
        self.styles.add(ParagraphStyle(
            name='SectionHeader',
            parent=self.styles['Heading2'],
            fontSize=16,
            spaceBefore=20,
            spaceAfter=10,
            textColor=colors.HexColor('#1565c0')
        ))
        self.styles.add(ParagraphStyle(
            name='Critical',
            parent=self.styles['Normal'],
            textColor=colors.HexColor('#d32f2f'),
            fontName='Helvetica-Bold'
        ))
        self.styles.add(ParagraphStyle(
            name='High',
            parent=self.styles['Normal'],
            textColor=colors.HexColor('#f57c00'),
            fontName='Helvetica-Bold'
        ))
        self.styles.add(ParagraphStyle(
            name='Medium',
            parent=self.styles['Normal'],
            textColor=colors.HexColor('#fbc02d'),
            fontName='Helvetica-Bold'
        ))
        self.styles.add(ParagraphStyle(
            name='Low',
            parent=self.styles['Normal'],
            textColor=colors.HexColor('#388e3c'),
            fontName='Helvetica-Bold'
        ))

    def generate(self, scan_result, filename: Optional[str] = None) -> str:
        """Generate PDF report from scan result"""
        if filename is None:
            filename = f"report_{scan_result.scan_id}.pdf"

        filepath = os.path.join(self.output_dir, filename)
        doc = SimpleDocTemplate(
            filepath,
            pagesize=A4,
            rightMargin=50,
            leftMargin=50,
            topMargin=50,
            bottomMargin=50
        )

        story = []

        # Title
        story.append(Paragraph(
            "API Security Scan Report",
            self.styles['ReportTitle']
        ))

        # Subtitle with project info
        story.append(Paragraph(
            "BITS Pilani MTech Dissertation Project<br/>"
            "Cloud-Based Automated API Security Testing Platform",
            self.styles['Normal']
        ))
        story.append(Spacer(1, 20))

        # Scan Information Table
        story.append(Paragraph("Scan Information", self.styles['SectionHeader']))
        story.append(HRFlowable(width="100%", thickness=1, color=colors.HexColor('#1565c0')))
        story.append(Spacer(1, 10))

        scan_info = [
            ["Scan ID", scan_result.scan_id],
            ["Target URL", scan_result.target_url],
            ["Status", scan_result.status.upper()],
            ["Started", scan_result.started_at.strftime("%Y-%m-%d %H:%M:%S")],
            ["Completed", scan_result.completed_at.strftime("%Y-%m-%d %H:%M:%S") if scan_result.completed_at else "N/A"],
            ["Duration", f"{(scan_result.completed_at - scan_result.started_at).total_seconds():.2f}s" if scan_result.completed_at else "N/A"],
            ["Endpoints Scanned", str(scan_result.total_endpoints)],
            ["HTTP Test Requests", str(scan_result.total_tests)],
        ]

        info_table = Table(scan_info, colWidths=[2*inch, 4*inch])
        info_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (0, -1), colors.HexColor('#e3f2fd')),
            ('TEXTCOLOR', (0, 0), (-1, -1), colors.black),
            ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
            ('FONTNAME', (0, 0), (0, -1), 'Helvetica-Bold'),
            ('FONTSIZE', (0, 0), (-1, -1), 10),
            ('BOTTOMPADDING', (0, 0), (-1, -1), 8),
            ('TOPPADDING', (0, 0), (-1, -1), 8),
            ('GRID', (0, 0), (-1, -1), 0.5, colors.grey),
        ]))
        story.append(info_table)
        story.append(Spacer(1, 20))

        # Executive Summary
        story.append(Paragraph("Executive Summary", self.styles['SectionHeader']))
        story.append(HRFlowable(width="100%", thickness=1, color=colors.HexColor('#1565c0')))
        story.append(Spacer(1, 10))

        summary_data = [
            ["Severity", "Count", "Percentage"],
            ["Critical", str(scan_result.critical_count), f"{(scan_result.critical_count/max(scan_result.vulnerability_count,1)*100):.1f}%"],
            ["High", str(scan_result.high_count), f"{(scan_result.high_count/max(scan_result.vulnerability_count,1)*100):.1f}%"],
            ["Medium", str(scan_result.medium_count), f"{(scan_result.medium_count/max(scan_result.vulnerability_count,1)*100):.1f}%"],
            ["Low", str(scan_result.low_count), f"{(scan_result.low_count/max(scan_result.vulnerability_count,1)*100):.1f}%"],
            ["TOTAL", str(scan_result.vulnerability_count), "100%"],
        ]

        summary_table = Table(summary_data, colWidths=[2*inch, 1.5*inch, 1.5*inch])
        summary_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#1565c0')),
            ('TEXTCOLOR', (0, 0), (-1, 0), colors.white),
            ('BACKGROUND', (0, 1), (0, 1), colors.HexColor('#ffcdd2')),  # Critical
            ('BACKGROUND', (0, 2), (0, 2), colors.HexColor('#ffe0b2')),  # High
            ('BACKGROUND', (0, 3), (0, 3), colors.HexColor('#fff9c4')),  # Medium
            ('BACKGROUND', (0, 4), (0, 4), colors.HexColor('#c8e6c9')),  # Low
            ('BACKGROUND', (0, 5), (-1, 5), colors.HexColor('#e0e0e0')),  # Total
            ('ALIGN', (0, 0), (-1, -1), 'CENTER'),
            ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
            ('FONTNAME', (0, -1), (-1, -1), 'Helvetica-Bold'),
            ('FONTSIZE', (0, 0), (-1, -1), 11),
            ('BOTTOMPADDING', (0, 0), (-1, -1), 10),
            ('TOPPADDING', (0, 0), (-1, -1), 10),
            ('GRID', (0, 0), (-1, -1), 1, colors.white),
        ]))
        story.append(summary_table)
        story.append(Spacer(1, 20))

        # OWASP Coverage
        story.append(Paragraph("OWASP API Security Top 10 Coverage", self.styles['SectionHeader']))
        story.append(HRFlowable(width="100%", thickness=1, color=colors.HexColor('#1565c0')))
        story.append(Spacer(1, 10))

        owasp_data = [
            ["OWASP ID", "Category", "Findings"],
            *[
                [c["id"], c["name"], str(c["findings"])]
                for c in ReportGenerator._coverage(scan_result)
            ],
        ]

        owasp_table = Table(owasp_data, colWidths=[1.2*inch, 3.5*inch, 1*inch])
        owasp_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#1565c0')),
            ('TEXTCOLOR', (0, 0), (-1, 0), colors.white),
            ('BACKGROUND', (-1, 1), (-1, -1), colors.HexColor('#c8e6c9')),
            ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
            ('ALIGN', (-1, 0), (-1, -1), 'CENTER'),
            ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
            ('FONTSIZE', (0, 0), (-1, -1), 9),
            ('BOTTOMPADDING', (0, 0), (-1, -1), 8),
            ('TOPPADDING', (0, 0), (-1, -1), 8),
            ('GRID', (0, 0), (-1, -1), 0.5, colors.grey),
        ]))
        story.append(owasp_table)

        # Detailed Findings
        if scan_result.vulnerabilities:
            story.append(PageBreak())
            story.append(Paragraph("Detailed Findings", self.styles['SectionHeader']))
            story.append(HRFlowable(width="100%", thickness=1, color=colors.HexColor('#1565c0')))
            story.append(Spacer(1, 10))

            for i, vuln in enumerate(scan_result.vulnerabilities, 1):
                severity_style = vuln.severity.capitalize()
                if severity_style not in ['Critical', 'High', 'Medium', 'Low']:
                    severity_style = 'Normal'

                # Finding header
                story.append(Paragraph(
                    f"<b>Finding #{i}: {escape(vuln.title)}</b>",
                    self.styles.get(severity_style, self.styles['Normal'])
                ))
                story.append(Spacer(1, 5))

                # Finding details table
                finding_data = [
                    ["Severity", vuln.severity.upper()],
                    ["OWASP Category", vuln.owasp_category],
                    ["CWE ID", vuln.cwe_id or "N/A"],
                    ["CVSS", vuln.cvss_score or "N/A"],
                    ["Confidence", (vuln.confidence or "N/A").upper()],
                    ["Endpoint", f"{vuln.endpoint_method} {vuln.endpoint_path}"],
                ]

                finding_table = Table(finding_data, colWidths=[1.5*inch, 4.5*inch])

                # Set severity color
                severity_colors = {
                    'critical': colors.HexColor('#ffcdd2'),
                    'high': colors.HexColor('#ffe0b2'),
                    'medium': colors.HexColor('#fff9c4'),
                    'low': colors.HexColor('#c8e6c9'),
                }
                sev_color = severity_colors.get(vuln.severity.lower(), colors.white)

                finding_table.setStyle(TableStyle([
                    ('BACKGROUND', (0, 0), (0, -1), colors.HexColor('#f5f5f5')),
                    ('BACKGROUND', (1, 0), (1, 0), sev_color),
                    ('FONTNAME', (0, 0), (0, -1), 'Helvetica-Bold'),
                    ('FONTSIZE', (0, 0), (-1, -1), 9),
                    ('BOTTOMPADDING', (0, 0), (-1, -1), 6),
                    ('TOPPADDING', (0, 0), (-1, -1), 6),
                    ('GRID', (0, 0), (-1, -1), 0.5, colors.grey),
                ]))
                story.append(finding_table)
                story.append(Spacer(1, 5))

                # Description
                story.append(Paragraph("<b>Description:</b>", self.styles['Normal']))
                story.append(Paragraph(escape(vuln.description[:800]), self.styles['Normal']))
                story.append(Spacer(1, 5))

                # Remediation
                story.append(Paragraph("<b>Remediation:</b>", self.styles['Normal']))
                story.append(Paragraph(escape(vuln.remediation[:800]).replace("\n", "<br/>"), self.styles['Normal']))
                if vuln.evidence:
                    evidence_text = json.dumps(vuln.evidence, default=str)[:600]
                    story.append(Spacer(1, 5))
                    story.append(Paragraph("<b>Evidence (redacted):</b>", self.styles['Normal']))
                    story.append(Paragraph(f"<font face='Courier' size='7'>{escape(evidence_text)}</font>", self.styles['Normal']))
                story.append(Spacer(1, 15))

        # Footer section
        story.append(PageBreak())
        story.append(Paragraph("Report Information", self.styles['SectionHeader']))
        story.append(HRFlowable(width="100%", thickness=1, color=colors.HexColor('#1565c0')))
        story.append(Spacer(1, 10))

        story.append(Paragraph(
            f"<b>Generated:</b> {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}<br/>"
            f"<b>Platform:</b> API Security Testing Platform v{settings.APP_VERSION}<br/>"
            f"<b>Student:</b> Muskan Sabharwal (2024TM93561)<br/>"
            f"<b>Institution:</b> BITS Pilani - MTech in Software Engineering<br/>"
            f"<b>Course:</b> SE ZG628T - Dissertation Project",
            self.styles['Normal']
        ))
        story.append(Spacer(1, 20))

        story.append(Paragraph(
            "<b>Disclaimer:</b> This report is generated by an automated security testing tool. "
            "Findings should be verified manually before taking remediation actions. "
            "This tool is designed for authorized security testing only.",
            self.styles['Normal']
        ))

        # Build PDF
        doc.build(story)
        return filepath
