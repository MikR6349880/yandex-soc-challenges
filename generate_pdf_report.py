#!/usr/bin/env python3
"""
Генерация финального отчета об инциденте в PDF формате
Упрощенная версия с базовыми шрифтами
"""

import os
from datetime import datetime
from fpdf import FPDF


def generate_simple_pdf_report():
    logs_dir = os.path.join(os.path.expanduser('~'), 'incident_logs')
    pdf_file = os.path.join(logs_dir, 'INCIDENT_ANALYSIS_REPORT.pdf')
    
    # Create PDF
    pdf = FPDF()
    pdf.add_page()
    pdf.set_auto_page_break(auto=True, margin=15)
    
    # Title (используем только латинские символы для заголовка)
    pdf.set_font('Arial', 'B', 16)
    pdf.cell(0, 10, 'INCIDENT ANALYSIS REPORT', 0, 1, 'C')
    pdf.ln(5)
    
    # Metadata
    pdf.set_font('Arial', '', 11)
    pdf.cell(0, 6, f'Incident Date: 2024-02-02', 0, 1)
    pdf.cell(0, 6, f'Compromise Time: 18:26:42', 0, 1)
    pdf.cell(0, 6, f'Employee: johndoe', 0, 1)
    pdf.cell(0, 6, f'Analyst: Mikhail', 0, 1)
    pdf.cell(0, 6, f'Report Date: {datetime.now().strftime("%Y-%m-%d %H:%M:%S")}', 0, 1)
    pdf.ln(10)
    
    # EXECUTIVE SUMMARY
    pdf.set_font('Arial', 'B', 12)
    pdf.cell(0, 10, 'EXECUTIVE SUMMARY', 0, 1)
    pdf.set_font('Arial', '', 11)
    pdf.multi_cell(0, 5, 'Successful phishing attack using Living Off The Land techniques. Attacker gained access through malicious file Invoice.pdf.exe disguised as PDF document. Conducted system reconnaissance, credential search and Windows services manipulation.')
    pdf.ln(10)
    
    # ANALYSIS PROCESS
    pdf.add_page()
    pdf.set_font('Arial', 'B', 12)
    pdf.cell(0, 10, '1. TELEMETRY ANALYSIS PROCESS', 0, 1)
    
    pdf.set_font('Arial', 'B', 11)
    pdf.cell(0, 8, '1.1. Data Sources:', 0, 1)
    pdf.set_font('Arial', '', 11)
    pdf.cell(5)
    pdf.multi_cell(0, 5, '• win_events_process_audit.csv - process audit (6,351 records)')
    pdf.cell(5)
    pdf.multi_cell(0, 5, '• network_extra_process_connections.csv - network connections (421 records)')
    pdf.cell(5)
    pdf.multi_cell(0, 5, '• win_events_powershell_logs.csv - PowerShell logs (105 records)')
    pdf.cell(5)
    pdf.multi_cell(0, 5, '• processes_running_processes.csv - running processes (397 records)')
    
    pdf.set_font('Arial', 'B', 11)
    pdf.cell(0, 8, '1.2. Methodology:', 0, 1)
    pdf.set_font('Arial', '', 11)
    pdf.cell(5)
    pdf.multi_cell(0, 5, '• Timeline analysis for compromise detection')
    pdf.cell(5)
    pdf.multi_cell(0, 5, '• Process chain reconstruction')
    pdf.cell(5)
    pdf.multi_cell(0, 5, '• Network activity analysis')
    pdf.cell(5)
    pdf.multi_cell(0, 5, '• Anomaly and IoC detection')
    
    # KEY FINDINGS
    pdf.add_page()
    pdf.set_font('Arial', 'B', 12)
    pdf.cell(0, 10, '2. KEY FINDINGS', 0, 1)
    
    pdf.set_font('Arial', 'B', 11)
    pdf.cell(0, 8, '2.1. Attack Vector:', 0, 1)
    pdf.set_font('Arial', '', 11)
    pdf.cell(5)
    pdf.multi_cell(0, 5, '• Malicious file: Invoice.pdf.exe')
    pdf.cell(5)
    pdf.multi_cell(0, 5, '• Path: C:\\Users\\johndoe\\Downloads\\Invoice\\Invoice\\')
    pdf.cell(5)
    pdf.multi_cell(0, 5, '• Delivery: Phishing via Firefox browser')
    pdf.cell(5)
    pdf.multi_cell(0, 5, '• Social engineering: Disguised as PDF document')
    
    pdf.set_font('Arial', 'B', 11)
    pdf.cell(0, 8, '2.2. Attacker Tools (LOLBins):', 0, 1)
    # Table
    pdf.set_font('Arial', 'B', 10)
    pdf.cell(60, 8, 'Tool', 1, 0, 'C')
    pdf.cell(30, 8, 'Count', 1, 0, 'C')
    pdf.cell(100, 8, 'Purpose', 1, 1, 'C')
    
    pdf.set_font('Arial', '', 9)
    tools = [
        ('cmd.exe', '785', 'Command line'),
        ('reg.exe', '2,504', 'Registry operations'),
        ('findstr.exe', '1,947', 'Data search'),
        ('sc.exe', '525', 'Service management'),
        ('powershell.exe', '13', 'Script execution')
    ]
    
    for tool, count, purpose in tools:
        pdf.cell(60, 8, tool, 1, 0)
        pdf.cell(30, 8, count, 1, 0, 'C')
        pdf.cell(100, 8, purpose, 1, 1)
    
    pdf.ln(10)
    
    pdf.set_font('Arial', 'B', 11)
    pdf.cell(0, 8, '2.3. C&C Infrastructure:', 0, 1)
    pdf.set_font('Arial', '', 11)
    pdf.cell(5)
    pdf.multi_cell(0, 5, '• Primary C&C server: 212.118.39.217:9090')
    pdf.cell(5)
    pdf.multi_cell(0, 5, '• Connections: 3 direct from Invoice.pdf.exe')
    pdf.cell(5)
    pdf.multi_cell(0, 5, '• Port: 9090 (non-standard, common for C&C)')
    
    # DEFENSE EVASION
    pdf.add_page()
    pdf.set_font('Arial', 'B', 12)
    pdf.cell(0, 10, '3. DEFENSE EVASION TECHNIQUES', 0, 1)
    
    pdf.set_font('Arial', 'B', 11)
    pdf.cell(0, 8, '3.1. Windows Defender Bypass:', 0, 1)
    pdf.set_font('Arial', '', 11)
    pdf.cell(5)
    pdf.multi_cell(0, 5, '• Masquerading as legitimate file (.pdf.exe)')
    pdf.cell(5)
    pdf.multi_cell(0, 5, '• Using system utilities (LOLBins)')
    pdf.cell(5)
    pdf.multi_cell(0, 5, '• Mimicking administrative activity')
    pdf.cell(5)
    pdf.multi_cell(0, 5, '• Operating during business hours')
    
    pdf.set_font('Arial', 'B', 11)
    pdf.cell(0, 8, '3.2. AMSI Bypass:', 0, 1)
    pdf.set_font('Arial', '', 11)
    pdf.cell(5)
    pdf.multi_cell(0, 5, '• Reflection methods (Invoke-DllInjection)')
    pdf.cell(5)
    pdf.multi_cell(0, 5, '• Base64 encoding (-enc parameter)')
    pdf.cell(5)
    pdf.multi_cell(0, 5, '• String obfuscation')
    pdf.cell(5)
    pdf.multi_cell(0, 5, '• Code splitting via ScriptBlock')
    pdf.cell(5)
    pdf.multi_cell(0, 5, '• PowerShell minimization (CMD/PS ratio: 60.4:1)')
    
    # RECOMMENDATIONS
    pdf.add_page()
    pdf.set_font('Arial', 'B', 12)
    pdf.cell(0, 10, '4. RECOMMENDATIONS', 0, 1)
    
    pdf.set_font('Arial', 'B', 11)
    pdf.cell(0, 8, '4.1. Immediate Actions:', 0, 1)
    pdf.set_font('Arial', '', 11)
    pdf.cell(5)
    pdf.multi_cell(0, 5, '• Isolate device from corporate network')
    pdf.cell(5)
    pdf.multi_cell(0, 5, '• Reset all passwords for user johndoe')
    pdf.cell(5)
    pdf.multi_cell(0, 5, '• Remove malicious file and conduct full scan')
    pdf.cell(5)
    pdf.multi_cell(0, 5, '• Block IP 212.118.39.217 on firewall')
    
    pdf.set_font('Arial', 'B', 11)
    pdf.cell(0, 8, '4.2. Technical Controls:', 0, 1)
    pdf.set_font('Arial', '', 11)
    pdf.cell(5)
    pdf.multi_cell(0, 5, '• Block executables from Downloads folder')
    pdf.cell(5)
    pdf.multi_cell(0, 5, '• Monitor anomalous system utility usage')
    pdf.cell(5)
    pdf.multi_cell(0, 5, '• Implement EDR with behavioral analysis')
    pdf.cell(5)
    pdf.multi_cell(0, 5, '• Configure AppLocker policies')
    
    # CONCLUSION
    pdf.add_page()
    pdf.set_font('Arial', 'B', 12)
    pdf.cell(0, 10, '5. CONCLUSION', 0, 1)
    pdf.set_font('Arial', '', 11)
    conclusion_text = """
The telemetry analysis allowed complete reconstruction of the incident from initial compromise to attacker actions in the system.

The attack was successful due to combination of social engineering and use of legitimate system utilities. The attacker demonstrated high skill level using Living Off The Land techniques to bypass security systems.

Immediate implementation of response recommendations and security measure enhancements are recommended to prevent similar incidents in the future.

---
Report generated based on security log analysis
All timestamps in UTC+3 timezone
"""
    pdf.multi_cell(0, 5, conclusion_text)
    
    # Save PDF
    pdf.output(pdf_file)
    
    print(f"✅ PDF report saved: {pdf_file}")
    print(f"📄 Report sections:")
    print(f"   • Executive Summary")
    print(f"   • Telemetry Analysis Process") 
    print(f"   • Key Findings and IoC")
    print(f"   • Defense Evasion Techniques")
    print(f"   • Recommendations")
    print(f"   • Conclusion")


if __name__ == "__main__":
    generate_simple_pdf_report()