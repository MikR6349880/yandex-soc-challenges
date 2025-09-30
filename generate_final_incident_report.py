#!/usr/bin/env python3
"""
Финальный отчет об анализе киберинцидента
Процесс анализа телеметрии и выводы
"""

import pandas as pd
import os
from datetime import datetime


def generate_final_incident_report():
    logs_dir = os.path.join(os.path.expanduser('~'), 'incident_logs')
    report_file = os.path.join(logs_dir, 'FINAL_INCIDENT_ANALYSIS_REPORT.md')
    
    report_content = f"""
# ОТЧЕТ ОБ АНАЛИЗЕ КИБЕРИНЦИДЕНТА
**Дата инцидента**: 2024-02-02  
**Время компрометации**: 18:26:42  
**Сотрудник**: johndoe  
**Аналитик**: Mikhail  
**Дата отчета**: {datetime.now().strftime("%Y-%m-%d %H:%M:%S")}  

## РЕЗЮМЕ

Успешная фишинговая атака с использованием техник Living Off The Land. Злоумышленник получил доступ через вредоносный файл `Invoice.pdf.exe`, замаскированный под PDF документ. Проведена разведка системы, поиск учетных данных и манипуляция службами Windows.

## ПРОЦЕСС АНАЛИЗА ТЕЛЕМЕТРИИ

### 1. СБОР И ПОДГОТОВКА ДАННЫХ

**Использованные источники телеметрии:**
- `win_events_process_audit.csv` - аудит процессов (6,351 записей)
- `network_extra_process_connections.csv` - сетевые соединения (421 запись)  
- `win_events_powershell_logs.csv` - логи PowerShell (105 записей)
- `processes_running_processes.csv` - запущенные процессы (397 записей)

**Методология анализа:**
1. Временной анализ для определения момента компрометации
2. Построение цепочек процессов
3. Анализ сетевой активности
4. Поиск аномалий и IoC (Indicators of Compromise)

### 2. ХРОНОЛОГИЯ ИНЦИДЕНТА
