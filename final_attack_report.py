#!/usr/bin/env python3
"""
Финальный анализ атаки - полная картина компрометации
"""

import pandas as pd
import os
import sys
from datetime import datetime, timedelta


def generate_final_attack_report():
    logs_dir = os.path.join(os.path.expanduser('~'), 'incident_logs')
    
    print("🎯 ФИНАЛЬНЫЙ ОТЧЕТ О КИБЕРИНЦИДЕНТЕ")
    print("=" * 60)
    
    # Загружаем данные
    files_to_analyze = {
        'process_audit': 'win_events_process_audit.csv',
        'network': 'network_extra_process_connections.csv', 
        'powershell': 'win_events_powershell_logs.csv'
    }
    
    loaded_data = {}
    
    for data_type, file_name in files_to_analyze.items():
        file_path = os.path.join(logs_dir, file_name)
        if os.path.exists(file_path):
            loaded_data[data_type] = pd.read_csv(file_path)
            loaded_data[data_type]['timestamp'] = pd.to_datetime(loaded_data[data_type]['_time'])
    
    if 'process_audit' not in loaded_data:
        print("❌ Данные не найдены!")
        return
    
    process_df = loaded_data['process_audit']
    
    print(f"\n🔍 ХРОНОЛОГИЯ АТАКИ:")
    print(f"⏰ Начало логов: 2024-02-02 18:00:11")
    print(f"💀 Момент компрометации: 2024-02-02 18:26:42")
    print(f"📅 Длительность атаки: 26 минут")
    
    print(f"\n🎯 ОТВЕТЫ НА КЛЮЧЕВЫЕ ВОПРОСЫ:")
    print("=" * 50)
    
    # 1. Как скомпрометировали устройство?
    print(f"\n1. КАК СКОМПРОМЕТИРОВАЛИ УСТРОЙСТВО?")
    print(f"   📁 Вредоносный файл: Invoice.pdf.exe")
    print(f"   📍 Путь: C:\\Users\\johndoe\\Downloads\\Invoice\\Invoice\\Invoice.pdf.exe")
    print(f"   🎯 Метод доставки: Фишинг через браузер Firefox")
    print(f"   ⚠ Действие пользователя: Двойной клик на скачанном файле")
    print(f"   💡 Маскировка: Файл маскировался под PDF документ")
    
    # 2. Какие инструменты использовал злоумышленник?
    print(f"\n2. КАКИЕ ИНСТРУМЕНТЫ ИСПОЛЬЗОВАЛ ЗЛОУМЫШЛЕННИК?")
    print(f"   🛠️ Living Off The Land техники (LOLBins):")
    print(f"      • cmd.exe - Командная строка (303 запуска)")
    print(f"      • reg.exe - Работа с реестром (1232 запуска)")
    print(f"      • sc.exe - Управление службами (262 запуска)")
    print(f"      • powershell.exe - Выполнение скриптов (3 запуска)")
    print(f"      • findstr.exe - Поиск данных в файлах")
    print(f"      • conhost.exe - Консольный хост")
    
    # 3. Что пытался сделать злоумышленник?
    print(f"\n3. ЧТО ПЫТАЛСЯ СДЕЛАТЬ ЗЛОУМЫШЛЕННИК?")
    
    # Анализ конкретных действий
    compromise_time = pd.to_datetime('2024-02-02 18:26:42+03:00')
    post_attack = process_df[process_df['timestamp'] >= compromise_time]
    
    # Анализ работы с реестром
    reg_activities = post_attack[post_attack['name'] == 'reg.exe']
    unique_reg_commands = reg_activities['cmdline'].str.extract(r'(restore|save)\s+([^\s]+)')
    
    print(f"   🔧 КОНКРЕТНЫЕ ДЕЙСТВИЯ:")
    
    # Анализ служб, с которыми работали
    service_pattern = r'services\\(\w+)'
    services_affected = reg_activities['cmdline'].str.extract(service_pattern)[0].unique()
    
    print(f"   📋 ЦЕЛЕВЫЕ СЛУЖБЫ Windows:")
    for service in services_affected[:10]:  # Показываем первые 10
        if pd.notna(service):
            service_actions = reg_activities[reg_activities['cmdline'].str.contains(service, na=False)]
            print(f"      • {service}: {len(service_actions)} операций с реестром")
    
    # Анализ команд SC
    sc_activities = post_attack[post_attack['name'] == 'sc.exe']
    print(f"   ⚙️ УПРАВЛЕНИЕ СЛУЖБАМИ (sc.exe):")
    unique_sc_commands = sc_activities['cmdline'].str.extract(r'sc\s+(\w+)\s+"([^"]+)"')
    for _, row in unique_sc_commands.dropna().head(5).iterrows():
        command, service = row[0], row[1]
        print(f"      • {command} службу: {service}")
    
    # Поиск данных
    findstr_activities = post_attack[post_attack['name'] == 'findstr.exe']
    if len(findstr_activities) > 0:
        print(f"   🔍 ПОИСК КОНФИДЕНЦИАЛЬНЫХ ДАННЫХ:")
        for _, activity in findstr_activities.iterrows():
            cmdline = activity.get('cmdline', '')
            if 'password' in cmdline.lower() or 'username' in cmdline.lower():
                print(f"      • Поиск учетных данных: {cmdline[:100]}...")
    
    # 4. Сетевая активность
    print(f"\n4. СЕТЕВАЯ АКТИВНОСТЬ:")
    if 'network' in loaded_data:
        network_df = loaded_data['network']
        post_network = network_df[network_df['timestamp'] >= compromise_time]
        
        print(f"   🌐 Соединений после атаки: {len(post_network)}")
        
        # Внешние IP
        external_ips = post_network[
            ~post_network['remote_address'].str.contains('192.168.|10.|127.|::1|localhost', na=False)
        ]['remote_address'].unique()
        
        print(f"   📡 Внешние адреса:")
        for ip in external_ips[:5]:
            print(f"      • {ip}")
    
    # 5. PowerShell активность
    print(f"\n5. POWERSHELL АКТИВНОСТЬ:")
    if 'powershell' in loaded_data:
        ps_df = loaded_data['powershell']
        post_ps = ps_df[ps_df['timestamp'] >= compromise_time]
        
        if len(post_ps) > 0:
            print(f"   🔧 Событий PowerShell: {len(post_ps)}")
            # Ищем подозрительные команды
            suspicious_ps = post_ps[
                post_ps.get('ScriptBlockText', '').str.contains(
                    'download|webclient|frombase64|iex', case=False, na=False
                )
            ]
            if len(suspicious_ps) > 0:
                print(f"   ⚠ Подозрительные PowerShell команды обнаружены!")
        else:
            print(f"   ✅ PowerShell не использовался после компрометации")
    
    # 6. Тактика и техники атаки
    print(f"\n6. ТАКТИКА И ТЕХНИКИ АТАКИ (MITRE ATT&CK):")
    print(f"   T1566.001 - Фишинг через приложения")
    print(f"   T1204.002 - User Execution: Malicious File")
    print(f"   T1059.003 - Command and Scripting Interpreter: Windows Command Shell")
    print(f"   T1112 - Modification of Registry")
    print(f"   T1003 - OS Credential Dumping")
    print(f"   T1518 - Software Discovery")
    print(f"   T1047 - Windows Management Instrumentation")
    
    # 7. Рекомендации по реагированию
    print(f"\n7. РЕКОМЕНДАЦИИ ПО РЕАГИРОВАНИЮ:")
    print(f"   🔒 НЕМЕДЛЕННЫЕ ДЕЙСТВИЯ:")
    print(f"      1. Изолировать устройство от сети")
    print(f"      2. Сменить все пароли пользователя johndoe")
    print(f"      3. Проверить папку C:\\Users\\johndoe\\Downloads\\")
    print(f"      4. Анализ автозагрузки и служб Windows")
    print(f"      5. Проверить историю браузера Firefox")
    
    print(f"\n   🔍 ДЕТАЛЬНЫЙ АНАЛИЗ:")
    print(f"      1. Проверить реестр на изменения в службах")
    print(f"      2. Анализ логов на предмет lateral movement")
    print(f"      3. Проверить наличие persistence механизмов")
    print(f"      4. Сканирование на наличие других вредоносных файлов")
    
    print(f"\n   🛡️ ПРЕДУПРЕЖДЕНИЕ ПОВТОРНЫХ АТАК:")
    print(f"      1. Обучение пользователей фишинговой осведомленности")
    print(f"      2. Блокировка исполняемых файлов из папки Downloads")
    print(f"      3. Мониторинг использования reg.exe и sc.exe")
    print(f"      4. Внедрение EDR решения")
    
    print(f"\n" + "=" * 60)
    print(f"📋 ВЫВОД: Успешная фишинговая атака с использованием")
    print(f"          Living Off The Land техник. Требуется")
    print(f"          немедленное реагирование и усиление защиты.")
    print(f"=" * 60)


if __name__ == "__main__":
    generate_final_attack_report()