#!/usr/bin/env python3

import json
import os
from pathlib import Path
import pandas as pd
import matplotlib.pyplot as plt

# Параметры
BASE_DIR = Path(__file__).resolve().parent
INPUT_JSON = BASE_DIR.parent / 'botsv1.json'
OUT_DIR = BASE_DIR
OUT_DIR.mkdir(parents=True, exist_ok=True)

# Загрузка и нормализация
with open(INPUT_JSON, 'r', encoding='utf-8') as f:
    raw = json.load(f)

# В JSON может быть список объектов {"result": {...}} — поправим это
records = []
for item in raw:
    if isinstance(item, dict) and 'result' in item:
        records.append(item['result'])
    else:
        records.append(item)

if len(records) == 0:
    raise SystemExit('Входной JSON пуст или не соответствует ожидаемому формату')

df = pd.json_normalize(records)
# Сохраним полную таблицу
df.to_csv(OUT_DIR / 'full_botsv1_normalized.csv', index=False)

# Разделение на WinEventLog и DNS
win_mask = df.get('sourcetype','').fillna('').str.contains('WinEventLog', case=False, na=False) | \
           df.get('object','').fillna('').str.contains('WinEventLog', case=False, na=False)

if 'QueryName' in df.columns:
    q_series = df['QueryName']
else:
    q_series = pd.Series([pd.NA]*len(df))

dns_mask = q_series.notna() | (df.get('app','').fillna('') == 'dns') | (df.get('EventCode','').fillna('') == 'DNS')

win_df = df[win_mask].copy()
dns_df = df[dns_mask].copy()

# Попытка собрать timestamp (best-effort)
def build_ts(row):
    try:
        parts = {}
        for p in ('date_year','date_month','date_mday','date_hour','date_minute','date_second'):
            parts[p] = row.get(p, '')
        # Собираем в строку; errors='coerce' вернёт NaT если не получилось
        ts = pd.to_datetime(f"{parts['date_year']}-{parts['date_month']}-{parts['date_mday']} "
                            f"{parts['date_hour'] or 0}:{parts['date_minute'] or 0}:{parts['date_second'] or 0}",
                            errors='coerce')
        return ts
    except Exception:
        return pd.NaT

for d in (win_df, dns_df):
    if 'date_year' in d.columns:
        d['timestamp'] = d.apply(build_ts, axis=1)

# Эвристики для пометки подозрительных записей
SUSP_EVENT_CODES = {'4625','4672','4648','4688','4703','4656','4689','4624'}


def is_win_suspicious(row):
    sid = str(row.get('signature_id','')) if pd.notna(row.get('signature_id','')) else ''
    ev = str(row.get('EventCode','')) if pd.notna(row.get('EventCode','')) else ''
    if sid in SUSP_EVENT_CODES or ev in SUSP_EVENT_CODES:
        return True
    body = str(row.get('body','')).lower()
    if any(k in body for k in ('failure','failed','escalat','privileg','error','denied')):
        return True
    task = str(row.get('TaskCategory','')).lower()
    if 'authorization' in task or 'logon' in task:
        return True
    return False


def is_dns_suspicious(row):
    et = row.get('eventtype','')
    if isinstance(et, list):
        if any('suspicious' in str(x).lower() or 'beacon' in str(x).lower() for x in et):
            return True
    else:
        if isinstance(et, str) and ('suspicious' in et.lower() or 'beacon' in et.lower()):
            return True
    q = str(row.get('QueryName','')).lower()
    if 'c2.' in q or 'malicious' in q:
        return True
    label = q.split('.')[0] if q else ''
    if any(ch.isdigit() for ch in label) and len(label) >= 6:
        return True
    return False

# Применение меток
if not win_df.empty:
    win_df['suspicious'] = win_df.apply(is_win_suspicious, axis=1)
else:
    win_df['suspicious'] = pd.Series(dtype=bool)

if not dns_df.empty:
    dns_df['suspicious'] = dns_df.apply(is_dns_suspicious, axis=1)
else:
    dns_df['suspicious'] = pd.Series(dtype=bool)

# Пометка редких доменов как потенциально подозрительных
if 'QueryName' in dns_df.columns and not dns_df['QueryName'].isna().all():
    counts = dns_df['QueryName'].value_counts(dropna=True)
    rare = counts[counts==1].index.tolist()
    dns_df['rare_domain'] = dns_df['QueryName'].isin(rare)
    dns_df.loc[dns_df['rare_domain'], 'suspicious'] = True

# Сохранение результатов
win_df[win_df['suspicious']].to_csv(OUT_DIR / 'win_suspicious.csv', index=False)
if 'QueryName' in dns_df.columns:
    dns_df[dns_df['suspicious']].to_csv(OUT_DIR / 'dns_suspicious.csv', index=False)
else:
    pd.DataFrame().to_csv(OUT_DIR / 'dns_suspicious.csv', index=False)

# Подсчёт топ-10
win_counts = win_df[win_df['suspicious']].get('signature', win_df['suspicious']).fillna(win_df.get('signature_id','')).astype(str).value_counts().rename_axis('event').reset_index(name='count')
win_counts['source'] = 'win'

if 'QueryName' in dns_df.columns:
    dns_counts_df = dns_df[dns_df['suspicious']]['QueryName'].fillna('unknown').astype(str).value_counts().rename_axis('event').reset_index(name='count')
    dns_counts_df['source'] = 'dns'
else:
    dns_counts_df = pd.DataFrame(columns=['event','count','source'])

combined = pd.concat([win_counts, dns_counts_df], ignore_index=True, sort=False)
combined = combined.sort_values('count', ascending=False).head(10)
combined.to_csv(OUT_DIR / 'top10_suspicious.csv', index=False)

# Построение графика
if not combined.empty:
    plt.figure(figsize=(10,6))
    events = combined['event'].astype(str)
    counts = combined['count'].astype(int)
    y_pos = range(len(events))
    plt.barh(y_pos, counts)
    plt.yticks(y_pos, events)
    plt.gca().invert_yaxis()
    plt.xlabel('Count')
    plt.title('Top-10 подозрительных событий (WinEventLog + DNS)')
    plt.tight_layout()
    plt.savefig(OUT_DIR / 'top10_suspicious.png')
    plt.close()

print('Анализ завершён. Файлы сохранены в', OUT_DIR)
