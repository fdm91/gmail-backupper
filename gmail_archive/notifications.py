"""Bounded account-local operation failures; never include email or raw diagnostics."""
from __future__ import annotations

import contextlib
from .core import connection


_FAILURES = """WITH failures AS (
    SELECT 'run' AS kind, id, COALESCE(ended_at,started_at) AS stamp,
           mode AS operation, id AS run_id
      FROM runs WHERE state='FAILED' OR (state='SUCCESS_WARN' AND errors>0)
    UNION ALL
    SELECT 'request', q.id, q.requested_at, q.reason, NULL
      FROM requests q WHERE q.state='FAILED'
        AND NOT EXISTS (SELECT 1 FROM runs r WHERE r.id=q.run_id
          AND (r.state='FAILED' OR (r.state='SUCCESS_WARN' AND r.errors>0)))
)"""


def _operation(kind, value):
    if kind == 'run':
        return {'FULL':'Backup completo','INCREMENTAL':'Backup incrementale',
                'AUDIT':'Verifica integrità','RESTORE':'Ripristino'}.get(value, 'Operazione')
    if value.startswith('label-'):
        return 'Modifica etichette'
    if value.startswith('local-delete'):
        return 'Eliminazione locale'
    if value.startswith('gmail-restore'):
        return 'Ripristino'
    if value == 'manual-audit':
        return 'Verifica integrità'
    if value in ('scheduled','manual-web','manual-web-full','manual'):
        return 'Sincronizzazione'
    return 'Operazione'


def recent_failures(cfg):
    with contextlib.closing(connection(cfg)) as db:
        db.execute('BEGIN')
        total = db.execute(_FAILURES + ' SELECT count(*) FROM failures').fetchone()[0]
        rows = db.execute(_FAILURES + ' SELECT * FROM failures ORDER BY stamp DESC,id DESC,kind LIMIT 20').fetchall()
        return {'count': total, 'items': [
            {'kind': row['kind'], 'id': row['id'], 'stamp': row['stamp'],
             'operation': _operation(row['kind'], row['operation']), 'run_id': row['run_id']}
            for row in rows]}
