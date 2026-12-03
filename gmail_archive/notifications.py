"""Bounded account-local operation failures; never include email or raw diagnostics."""
from __future__ import annotations

import contextlib
from .core import ArchiveError, connection, now


_FAILURES = """WITH failures AS (
    SELECT 'run' AS kind, id, COALESCE(ended_at,started_at) AS stamp,
           mode AS operation, id AS run_id
      FROM runs WHERE state='FAILED' OR (state='SUCCESS_WARN' AND errors>0)
    UNION ALL
    SELECT 'request', q.id, q.requested_at, q.reason, NULL
      FROM requests q WHERE q.state='FAILED'
        AND NOT EXISTS (SELECT 1 FROM runs r WHERE r.id=q.run_id
          AND (r.state='FAILED' OR (r.state='SUCCESS_WARN' AND r.errors>0)))
), visible AS (
    SELECT f.* FROM failures f WHERE NOT EXISTS (
        SELECT 1 FROM notification_dismissals d WHERE d.kind=f.kind AND d.failure_id=f.id)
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
    if value == 'pst-export':
        return 'Esportazione PST'
    if value == 'manual-audit':
        return 'Verifica integrità'
    if value in ('scheduled','manual-web','manual-web-full','manual'):
        return 'Sincronizzazione'
    return 'Operazione'


def recent_failures(cfg):
    with contextlib.closing(connection(cfg)) as db:
        db.execute('BEGIN')
        total = db.execute(_FAILURES + ' SELECT count(*) FROM visible').fetchone()[0]
        rows = db.execute(_FAILURES + ' SELECT * FROM visible ORDER BY stamp DESC,id DESC,kind LIMIT 20').fetchall()
        return {'count': total, 'items': [
            {'kind': row['kind'], 'id': row['id'], 'stamp': row['stamp'],
             'operation': _operation(row['kind'], row['operation']), 'run_id': row['run_id']}
            for row in rows]}

def dismiss(cfg, kind, failure_id=0):
    """Hide current notifications atomically; preserve all operational evidence."""
    if kind not in ('all', 'run', 'request') or type(failure_id) is not int:
        raise ArchiveError('Invalid notification')
    if (kind == 'all' and failure_id != 0) or (kind != 'all' and failure_id <= 0):
        raise ArchiveError('Invalid notification')
    with contextlib.closing(connection(cfg)) as db:
        db.execute('BEGIN IMMEDIATE')
        sql = _FAILURES + """
            INSERT OR IGNORE INTO notification_dismissals(kind,failure_id,dismissed_at)
            SELECT kind,id,? FROM visible"""
        if kind == 'all':
            db.execute(sql, (now(),))
        else:
            db.execute(sql + ' WHERE kind=? AND id=?', (now(),kind,failure_id))
        db.commit()
