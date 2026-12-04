"""CLI amministrativa: OAuth da tunnel SSH e comandi diagnostici non distruttivi."""
import argparse
import getpass
import hashlib
import os
import secrets
import sys
from pathlib import Path

from .core import GMAIL_SCOPE, ArchiveError, do_sync, verify_archive, load_config, write_atomic
from .worker import worker_forever


def main():
    parser = argparse.ArgumentParser(description='Gmail Backupper - script di amministrazione')
    parser.add_argument('--config', help='Percorso JSON configurazione')
    command = parser.add_subparsers(dest='command', required=True)
    command.add_parser('password-hash', help='Genera un hash login PBKDF2 da password interattiva')
    command.add_parser('session-key', help='Genera una session key crittograficamente casuale')
    command.add_parser('oauth', help='Avvia autorizzazione OAuth Desktop su 127.0.0.1:8765')
    sync_parser = command.add_parser('sync', help='Avvia sync manuale tramite CLI (retention richiede doppio gate)')
    sync_parser.add_argument('--full', action='store_true', help='Forza inventario completo e ricostruzione viste')
    command.add_parser('worker', help='Worker di sincronizzazione e scheduler')
    command.add_parser('audit', help='Verifica tutti gli EML via SHA-256 senza usare Gmail')
    reconcile = command.add_parser('reconcile-gmail-restore', help='Verify an uncertain INSERT against an explicit Gmail ID; no Gmail mutation')
    reconcile.add_argument('source_id')
    reconcile.add_argument('restored_id')
    reconcile.add_argument('--account-id',default='',help='Secondary account ID; omit for primary')
    backup_reconcile=command.add_parser('reconcile-backup',help='Verify an existing complete snapshot against a trusted local receipt')
    backup_reconcile.add_argument('backup_id')
    archive_reconcile=command.add_parser('reconcile-archive',help='Reconcile verified local archive intents without Gmail mutation')
    archive_reconcile.add_argument('--account-id',default='')
    args = parser.parse_args()

    if args.command == 'password-hash':
        first = getpass.getpass('Password GUI: ')
        again = getpass.getpass('Conferma password GUI: ')
        if not first or first != again:
            raise ArchiveError('Password vuota o conferma diversa')
        salt = secrets.token_bytes(24)
        rounds = 600000
        key = hashlib.pbkdf2_hmac('sha256', first.encode(), salt, rounds)
        print(f'pbkdf2_sha256${rounds}${salt.hex()}${key.hex()}')
        return 0
    if args.command == 'session-key':
        print(secrets.token_urlsafe(72))
        return 0

    cfg = load_config(args.config)
    if args.command == 'oauth':
        if cfg.storage is not None:
            raise ArchiveError('Use Settings > Google authorization for managed accounts')
        from google_auth_oauthlib.flow import InstalledAppFlow
        if not cfg.oauth_client.is_file():
            raise ArchiveError('OAuth client JSON non presente')
        flow = InstalledAppFlow.from_client_secrets_file(str(cfg.oauth_client), scopes=[GMAIL_SCOPE])
        creds = flow.run_local_server(host='127.0.0.1', port=8765, open_browser=False,
                                      authorization_prompt_message='Apri questo URL nel browser tramite tunnel SSH: {url}',
                                      prompt='consent', access_type='offline')
        if not creds.refresh_token:
            raise ArchiveError('Google non ha emesso refresh token; ripetere con nuovo consenso')
        # Verifico identità OAuth prima di depositare il token nel filesystem locale.
        from google.auth.transport.requests import AuthorizedSession
        profile = AuthorizedSession(creds).get('https://gmail.googleapis.com/gmail/v1/users/me/profile', timeout=30)
        profile.raise_for_status()
        if profile.json().get('emailAddress', '').lower() != cfg.account:
            raise ArchiveError('Account OAuth diverso da quello configurato; token NON salvato')
        write_atomic(cfg.oauth_token, creds.to_json().encode(), mode=0o600)
        print('OAuth OK: token salvato localmente; non condividerlo.')
        return 0
    if args.command == 'worker':
        if cfg.storage is not None:
            from .runtime import managed_worker
            from .backup_lock import primary_config_path
            from .setup import config_path
            primary=primary_config_path(config_path())
            if primary_config_path(cfg.config_source)!=primary or cfg.db_path.parent!=primary.parent:
                raise ArchiveError('Use the primary managed configuration for CLI jobs')
            managed_worker(primary)
        else:
            worker_forever(cfg)
        return 0
    if args.command=='reconcile-archive':
        from .backup_lock import lifetime,snapshot,primary_config_path
        from .setup import config_path,exclusive
        from .accounts import account_config
        from .archive_journal import reconcile
        from .core import connection,publish_health
        from contextlib import closing
        primary=primary_config_path(config_path())
        if cfg.storage is None or primary_config_path(cfg.config_source)!=primary or cfg.db_path.parent!=primary.parent:
            raise ArchiveError('Use the primary managed configuration for CLI jobs')
        with lifetime(primary.parent),snapshot(primary.parent):
            selected=account_config(primary,args.account_id)
            with exclusive(selected.db_path.parent/'gmail-sync.lock'),closing(connection(selected)) as db:
                try:count=reconcile(db,selected)
                finally:publish_health(db,selected)
        print(f'Reconciled {count} archive intents; no Gmail mutation performed.')
        return 0
    if args.command=='reconcile-backup':
        from .backup_lock import lifetime,snapshot,primary_config_path
        from .setup import config_path
        from .backup_policy import reconcile
        primary=primary_config_path(config_path())
        if cfg.storage is None or primary_config_path(cfg.config_source)!=primary or cfg.db_path.parent!=primary.parent:
            raise ArchiveError('Use the primary managed configuration for CLI jobs')
        with lifetime(primary.parent),snapshot(primary.parent,exclusive=True):
            result=reconcile(primary,args.backup_id)
        print('Backup receipt and all remote assets verified: '+result['id'])
        return 0
    if args.command=='reconcile-gmail-restore':
        from .backup_lock import lifetime,snapshot,primary_config_path
        from .setup import config_path
        from .accounts import account_config
        from .core import reconcile_gmail_restore
        primary=primary_config_path(config_path())
        if cfg.storage is None or primary_config_path(cfg.config_source)!=primary or cfg.db_path.parent!=primary.parent:
            raise ArchiveError('Use the primary managed configuration for CLI jobs')
        with lifetime(primary.parent),snapshot(primary.parent):
            reconcile_gmail_restore(account_config(primary,args.account_id),args.source_id,args.restored_id)
        print('Reconciliation verified; no Gmail mutation performed.')
        return 0
    if args.command in ('sync','audit'):
        from contextlib import ExitStack
        with ExitStack() as stack:
            if cfg.storage is not None:
                from .backup_lock import lifetime,snapshot,primary_config_path
                from .setup import config_path
                primary=primary_config_path(config_path())
                # Refuse an arbitrary managed secondary path that cannot be
                # bound to the instance-wide barrier.
                if primary_config_path(cfg.config_source)!=primary or cfg.db_path.parent!=primary.parent:
                    raise ArchiveError('Use the primary managed configuration for CLI jobs')
                stack.enter_context(lifetime(primary.parent));stack.enter_context(snapshot(primary.parent))
            if args.command=='sync':return do_sync(cfg, origin='manual-cli', force_full=args.full)
            return verify_archive(cfg, origin='manual-cli-audit')
    return 2


if __name__ == '__main__':
    try:
        sys.exit(main())
    except (ArchiveError, OSError, ValueError) as error:
        print(f'ERRORE: {type(error).__name__}: {error}', file=sys.stderr)
        sys.exit(1)
