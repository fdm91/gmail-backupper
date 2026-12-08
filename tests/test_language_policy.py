"""The mandatory LanguagePolicy.md checks explicit catalog and template keys."""
import ast
import string
from pathlib import Path

from jinja2 import Environment,nodes
from gmail_archive import i18n

ROOT=Path(__file__).resolve().parents[1]
LANGUAGES=set(i18n.LANGUAGES)


def test_every_catalog_entry_has_four_languages_and_matching_placeholders():
    for key,entry in i18n.CATALOG.items():
        assert set(entry)==LANGUAGES,key
        fields={name for _,name,_,_ in string.Formatter().parse(key) if name}
        for language,value in entry.items():
            assert isinstance(value,str) and value.strip(),(key,language)
            assert {name for _,name,_,_ in string.Formatter().parse(value) if name}==fields,(key,language)


def test_all_literal_template_and_python_translation_keys():
    for path in (ROOT/'templates').glob('*.html'):
        parsed=Environment().parse(path.read_text(encoding='utf-8'))
        for call in parsed.find_all(nodes.Call):
            if isinstance(call.node,nodes.Name) and call.node.name=='tr' and call.args and isinstance(call.args[0],nodes.Const):
                assert call.args[0].value in i18n.CATALOG,(path.name,call.lineno,call.args[0].value)
    for path in (ROOT/'gmail_archive').glob('*.py'):
        for call in ast.walk(ast.parse(path.read_text(encoding='utf-8'))):
            if isinstance(call,ast.Call) and isinstance(call.func,ast.Name) and call.func.id=='tr' and call.args and isinstance(call.args[0],ast.Constant) and isinstance(call.args[0].value,str):
                assert call.args[0].value in i18n.CATALOG,(path.name,call.lineno,call.args[0].value)


def test_historical_sync_diagnostics_localized_with_dynamic_values():
    detail='ArchiveError: Sync parziale: 1 errori; retention disabilitata per questo run'
    missing='Gmail HTTP 404 persistente (metadata); rimozione non accertata; copia locale attesa non verificata'
    for lang in i18n.LANGUAGES:
        token=i18n.CURRENT.set(lang)
        try:
            assert '1' in i18n.tr_detail(detail)
            assert 'metadata' in i18n.tr_detail(missing)
            assert i18n.tr_detail(detail)==('ArchiveError: '+i18n.tr('Sync parziale: {count} errori; retention disabilitata per questo run').format(count=1))
            assert i18n.tr_detail('Existing archived copy retained; label filter applies to future downloads')==i18n.tr('Existing archived copy retained; label filter applies to future downloads')
        finally:i18n.CURRENT.reset(token)
