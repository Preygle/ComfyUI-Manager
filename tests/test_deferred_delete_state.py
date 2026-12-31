import logging
import os
import shutil
import sys
import types
import zipfile
from unittest.mock import Mock

from test_invalid_installation import cannot_delete, core, custom_nodes  # noqa: F401
from test_version_switch_old_files import startup_functions


def _make_cnr_pack(folder, version='1.0.0'):
    folder.mkdir(parents=True, exist_ok=True)
    (folder / '__init__.py').write_text(f'VERSION = "{version}"\n')
    (folder / '.tracking').write_text('__init__.py\n')


def _setup_registry_install(monkeypatch, mod):
    monkeypatch.setattr(mod.cnr_utils.requests, 'get', Mock(return_value=types.SimpleNamespace(
        status_code=200,
        json=lambda: {
            'id': 'version-id',
            'node_id': 'fixture',
            'version': '2.0.0',
            'status': 'NodeVersionStatusActive',
            'downloadUrl': 'https://example.invalid/fixture.zip',
        },
    )))

    def download(url, directory, name):
        with zipfile.ZipFile(os.path.join(directory, name), 'w') as archive:
            archive.writestr('__init__.py', 'VERSION = "2.0.0"\n')

    downloader = Mock(side_effect=download)
    monkeypatch.setattr(mod.manager_downloader, 'download_url', downloader)
    return downloader


def test_deferred_delete_preserves_state_and_blocks_reinstall(core, custom_nodes, monkeypatch, tmp_path):  # noqa: F811
    monkeypatch.setattr(core.context, 'manager_startup_script_path', str(tmp_path / 'startup-scripts'))
    monkeypatch.setattr(core.time, 'sleep', lambda _: None)
    monkeypatch.setattr(core.manager_util, 'force_rmtree', lambda path: core.shutil.rmtree(path))

    installed = custom_nodes / 'fixture'
    _make_cnr_pack(installed, '1.0.0')
    manager = core.UnifiedManager()
    manager.active_nodes['fixture'] = ('1.0.0', str(installed))

    scheduled = cannot_delete(monkeypatch, core, lambda path: path == str(installed), movable=False)
    downloader = _setup_registry_install(monkeypatch, core)
    postinstall = Mock(return_value=True)
    monkeypatch.setattr(manager, 'execute_install_script', postinstall)

    result = manager.unified_uninstall('fixture', False)

    assert result.result is False
    assert 'scheduled for restart' in result.msg
    assert installed.exists()
    assert (installed / '__init__.py').read_text() == 'VERSION = "1.0.0"\n'
    assert manager.active_nodes['fixture'] == ('1.0.0', str(installed))
    assert scheduled == [['#LAZY-DELETE-NODEPACK', str(installed)]]

    reinstall = manager.cnr_install('fixture', '2.0.0', instant_execution=True, no_deps=True)
    assert reinstall.result is False
    assert 'already exists' in reinstall.msg
    assert downloader.call_count == 0
    assert postinstall.call_count == 0


def test_rename_to_trash_allows_reinstall_and_restart_deletes_only_trash(core, custom_nodes, monkeypatch, tmp_path):  # noqa: F811
    startup_scripts = tmp_path / 'startup-scripts'
    monkeypatch.setattr(core.context, 'manager_startup_script_path', str(startup_scripts))
    monkeypatch.setattr(core.time, 'sleep', lambda _: None)
    monkeypatch.setattr(core.manager_util, 'force_rmtree', lambda path: core.shutil.rmtree(path))

    installed = custom_nodes / 'fixture'
    _make_cnr_pack(installed, '1.0.0')
    manager = core.UnifiedManager()
    manager.active_nodes['fixture'] = ('1.0.0', str(installed))

    # Both original path and moved trash path fail rmtree, while rename succeeds.
    real_rmtree = shutil.rmtree
    scheduled = cannot_delete(
        monkeypatch,
        core,
        lambda path: path == str(installed) or '.trash' in path,
        movable=True,
    )
    downloader = _setup_registry_install(monkeypatch, core)
    postinstall = Mock(return_value=True)
    monkeypatch.setattr(manager, 'execute_install_script', postinstall)

    result = manager.unified_uninstall('fixture', False)

    assert result.result is True
    assert not installed.exists()
    assert 'fixture' not in manager.active_nodes
    assert len(scheduled) == 1
    assert scheduled[0][0] == '#LAZY-DELETE-NODEPACK'
    trash_path = scheduled[0][1]
    assert '.disabled' in trash_path and '.trash' in trash_path
    assert os.path.isdir(trash_path)

    reinstall = manager.cnr_install('fixture', '2.0.0', instant_execution=True, no_deps=True)
    assert reinstall.result is True
    assert (installed / '__init__.py').read_text() == 'VERSION = "2.0.0"\n'
    assert downloader.call_count == 1
    assert postinstall.call_count == 1

    # Simulate restart once locks are released: trash is removed and replacement survives.
    monkeypatch.setattr(shutil, 'rmtree', real_rmtree)
    monkeypatch.setattr(core.shutil, 'rmtree', real_rmtree)
    traversal = os.path.join(str(custom_nodes), '.disabled', '.trash', '..', '..', 'fixture')
    startup_file = tmp_path / 'install-scripts.txt'
    startup_file.write_text(
        repr(['fixture', '#LAZY-DELETE-NODEPACK', trash_path]) + '\n'
        + repr(['escape', '#LAZY-DELETE-NODEPACK', traversal]) + '\n'
    )
    startup = startup_functions(
        lambda name, module: monkeypatch.setitem(sys.modules, name, module),
        script_list_path=str(startup_file),
        shutil=shutil,
        folder_paths=types.SimpleNamespace(get_folder_paths=lambda name: [str(custom_nodes)]),
    )
    errors = []
    monkeypatch.setattr(logging, 'error', errors.append)
    startup['execute_startup_script']()

    assert len(errors) == 1 and 'not a nodepack path' in errors[0]
    assert not os.path.exists(trash_path)
    assert (installed / '__init__.py').read_text() == 'VERSION = "2.0.0"\n'


def test_partial_uninstall_keeps_only_surviving_entries(core, custom_nodes, monkeypatch, tmp_path):  # noqa: F811
    monkeypatch.setattr(core.context, 'manager_startup_script_path', str(tmp_path / 'startup-scripts'))
    monkeypatch.setattr(core.time, 'sleep', lambda _: None)
    monkeypatch.setattr(core.manager_util, 'force_rmtree', lambda path: core.shutil.rmtree(path))

    active = custom_nodes / 'fixture'
    old_ok = custom_nodes / '.disabled' / 'fixture@1_0_0'
    old_locked = custom_nodes / '.disabled' / 'fixture@0_9_0'
    _make_cnr_pack(active, '2.0.0')
    _make_cnr_pack(old_ok, '1.0.0')
    _make_cnr_pack(old_locked, '0.9.0')

    manager = core.UnifiedManager()
    manager.active_nodes['fixture'] = ('2.0.0', str(active))
    manager.cnr_inactive_nodes['fixture'] = {'1.0.0': str(old_ok), '0.9.0': str(old_locked)}

    scheduled = cannot_delete(monkeypatch, core, lambda path: path == str(old_locked), movable=False)

    result = manager.unified_uninstall('fixture', False)

    assert result.result is False
    assert not active.exists()
    assert not old_ok.exists()
    assert old_locked.exists()
    assert 'fixture' not in manager.active_nodes
    assert manager.cnr_inactive_nodes['fixture'] == {'0.9.0': str(old_locked)}
    assert scheduled == [['#LAZY-DELETE-NODEPACK', str(old_locked)]]
