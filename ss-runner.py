#!/usr/bin/env python3

import argparse
import json
import logging
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading

import yaml

_SNI_RE = re.compile(r'^[A-Za-z0-9._-]+$')
_HOST_RE = re.compile(r'^[A-Za-z0-9._:-]+$')
_METHOD_RE = re.compile(r'^[A-Za-z0-9_-]+$')

logger = logging.getLogger('ss-runner')


class _UniqueKeyLoader(yaml.SafeLoader):
    pass


def _construct_unique_mapping(loader, node, deep=False):
    mapping = {}
    for key_node, value_node in node.value:
        key = loader.construct_object(key_node, deep=deep)
        if key in mapping:
            raise RuntimeError('Duplicate key in YAML: {!r}'.format(key))
        mapping[key] = loader.construct_object(value_node, deep=deep)
    return mapping


_UniqueKeyLoader.add_constructor(
    yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _construct_unique_mapping)


def _fail(msg):
    raise RuntimeError(msg)


def _check_str(value, name):
    if not isinstance(value, str) or not value:
        _fail('{} must be a non-empty string'.format(name))
    if any(ord(ch) < 0x20 or ord(ch) == 0x7f for ch in value):
        _fail('{} contains control characters'.format(name))
    return value


def _check_path_token(value, name):
    _check_str(value, name)
    if any(ch.isspace() for ch in value) or ';' in value:
        _fail('{} must not contain whitespace or ";"'.format(name))
    return value


def _check_port(value, name):
    if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= 65535:
        _fail('{} must be an integer in 1..65535'.format(name))
    return value


def _check_sni(value, name):
    _check_str(value, name)
    if not _SNI_RE.match(value):
        _fail('{} is not a valid hostname: {!r}'.format(name, value))
    return value


def _check_host(value, name):
    _check_str(value, name)
    if not _HOST_RE.match(value):
        _fail('{} is not a valid host: {!r}'.format(name, value))
    return value


def _check_unknown(entry, allowed, name):
    unknown = set(entry.keys()) - allowed
    if unknown:
        _fail('Unknown params in {}: {}'.format(name, sorted(unknown)))


def _check_entry(entry, name, required, allowed):
    if not isinstance(entry, dict):
        _fail('{} must be a mapping'.format(name))
    missing = required - set(entry.keys())
    if missing:
        _fail('Missed params in {}: {}'.format(name, sorted(missing)))
    _check_unknown(entry, allowed, name)
    _check_port(entry['port'], '{}.port'.format(name))
    if 'host' in entry:
        _check_host(entry['host'], '{}.host'.format(name))
    if 'tls' in entry and not isinstance(entry['tls'], bool):
        _fail('{}.tls must be a boolean'.format(name))
    if 'sni' in entry:
        _check_sni(entry['sni'], '{}.sni'.format(name))
    elif entry.get('tls'):
        _fail('{}.sni is required when tls is enabled'.format(name))


def parse_config(path):
    try:
        with open(path) as cp:
            conf = yaml.load(cp, Loader=_UniqueKeyLoader)
    except OSError as exc:
        _fail('Cannot read config {}: {}'.format(path, exc))
    except yaml.YAMLError as exc:
        _fail('Invalid YAML in {}: {}'.format(path, exc))

    if not isinstance(conf, dict):
        _fail('Config file must contain a YAML mapping')

    _check_unknown(conf, {'users', 'cert', 'key', 'services'}, 'config')
    required_fields = {'users', 'cert', 'key'}
    missing_fields = required_fields - set(conf.keys())
    if missing_fields:
        _fail('Missed params in config file: {}'.format(sorted(missing_fields)))

    _check_path_token(conf['cert'], 'cert')
    _check_path_token(conf['key'], 'key')

    if not isinstance(conf['users'], list) or not conf['users']:
        _fail('users must be a non-empty list')

    seen_ports = set()
    seen_sni = set()
    for idx, user in enumerate(conf['users']):
        name = 'users[{}]'.format(idx)
        _check_entry(user, name, {'port', 'password', 'method'},
                     {'port', 'password', 'method', 'host', 'tls', 'sni'})
        _check_str(user['password'], name + '.password')
        _check_str(user['method'], name + '.method')
        if not _METHOD_RE.match(user['method']):
            _fail('users.method is not valid: {!r}'.format(user['method']))
        if user['port'] in seen_ports:
            _fail('Duplicate user port: {}'.format(user['port']))
        seen_ports.add(user['port'])
        if 'sni' in user:
            if user['sni'].lower() in seen_sni:
                _fail('Duplicate sni: {}'.format(user['sni']))
            seen_sni.add(user['sni'].lower())

    services = conf.get('services') or []
    if not isinstance(services, list):
        _fail('services must be a list')
    for idx, service in enumerate(services):
        name = 'services[{}]'.format(idx)
        _check_entry(service, name, {'port', 'sni'},
                     {'port', 'sni', 'host', 'tls'})
        if service['sni'].lower() in seen_sni:
            _fail('Duplicate sni: {}'.format(service['sni']))
        seen_sni.add(service['sni'].lower())

    conf['services'] = services
    return conf


def _write_text(path, text, mode=0o644):
    directory = os.path.dirname(os.path.abspath(path))
    fd, tmp_path = tempfile.mkstemp(dir=directory, prefix='.ss-runner-')
    try:
        with os.fdopen(fd, 'w') as cp:
            cp.write(text)
        os.chmod(tmp_path, mode)
        os.replace(tmp_path, path)
    except BaseException:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise


def gen_sslh_conf(config, path):
    protos = []
    for conf in config.get('users', []) + config.get('services', []):
        if not conf.get('tls'):
            continue

        protos.append('''
    {{
        name: "tls";
        host: "{host}";
        port: "{port}";
        sni_hostnames: [ "{sni}" ];
    }}'''.format(
            host=conf.get('host', '127.0.0.1'),
            port=conf['port'],
            sni=conf['sni'],
        ))

    res = '''
protocols: (
  {}
);'''.format(','.join(protos))

    _write_text(path, res)


def gen_haproxy_conf(config, path):
    res = ''
    back_names = []
    idx = 0
    for conf in config.get('users', []) + config.get('services', []):
        if not conf.get('tls'):
            continue

        back_names.append(conf['sni'])
        res += '''
backend {sni}
    mode tcp
    option tcp-check
    server srv{idx} {host}:{port} check
'''.format(
            sni=conf['sni'],
            idx=idx,
            host=conf.get('host', '127.0.0.1'),
            port=conf['port'],
        )
        idx += 1

    res += '''

frontend tls_in
    bind *:443
    mode tcp
    tcp-request inspect-delay 5s
    tcp-request content accept if { req_ssl_hello_type 1 }
'''
    for name in back_names:
        if name == 'default':
            continue

        res += '''
    use_backend {name} if {{ req.ssl_sni -i {name} }}'''.format(name=name)

    if 'default' in back_names:
        res += '''
    default_backend default
'''
    _write_text(path, res)


def gen_ss_conf(config, params, path):
    user_conf = {
        "server": params.get('host', '127.0.0.1'),
        "server_port": params['port'],
        "password": params['password'],
        "method": params['method'],
        "mode": "tcp_only"
    }
    if params.get('tls'):
        user_conf.update({
            "plugin": "v2ray-plugin",
            "plugin_opts": "server;tls;host={};cert={};key={}".format(
                params['sni'], config['cert'], config['key'])
        })

    _write_text(path, json.dumps(user_conf, indent=2) + '\n', mode=0o600)


def run_ss(conf_path):
    cmd = ["ss-server", "-c", conf_path]
    logger.info('Starting new ss-server: %s', ' '.join(cmd))
    try:
        result = subprocess.run(cmd)
    except OSError as exc:
        logger.error('Failed to start ss-server for %s: %s', conf_path, exc)
        return 127
    if result.returncode != 0:
        logger.error('ss-server for %s exited with code %d',
                     conf_path, result.returncode)
    return result.returncode


def _run_and_record(results, conf_path):
    results[conf_path] = run_ss(conf_path)


def main(argv=None):
    cmdparser = argparse.ArgumentParser()
    cmdparser.add_argument("--config", "-c", type=str, required=True, help="Config path")
    cmdparser.add_argument("--sslh", "-S", type=str, dest="sslh_conf", help="Path to SSLH config")
    cmdparser.add_argument("--haproxy", "-H", type=str, dest="haproxy_conf", help="Path to HaProxy config")
    cmdparser.add_argument("--debug", "-D", action="store_true", help="debug")
    cmdargs = cmdparser.parse_args(argv)

    logging.basicConfig(
        level=logging.DEBUG if cmdargs.debug else logging.INFO,
        format="%(asctime)s %(name)s - %(levelname)s - %(message)s")

    try:
        config = parse_config(cmdargs.config)
    except RuntimeError as exc:
        logger.error('Invalid config %s: %s', cmdargs.config, exc)
        return 2

    logger.info('Loaded config %s: %d user(s), %d service(s)',
                cmdargs.config, len(config['users']), len(config.get('services', [])))

    tmp_dir = tempfile.mkdtemp(prefix="ss-runner-")
    logger.debug('Creating temporary directory %s', tmp_dir)
    try:
        if cmdargs.sslh_conf:
            gen_sslh_conf(config, cmdargs.sslh_conf)
            logger.info('Generated SSLH config: %s', cmdargs.sslh_conf)
        if cmdargs.haproxy_conf:
            gen_haproxy_conf(config, cmdargs.haproxy_conf)
            logger.info('Generated HAProxy config: %s', cmdargs.haproxy_conf)

        results = {}
        threads = []
        for user_conf in config['users']:
            conf_path = os.path.join(tmp_dir, '{}.conf'.format(user_conf['port']))
            gen_ss_conf(config, user_conf, conf_path)
            thr = threading.Thread(name="ss_{}".format(user_conf['port']),
                                   target=_run_and_record, args=(results, conf_path))
            threads.append(thr)

        logger.info('Starting %d ss-server process(es)', len(threads))
        for thr in threads:
            thr.start()
        for thr in threads:
            thr.join()
    except (RuntimeError, OSError) as exc:
        logger.error('Failed: %s', exc)
        return 2
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)

    failed = [path for path, code in results.items() if code != 0]
    if failed:
        logger.error('%d of %d ss-server process(es) failed: %s',
                     len(failed), len(results), ', '.join(sorted(failed)))
        return 1
    logger.info('All %d ss-server process(es) exited cleanly', len(results))
    return 0


if __name__ == "__main__":
    sys.exit(main())
